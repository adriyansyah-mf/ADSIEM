package memscan

import (
	"encoding/hex"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Defense evasion inside a process, on Windows: the in-process tricks that
// blind AMSI (the script scanner's source) and user-mode ETW without
// stopping anything, so the agent's own feeds go quiet for that one process.
//
//   - patch: the first bytes of AmsiScanBuffer, AmsiOpenSession,
//     AmsiScanString, EtwEventWrite, EtwEventWriteFull or NtTraceEvent
//     overwritten so the function returns at once ("mov eax, 0x80070057;
//     ret", "xor eax, eax; ret", "ret"), or a few bytes changed inside an
//     otherwise identical function (a conditional jump turned around).
//   - hardware breakpoint ("patchless" bypass): a debug register of one of
//     the process's threads points at one of those functions, and an
//     exception handler skips it. No byte changes, so a memory compare
//     misses it; the thread context does not.
//
// The reference is the agent's own copy of the same system DLL. A product
// that hooks these functions in every process (a jump at the start) is not
// reported: only the shapes a bypass leaves are.

// LogTypeEvasion: decoders/evasion_detection.yaml.
const LogTypeEvasion = "evasion_detection"

// Function is one function the bypasses target.
type Function struct {
	Module string // amsi.dll, ntdll.dll
	Name   string
}

// TamperTargets are checked in every process that has the module loaded.
var TamperTargets = []Function{
	{"amsi.dll", "AmsiScanBuffer"},
	{"amsi.dll", "AmsiOpenSession"},
	{"amsi.dll", "AmsiScanString"},
	{"ntdll.dll", "EtwEventWrite"},
	{"ntdll.dll", "EtwEventWriteFull"},
	{"ntdll.dll", "NtTraceEvent"},
}

// compareLen is how much of each function is compared.
const compareLen = 256

// maxLocalDiff: a patch inside a function changes a few bytes; a different
// build of the DLL (updated on disk after the process started) changes many.
const maxLocalDiff = 12

// earlyReturns are first-instruction shapes that make a function return at
// once (0x100 is a wildcard byte). Leading NOPs are skipped first.
var earlyReturns = [][]int{
	{0xC3},                                 // ret
	{0xC2, 0x100, 0x00},                    // ret n
	{0x31, 0xC0, 0xC3}, {0x33, 0xC0, 0xC3}, // xor eax, eax; ret
	{0x48, 0x31, 0xC0, 0xC3}, {0x48, 0x33, 0xC0, 0xC3},
	{0x31, 0xC0, 0xC2, 0x100, 0x00}, {0x33, 0xC0, 0xC2, 0x100, 0x00},
	{0x48, 0x31, 0xC0, 0xC2, 0x100, 0x00}, {0x48, 0x33, 0xC0, 0xC2, 0x100, 0x00},
	{0xB8, 0x100, 0x100, 0x100, 0x100, 0xC3},              // mov eax, imm32; ret (E_INVALIDARG)
	{0xB8, 0x100, 0x100, 0x100, 0x100, 0xC2, 0x100, 0x00}, // mov eax, imm32; ret n
	{0x48, 0xC7, 0xC0, 0x100, 0x100, 0x100, 0x100, 0xC3},  // mov rax, imm32; ret
}

// jumpHooks are the shapes a hooking product writes at a function's start.
var jumpHooks = [][]int{
	{0xE9},       // jmp rel32
	{0xFF, 0x25}, // jmp [rip+x]
	{0x48, 0xB8, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0xFF, 0xE0}, // mov rax, imm64; jmp rax
	{0x49, 0xBB, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x100, 0x41, 0xFF, 0xE3},
	{0x68, 0x100, 0x100, 0x100, 0x100, 0xC3}, // push imm32; ret
	{0xEB},                                   // jmp rel8 (hot-patch pad)
}

func hasPrefix(b []byte, pat []int) bool {
	if len(b) < len(pat) {
		return false
	}
	for i, p := range pat {
		if p != 0x100 && int(b[i]) != p {
			return false
		}
	}
	return true
}

func matchesAny(b []byte, pats [][]int) bool {
	for _, p := range pats {
		if hasPrefix(b, p) {
			return true
		}
	}
	return false
}

func skipNops(b []byte) []byte {
	i := 0
	for i < len(b) && i < 16 && b[i] == 0x90 {
		i++
	}
	return b[i:]
}

// ClassifyPatch compares a function's bytes in a process (got) with the
// agent's own copy (want). kind is "early_return" (the function returns at
// once), "modified" (a few bytes changed inside an otherwise identical
// function) or "" (identical, a hooking product's jump, or a different build).
func ClassifyPatch(got, want []byte) string {
	n := len(got)
	if len(want) < n {
		n = len(want)
	}
	if n == 0 {
		return ""
	}
	got, want = got[:n], want[:n]
	first, diff := -1, 0
	for i := range got {
		if got[i] != want[i] {
			if first < 0 {
				first = i
			}
			diff++
		}
	}
	if diff == 0 {
		return ""
	}
	if first == 0 && matchesAny(got, jumpHooks) {
		return "" // a hook another product placed (or a hot patch)
	}
	if matchesAny(skipNops(want), earlyReturns) {
		return "" // a stub in this build: nothing to bypass
	}
	if first < 16 && matchesAny(skipNops(got), earlyReturns) {
		return "early_return"
	}
	if diff <= maxLocalDiff && n >= 64 {
		return "modified"
	}
	return ""
}

// Dr7 enable bits for debug register i: local (bit 2i) or global (2i+1).
func drEnabled(dr7 uint64, i int) bool { return dr7&(3<<(2*uint(i))) != 0 }

// BreakpointHits returns, for each enabled debug register (Dr0-Dr3, with
// Dr7), the target function it points into (within its first 64 bytes).
// addrs maps a function's address in the process to its name.
func BreakpointHits(dr [4]uint64, dr7 uint64, addrs map[uint64]string) []string {
	var out []string
	for i := 0; i < 4; i++ {
		if dr[i] == 0 || !drEnabled(dr7, i) {
			continue
		}
		for a, name := range addrs {
			if dr[i] >= a && dr[i] < a+64 {
				out = append(out, fmt.Sprintf("Dr%d=%s", i, name))
			}
		}
	}
	return out
}

// TamperEvent is one finding.
type TamperEvent struct {
	Kind     string // amsi_patch, etw_patch, hw_breakpoint
	Shape    string // early_return or modified (patches)
	PID      int
	TID      int // hw_breakpoint
	Image    string
	Function string // module!name
	Got      []byte // patches: the first bytes in the process
	Want     []byte // patches: the agent's copy
	Detail   string // hw_breakpoint: Dr0=amsi.dll!AmsiScanBuffer
	Trigger  string // sweep or set_thread_context
}

// Line encodes the event for decoders/evasion_detection.yaml.
func (e TamperEvent) Line() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "event=%s pid=%d image=%s function=%s", e.Kind, e.PID, kv(e.Image), kv(e.Function))
	if e.Shape != "" {
		sb.WriteString(" shape=" + e.Shape)
	}
	if e.TID != 0 {
		sb.WriteString(" tid=" + strconv.Itoa(e.TID))
	}
	if len(e.Got) > 0 {
		sb.WriteString(" bytes=" + hex.EncodeToString(clipBytes(e.Got)) + " expected=" + hex.EncodeToString(clipBytes(e.Want)))
	}
	if e.Detail != "" {
		sb.WriteString(" detail=" + kv(e.Detail))
	}
	if e.Trigger != "" {
		sb.WriteString(" trigger=" + e.Trigger)
	}
	return sb.String()
}

func clipBytes(b []byte) []byte {
	if len(b) > 16 {
		return b[:16]
	}
	return b
}

// patchKind names the event for a function's module.
func patchKind(module string) string {
	if strings.EqualFold(module, "amsi.dll") {
		return "amsi_patch"
	}
	return "etw_patch"
}

// TamperSweeper checks processes for these bypasses: all of them every
// Interval, and one process at once when Check is called (the ETW sensor saw
// it call NtSetContextThread, which a hardware-breakpoint bypass needs).
type TamperSweeper struct {
	Push     func(logType, line string)
	Interval time.Duration // default 1 minute

	mu       sync.Mutex
	reported map[string]time.Time
	checked  map[int]time.Time // on-demand checks, per pid
	kick     chan int
	once     sync.Once
}

func (s *TamperSweeper) init() {
	s.once.Do(func() {
		s.reported = map[string]time.Time{}
		s.checked = map[int]time.Time{}
		s.kick = make(chan int, 64)
	})
}

// Check asks for pid to be checked now (dropped when a check of it ran in the
// last few seconds or the queue is full; the sweep comes anyway).
func (s *TamperSweeper) Check(pid int) {
	s.init()
	s.mu.Lock()
	if t, ok := s.checked[pid]; ok && time.Since(t) < 5*time.Second {
		s.mu.Unlock()
		return
	}
	if len(s.checked) > 4096 {
		s.checked = map[int]time.Time{}
	}
	s.checked[pid] = time.Now()
	s.mu.Unlock()
	select {
	case s.kick <- pid:
	default:
	}
}

// first: one report per process, function and kind while the process lives
// (a pid reused after a day is reported again).
func (s *TamperSweeper) first(e TamperEvent) bool {
	key := fmt.Sprintf("%s|%d|%s|%s|%s", e.Kind, e.PID, e.Image, e.Function, e.Detail)
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.reported[key]; ok && time.Since(t) < 24*time.Hour {
		return false
	}
	if len(s.reported) > 20000 {
		s.reported = map[string]time.Time{}
	}
	s.reported[key] = time.Now()
	return true
}

func (s *TamperSweeper) emit(events []TamperEvent) int {
	n := 0
	for _, e := range events {
		if !s.first(e) {
			continue
		}
		slog.Warn("memscan: defense evasion in a process", "kind", e.Kind, "pid", e.PID, "image", e.Image,
			"function", e.Function, "shape", e.Shape, "detail", e.Detail)
		s.Push(LogTypeEvasion, e.Line())
		n++
	}
	return n
}

// guarded runs one process's check. The check parses memory that process
// can write, so a parser bug it trips is logged and costs that check only.
func guarded(pid int, image string, check func() []TamperEvent) (ev []TamperEvent) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("memscan: check failed", "pid", pid, "image", image, "panic", fmt.Sprint(r))
			ev = nil
		}
	}()
	return check()
}
