//go:build windows && amd64

package memscan

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procGetThreadContext = kernel32.NewProc("GetThreadContext")
)

// context64 is the part of the amd64 CONTEXT this needs: the debug registers
// (offsets 0x48-0x70). The whole structure is 1232 bytes, 16-byte aligned.
const (
	contextSize          = 1232
	contextFlagsOff      = 0x30
	contextDr0Off        = 0x48
	contextDr7Off        = 0x70
	contextAMD64         = 0x00100000
	contextDebugRegs     = contextAMD64 | 0x10
	threadGetContext     = 0x0008
	threadQueryLimited   = 0x0800
	maxModules           = 4096
	listModulesAll       = 0x03 // LIST_MODULES_ALL
	imageFileMachineAMD  = 0x8664
	imageFileMachineNone = 0
)

// ownFunc is a target function in the agent's own process.
type ownFunc struct {
	Function
	rva  uintptr
	want []byte
}

// ownFunctions resolves the targets in the agent's process: their offset in
// the module and their bytes, the reference for every other process.
func ownFunctions() []ownFunc {
	var out []ownFunc
	self := windows.CurrentProcess()
	for _, f := range TamperTargets {
		h, err := windows.LoadLibraryEx(f.Module, 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
		if err != nil {
			continue
		}
		addr, err := windows.GetProcAddress(h, f.Name)
		if err != nil || addr < uintptr(h) {
			continue
		}
		want := make([]byte, compareLen)
		var n uintptr
		if windows.ReadProcessMemory(self, addr, &want[0], uintptr(len(want)), &n) != nil || n == 0 {
			continue
		}
		out = append(out, ownFunc{Function: f, rva: addr - uintptr(h), want: want[:n]})
	}
	return out
}

// RunTamper sweeps every Interval and checks single processes on Check.
func (s *TamperSweeper) Run(ctx context.Context) {
	s.init()
	if s.Interval <= 0 {
		s.Interval = time.Minute
	}
	funcs := ownFunctions()
	if len(funcs) == 0 {
		slog.Warn("memscan: AMSI/ETW tamper checks off: no reference functions")
		return
	}
	self := os.Getpid()
	t := time.NewTicker(s.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case pid := <-s.kick:
			if pid != self {
				image := ProcessImage(pid)
				s.emit(guarded(pid, image, func() []TamperEvent {
					return checkProcess(pid, image, funcs, true, "set_thread_context")
				}))
			}
		case <-t.C:
			procs, err := Processes()
			if err != nil {
				continue
			}
			for _, p := range procs {
				if p.PID == self || ctx.Err() != nil {
					continue
				}
				s.emit(guarded(p.PID, p.Image, func() []TamperEvent {
					return checkProcess(p.PID, p.Image, funcs, wantThreads(p.Image), "sweep")
				}))
			}
			// module stomping, in the script hosts and LOLBins payloads hide in
			budget := stompBudget
			for _, p := range procs {
				if p.PID == self || ctx.Err() != nil || !wantThreads(p.Image) {
					continue
				}
				s.emit(guarded(p.PID, p.Image, func() []TamperEvent {
					return stomp.checkStomping(p.PID, p.Image, "sweep", &budget)
				}))
			}
			dropImages()
		}
	}
}

// scriptHosts: where AMSI bypasses run. Their threads' debug registers are
// read on every sweep; any other process's only when the ETW sensor saw it
// set a thread context.
var scriptHosts = map[string]bool{
	"powershell.exe": true, "pwsh.exe": true, "powershell_ise.exe": true, "wscript.exe": true,
	"cscript.exe": true, "mshta.exe": true, "rundll32.exe": true, "regsvr32.exe": true, "msbuild.exe": true,
	"installutil.exe": true, "regasm.exe": true, "regsvcs.exe": true, "winword.exe": true, "excel.exe": true,
	"powerpnt.exe": true, "outlook.exe": true, "msaccess.exe": true, "wmic.exe": true,
}

func wantThreads(image string) bool {
	return scriptHosts[strings.ToLower(filepath.Base(image))]
}

// checkProcess compares the target functions in pid with the agent's copies
// and, when threads is set, reads its threads' debug registers.
func checkProcess(pid int, image string, funcs []ownFunc, threads bool, trigger string) []TamperEvent {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return nil // gone, or protected
	}
	defer windows.CloseHandle(h)
	if !native64(h) {
		// WOW64 (32-bit): the SysWOW64 DLLs on disk are the reference (the
		// agent cannot load them); thread contexts are not read there
		return checkWow64(h, pid, image, trigger)
	}
	bases := moduleBases(h)
	var out []TamperEvent
	addrs := map[uint64]string{}
	for _, f := range funcs {
		base, ok := bases[strings.ToLower(f.Module)]
		if !ok {
			continue
		}
		addr := base + f.rva
		addrs[uint64(addr)] = f.Module + "!" + f.Name
		// stop at the next target in the same module: a patch of the
		// neighbour is the neighbour's
		size := len(f.want)
		for _, o := range funcs {
			if o.Module == f.Module && o.rva > f.rva && int(o.rva-f.rva) < size {
				size = int(o.rva - f.rva)
			}
		}
		got := make([]byte, size)
		var n uintptr
		if windows.ReadProcessMemory(h, addr, &got[0], uintptr(len(got)), &n) != nil || n == 0 {
			continue
		}
		if shape := ClassifyPatch(got[:n], f.want[:size]); shape != "" {
			out = append(out, TamperEvent{Kind: patchKind(f.Module), Shape: shape, PID: pid, Image: image,
				Function: f.Module + "!" + f.Name, Got: got[:n], Want: f.want[:size], Trigger: trigger})
		}
	}
	if threads && len(addrs) > 0 {
		out = append(out, breakpoints(pid, image, addrs, trigger)...)
	}
	return out
}

// native64 reports a 64-bit process on a 64-bit system.
func native64(h windows.Handle) bool {
	var proc, native uint16
	if err := windows.IsWow64Process2(h, &proc, &native); err != nil {
		var wow bool
		if windows.IsWow64Process(h, &wow) != nil {
			return false
		}
		return !wow
	}
	return proc == imageFileMachineNone
}

// moduleBases maps the lower-cased base names of pid's modules to their load
// addresses.
func moduleBases(h windows.Handle) map[string]uintptr {
	mods := make([]windows.Handle, 1024)
	var need uint32
	for {
		if err := windows.EnumProcessModulesEx(h, &mods[0], uint32(len(mods))*uint32(unsafe.Sizeof(mods[0])), &need,
			listModulesAll); err != nil {
			return nil
		}
		n := int(need / uint32(unsafe.Sizeof(mods[0])))
		if n <= len(mods) || len(mods) >= maxModules {
			if n > len(mods) {
				n = len(mods)
			}
			mods = mods[:n]
			break
		}
		mods = make([]windows.Handle, n)
	}
	out := make(map[string]uintptr, len(mods))
	name := make([]uint16, windows.MAX_PATH)
	for _, m := range mods {
		if err := windows.GetModuleBaseName(h, m, &name[0], uint32(len(name))); err != nil {
			continue
		}
		base := strings.ToLower(windows.UTF16ToString(name))
		if base == "amsi.dll" || base == "ntdll.dll" {
			out[base] = uintptr(m)
		}
	}
	return out
}

// breakpoints reads every thread's debug registers (no suspension: they
// are kept in the thread's saved context).
func breakpoints(pid int, image string, addrs map[uint64]string, trigger string) []TamperEvent {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	// CONTEXT must be 16-byte aligned
	raw := make([]byte, contextSize+16)
	off := (16 - int(uintptr(unsafe.Pointer(&raw[0]))%16)) % 16
	ctx := raw[off : off+contextSize]
	var out []TamperEvent
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if int(te.OwnerProcessID) != pid {
			continue
		}
		th, err := windows.OpenThread(threadGetContext|threadQueryLimited, false, te.ThreadID)
		if err != nil {
			continue
		}
		for i := range ctx {
			ctx[i] = 0
		}
		*(*uint32)(unsafe.Pointer(&ctx[contextFlagsOff])) = contextDebugRegs
		r, _, _ := procGetThreadContext.Call(uintptr(th), uintptr(unsafe.Pointer(&ctx[0])))
		windows.CloseHandle(th)
		if r == 0 {
			continue
		}
		var dr [4]uint64
		for i := 0; i < 4; i++ {
			dr[i] = *(*uint64)(unsafe.Pointer(&ctx[contextDr0Off+8*i]))
		}
		dr7 := *(*uint64)(unsafe.Pointer(&ctx[contextDr7Off]))
		for _, hit := range BreakpointHits(dr, dr7, addrs) {
			fn := hit[strings.IndexByte(hit, '=')+1:]
			out = append(out, TamperEvent{Kind: "hw_breakpoint", PID: pid, TID: int(te.ThreadID), Image: image,
				Function: fn, Detail: hit, Trigger: trigger})
		}
	}
	return out
}
