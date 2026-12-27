package memscan

import (
	"bytes"
	"strings"
	"testing"
)

// prologue of an AmsiScanBuffer-like function (amd64), padded to 256 bytes
func prologue() []byte {
	b := []byte{0x4C, 0x8B, 0xDC, 0x49, 0x89, 0x5B, 0x08, 0x49, 0x89, 0x6B, 0x10, 0x49, 0x89, 0x73, 0x18, 0x57,
		0x41, 0x56, 0x41, 0x57, 0x48, 0x83, 0xEC, 0x70, 0x4D, 0x8B, 0xF9, 0x41, 0x8B, 0xF8, 0x48, 0x8B}
	for len(b) < compareLen {
		b = append(b, byte(len(b)*7+3))
	}
	return b
}

func patched(at int, with ...byte) []byte {
	b := prologue()
	copy(b[at:], with)
	return b
}

func TestClassifyPatch(t *testing.T) {
	want := prologue()
	for _, c := range []struct {
		name string
		got  []byte
		kind string
	}{
		{"identical", prologue(), ""},
		{"mov eax E_INVALIDARG ret", patched(0, 0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3), "early_return"},
		{"xor eax ret", patched(0, 0x31, 0xC0, 0xC3), "early_return"},
		{"rex xor eax ret", patched(0, 0x48, 0x33, 0xC0, 0xC3), "early_return"},
		{"ret", patched(0, 0xC3), "early_return"},
		{"ret 14h (EtwEventWrite x86 style)", patched(0, 0xC2, 0x14, 0x00), "early_return"},
		{"nops then ret", patched(0, 0x90, 0x90, 0xC3), "early_return"},
		{"jz flipped inside", patched(0x60, 0xEB), "modified"},
		{"jmp hook from another product", patched(0, 0xE9, 0x11, 0x22, 0x33, 0x44), ""},
		{"jmp [rip] hook", patched(0, 0xFF, 0x25, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8), ""},
		{"mov rax jmp rax hook", patched(0, 0x48, 0xB8, 1, 2, 3, 4, 5, 6, 7, 8, 0xFF, 0xE0), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := ClassifyPatch(c.got, want); got != c.kind {
				t.Fatalf("got %q, want %q", got, c.kind)
			}
		})
	}
	// a different build of the DLL: many bytes differ, nothing reported
	other := prologue()
	for i := 32; i < compareLen; i += 3 {
		other[i] ^= 0x5A
	}
	if k := ClassifyPatch(other, want); k != "" {
		t.Fatalf("different build: %q", k)
	}
	// the reference itself returning early (an odd build) is not a patch
	if k := ClassifyPatch(patched(0, 0xC3), patched(0, 0xC3, 0x90)); k != "" {
		t.Fatalf("early return in the reference: %q", k)
	}
	if k := ClassifyPatch(nil, want); k != "" {
		t.Fatalf("nothing read: %q", k)
	}
}

func TestBreakpointHits(t *testing.T) {
	addrs := map[uint64]string{0x7ff800001000: "amsi.dll!AmsiScanBuffer", 0x7ff900002000: "ntdll.dll!EtwEventWrite"}
	dr := [4]uint64{0x7ff800001000, 0x7ff900002004, 0x400000, 0}
	got := BreakpointHits(dr, 0b0101_0101, addrs) // L0..L3
	if strings.Join(got, ",") != "Dr0=amsi.dll!AmsiScanBuffer,Dr1=ntdll.dll!EtwEventWrite" {
		t.Fatalf("hits %v", got)
	}
	if got := BreakpointHits(dr, 0, addrs); len(got) != 0 {
		t.Fatalf("disabled registers reported: %v", got)
	}
	if got := BreakpointHits(dr, 0b0000_1000, addrs); strings.Join(got, ",") != "Dr1=ntdll.dll!EtwEventWrite" {
		t.Fatalf("global enable only: %v", got)
	}
}

func TestTamperLineAndDedup(t *testing.T) {
	var lines []string
	s := &TamperSweeper{Push: func(lt, l string) {
		if lt != LogTypeEvasion {
			t.Fatalf("log type %s", lt)
		}
		lines = append(lines, l)
	}}
	s.init()
	e := TamperEvent{Kind: "amsi_patch", Shape: "early_return", PID: 42, Image: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
		Function: "amsi.dll!AmsiScanBuffer", Got: patched(0, 0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3), Want: prologue(), Trigger: "sweep"}
	if n := s.emit([]TamperEvent{e, e}); n != 1 {
		t.Fatalf("emitted %d, want 1", n)
	}
	want := `event=amsi_patch pid=42 image="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe" function="amsi.dll!AmsiScanBuffer" shape=early_return bytes=b857000780c3`
	if !strings.HasPrefix(lines[0], want) || !strings.Contains(lines[0], " expected=4c8bdc49") || !strings.HasSuffix(lines[0], " trigger=sweep") {
		t.Fatalf("line %s", lines[0])
	}
	bp := TamperEvent{Kind: "hw_breakpoint", PID: 42, TID: 7, Image: "p.exe", Function: "amsi.dll!AmsiScanBuffer",
		Detail: "Dr0=amsi.dll!AmsiScanBuffer", Trigger: "set_thread_context"}
	s.emit([]TamperEvent{bp})
	if !strings.Contains(lines[1], `tid=7 detail="Dr0=amsi.dll!AmsiScanBuffer" trigger=set_thread_context`) {
		t.Fatalf("line %s", lines[1])
	}
}

func TestCheckQueueThrottles(t *testing.T) {
	s := &TamperSweeper{}
	s.Check(10)
	s.Check(10)
	s.Check(11)
	if len(s.kick) != 2 {
		t.Fatalf("queued %d, want 2", len(s.kick))
	}
	_ = bytes.Equal
}

// A per-process check reads memory that process controls; a parser bug it
// trips must cost that check only, never the agent.
func TestGuardedCheckRecovers(t *testing.T) {
	ev := guarded(1234, "evil.exe", func() []TamperEvent { var b []byte; _ = b[5]; return nil })
	if ev != nil {
		t.Fatalf("events %v", ev)
	}
	want := []TamperEvent{{PID: 1}}
	if got := guarded(1, "a.exe", func() []TamperEvent { return want }); len(got) != 1 {
		t.Fatalf("events %v", got)
	}
}
