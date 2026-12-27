//go:build windows && amd64

package memscan

import (
	"os"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procSetThreadContext = kernel32.NewProc("SetThreadContext")
	procSuspendThread    = kernel32.NewProc("SuspendThread")
)

func findFunc(t *testing.T, funcs []ownFunc, name string) ownFunc {
	t.Helper()
	for _, f := range funcs {
		if f.Name == name {
			return f
		}
	}
	t.Skipf("%s not resolvable here", name)
	return ownFunc{}
}

// writeCode overwrites code in this process (VirtualProtect around it) and
// returns a function that puts the old bytes back.
func writeCode(t *testing.T, addr uintptr, b []byte) func() {
	t.Helper()
	var old uint32
	if err := windows.VirtualProtect(addr, uintptr(len(b)), windows.PAGE_EXECUTE_READWRITE, &old); err != nil {
		t.Skipf("VirtualProtect: %v", err)
	}
	self := windows.CurrentProcess()
	saved := make([]byte, len(b))
	var n uintptr
	if err := windows.ReadProcessMemory(self, addr, &saved[0], uintptr(len(saved)), &n); err != nil {
		t.Skipf("ReadProcessMemory: %v", err)
	}
	if err := windows.WriteProcessMemory(self, addr, &b[0], uintptr(len(b)), &n); err != nil {
		t.Skipf("WriteProcessMemory: %v", err)
	}
	return func() {
		windows.WriteProcessMemory(self, addr, &saved[0], uintptr(len(saved)), &n)
		var o uint32
		windows.VirtualProtect(addr, uintptr(len(b)), old, &o)
	}
}

// The classic AMSI bypass, done to this test process: reported as an
// early-return patch of AmsiScanBuffer; put back, nothing is reported.
func TestCheckProcessFindsAMSIPatch(t *testing.T) {
	funcs := ownFunctions() // the reference, read before the patch
	f := findFunc(t, funcs, "AmsiScanBuffer")
	h, _ := windows.LoadLibraryEx("amsi.dll", 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	addr := uintptr(h) + f.rva
	pid := os.Getpid()

	if ev := checkProcess(pid, "self", funcs, false, "sweep"); len(ev) != 0 {
		t.Fatalf("clean process reported: %+v", ev)
	}
	restore := writeCode(t, addr, []byte{0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3})
	ev := checkProcess(pid, "self", funcs, false, "sweep")
	restore()
	if len(ev) != 1 || ev[0].Kind != "amsi_patch" || ev[0].Shape != "early_return" || ev[0].Function != "amsi.dll!AmsiScanBuffer" {
		t.Fatalf("events %+v", ev)
	}
	if ev := checkProcess(pid, "self", funcs, false, "sweep"); len(ev) != 0 {
		t.Fatalf("after restore: %+v", ev)
	}
}

// A jump hook (what a hooking product writes) is not reported.
func TestCheckProcessIgnoresJumpHook(t *testing.T) {
	funcs := ownFunctions()
	f := findFunc(t, funcs, "EtwEventWriteFull")
	addr := uintptr(windows.NewLazySystemDLL("ntdll.dll").Handle()) + f.rva
	restore := writeCode(t, addr, []byte{0xE9, 0x00, 0x00, 0x00, 0x00})
	ev := checkProcess(os.Getpid(), "self", funcs, false, "sweep")
	restore()
	if len(ev) != 0 {
		t.Fatalf("jump hook reported: %+v", ev)
	}
}

// The patchless bypass: a debug register of one of this process's threads
// on AmsiScanBuffer.
func TestCheckProcessFindsHardwareBreakpoint(t *testing.T) {
	funcs := ownFunctions()
	f := findFunc(t, funcs, "AmsiScanBuffer")
	h, _ := windows.LoadLibraryEx("amsi.dll", 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	addr := uint64(uintptr(h) + f.rva)

	tidc, stop := make(chan uint32), make(chan struct{})
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		tidc <- windows.GetCurrentThreadId()
		<-stop
	}()
	tid := <-tidc
	defer close(stop)
	th, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME|threadGetContext|0x0010 /* SET_CONTEXT */, false, tid)
	if err != nil {
		t.Skipf("OpenThread: %v", err)
	}
	defer windows.CloseHandle(th)
	setDr := func(dr0, dr7 uint64) {
		raw := make([]byte, contextSize+16)
		off := (16 - int(uintptr(unsafe.Pointer(&raw[0]))%16)) % 16
		ctx := raw[off : off+contextSize]
		*(*uint32)(unsafe.Pointer(&ctx[contextFlagsOff])) = contextDebugRegs
		*(*uint64)(unsafe.Pointer(&ctx[contextDr0Off])) = dr0
		*(*uint64)(unsafe.Pointer(&ctx[contextDr7Off])) = dr7
		procSuspendThread.Call(uintptr(th))
		r, _, e := procSetThreadContext.Call(uintptr(th), uintptr(unsafe.Pointer(&ctx[0])))
		windows.ResumeThread(th)
		if r == 0 {
			t.Skipf("SetThreadContext: %v", e)
		}
	}
	setDr(addr, 1)
	defer setDr(0, 0)
	ev := checkProcess(os.Getpid(), "self", funcs, true, "set_thread_context")
	var hit *TamperEvent
	for i := range ev {
		if ev[i].Kind == "hw_breakpoint" && ev[i].TID == int(tid) {
			hit = &ev[i]
		}
	}
	if hit == nil || hit.Function != "amsi.dll!AmsiScanBuffer" || !strings.HasPrefix(hit.Detail, "Dr0=") {
		t.Fatalf("events %+v", ev)
	}
}

// A bypass that turns a conditional jump around inside AmsiScanBuffer: a
// few bytes changed in an otherwise identical function.
func TestCheckProcessFindsInnerPatch(t *testing.T) {
	funcs := ownFunctions()
	f := findFunc(t, funcs, "AmsiScanBuffer")
	h, _ := windows.LoadLibraryEx("amsi.dll", 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	addr := uintptr(h) + f.rva + 0x48
	restore := writeCode(t, addr, []byte{0xEB})
	ev := checkProcess(os.Getpid(), "self", funcs, false, "sweep")
	restore()
	if len(ev) != 1 || ev[0].Shape != "modified" || ev[0].Function != "amsi.dll!AmsiScanBuffer" {
		t.Fatalf("events %+v", ev)
	}
}

// TestTamperSurvey runs the AMSI/ETW patch and debug-register checks over
// every process this test can open (MEMSCAN_SURVEY=1): the false positives
// on a clean machine.
func TestTamperSurvey(t *testing.T) {
	if os.Getenv("MEMSCAN_SURVEY") == "" {
		t.Skip("set MEMSCAN_SURVEY=1")
	}
	funcs := ownFunctions()
	procs, err := Processes()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, p := range procs {
		if p.PID == os.Getpid() {
			continue
		}
		for _, e := range checkProcess(p.PID, p.Image, funcs, true, "sweep") {
			t.Logf("%s", e.Line())
			found++
		}
	}
	t.Logf("%d processes, %d functions, %d findings", len(procs), len(funcs), found)
}
