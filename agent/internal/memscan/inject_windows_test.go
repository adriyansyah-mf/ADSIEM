//go:build windows

package memscan

import (
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procCreateThread    = windows.NewLazySystemDLL("kernel32.dll").NewProc("CreateThread")
	procTerminateThread = windows.NewLazySystemDLL("kernel32.dll").NewProc("TerminateThread")
)

// A reflectively loaded DLL's shape in this process: PE headers in a
// private read-only page, code read-execute right after, and a suspended
// thread whose start address is in that code. Both are reported.
func TestInspectProcessFindsInjectedImageAndThread(t *testing.T) {
	base, err := windows.VirtualAlloc(0, 0x3000, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		t.Skipf("VirtualAlloc: %v", err)
	}
	defer windows.VirtualFree(base, 0, windows.MEM_RELEASE)
	self := windows.CurrentProcess()
	var n uintptr
	hdr := peHeader()
	if err := windows.WriteProcessMemory(self, base, &hdr[0], uintptr(len(hdr)), &n); err != nil {
		t.Fatal(err)
	}
	code := []byte{0xEB, 0xFE} // jmp $
	if err := windows.WriteProcessMemory(self, base+0x1000, &code[0], uintptr(len(code)), &n); err != nil {
		t.Fatal(err)
	}
	var old uint32
	if err := windows.VirtualProtect(base, 0x1000, windows.PAGE_READONLY, &old); err != nil {
		t.Fatal(err)
	}
	if err := windows.VirtualProtect(base+0x1000, 0x2000, windows.PAGE_EXECUTE_READ, &old); err != nil {
		t.Skipf("VirtualProtect RX: %v", err)
	}
	var tid uint32
	th, _, e := procCreateThread.Call(0, 0, base+0x1000, 0, 4 /* CREATE_SUSPENDED */, uintptr(unsafe.Pointer(&tid)))
	if th == 0 {
		t.Skipf("CreateThread: %v", e)
	}
	defer func() {
		procTerminateThread.Call(th, 0)
		windows.CloseHandle(windows.Handle(th))
	}()

	ev := InspectProcess(os.Getpid(), "self")
	var pe, thread bool
	for _, e := range ev {
		switch {
		case e.Kind == "injected_pe" && e.Function == hexAddr(uint64(base)):
			pe = true
		case e.Kind == "unbacked_thread" && e.TID == int(tid):
			thread = true
		}
	}
	if !pe || !thread {
		t.Fatalf("injected_pe %v unbacked_thread %v in %+v", pe, thread, ev)
	}
}
