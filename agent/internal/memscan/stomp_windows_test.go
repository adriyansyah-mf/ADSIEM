//go:build windows && amd64

package memscan

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// A system DLL loaded into this process: its code in memory is exactly
// what bytesAt rebuilds from the file at that base (relocations applied).
func TestBytesAtMatchesTheLoader(t *testing.T) {
	h, err := windows.LoadLibraryEx("dbghelp.dll", 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		t.Skip(err)
	}
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "dbghelp.dll")
	img := imageOf(path)
	if img == nil {
		t.Fatal("no image")
	}
	self := windows.CurrentProcess()
	if !sameBuild(self, uintptr(h), img) {
		t.Fatal("same file, different build?")
	}
	for _, sec := range img.execSections() {
		got := readMem(self, uintptr(h)+uintptr(sec.va), int(sec.vsize))
		want := img.bytesAt(sec.va, uint32(len(got)), uint64(h))
		run, total := diffRun(got, want)
		t.Logf("section +0x%x: %d bytes, %d differ (longest %d), base %#x preferred %#x",
			sec.va, len(got), total, run, uintptr(h), img.imageBase)
		// the main code section is byte for byte the file; small sections the
		// loader patches (CFG and import thunks) differ by a few bytes
		if (sec.va == 0x1000 && total != 0) || run >= 16 {
			t.Fatalf("%d bytes differ (longest %d)", total, run)
		}
	}
}

func child(t *testing.T, exe string) *exec.Cmd {
	cmd := exec.Command(exe, "-n", "60", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	time.Sleep(700 * time.Millisecond) // its DLLs load
	return cmd
}

func writeChild(t *testing.T, pid int, addr uintptr, b []byte) {
	h, err := windows.OpenProcess(windows.PROCESS_VM_WRITE|windows.PROCESS_VM_OPERATION, false, uint32(pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	var old uint32
	if err := windows.VirtualProtectEx(h, addr, uintptr(len(b)), windows.PAGE_EXECUTE_READWRITE, &old); err != nil {
		t.Fatal(err)
	}
	var n uintptr
	if err := windows.WriteProcessMemory(h, addr, &b[0], uintptr(len(b)), &n); err != nil {
		t.Fatal(err)
	}
}

func openRead(t *testing.T, pid int) windows.Handle {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(h) })
	return h
}

// Every module of a fresh process matches its file (no false stomping);
// shellcode written over one module's code is found.
func TestModuleStompingInAChild(t *testing.T) {
	cmd := child(t, filepath.Join(os.Getenv("SystemRoot"), "System32", "PING.EXE"))
	pid := cmd.Process.Pid
	var s stomper
	budget := 1 << 30
	if ev := s.checkStomping(pid, "ping.exe", "test", &budget); len(ev) != 0 {
		t.Fatalf("a clean process: %+v", ev)
	}
	var target module
	for _, m := range modules(openRead(t, pid), listModules64) {
		if strings.EqualFold(filepath.Base(m.path), "iphlpapi.dll") {
			target = m
		}
	}
	if target.base == 0 {
		t.Skip("iphlpapi.dll not loaded in ping")
	}
	img := imageOf(target.path)
	sec := img.execSections()[0]
	shell := make([]byte, 700)
	for i := range shell {
		shell[i] = byte(0xCC ^ i)
	}
	writeChild(t, pid, target.base+uintptr(sec.va)+0x200, shell)
	s = stomper{}
	ev := s.checkStomping(pid, "ping.exe", "test", &budget)
	if len(ev) != 1 || ev[0].Kind != "module_stomping" || !strings.EqualFold(filepath.Base(ev[0].Function), "iphlpapi.dll") {
		t.Fatalf("events %+v", ev)
	}
	t.Log(ev[0].Line())
}

// The AMSI/ETW patch check in a 32-bit process, against SysWOW64's ntdll.
func TestWow64PatchCheck(t *testing.T) {
	exe := filepath.Join(os.Getenv("SystemRoot"), "SysWOW64", "PING.EXE")
	if _, err := os.Stat(exe); err != nil {
		t.Skip("no SysWOW64")
	}
	cmd := child(t, exe)
	pid := cmd.Process.Pid
	h := openRead(t, pid)
	if native64(h) {
		t.Fatal("SysWOW64 ping is not WOW64?")
	}
	if ev := checkWow64(h, pid, "ping.exe", "test"); len(ev) != 0 {
		t.Fatalf("a clean 32-bit process: %+v", ev)
	}
	var ntdll module
	for _, m := range modules(h, listModules32) {
		if strings.EqualFold(filepath.Base(m.path), "ntdll.dll") {
			ntdll = m
		}
	}
	img := imageOf(ntdll.path)
	if img == nil || img.is64 {
		t.Fatalf("32-bit ntdll: %v", ntdll.path)
	}
	rva := img.exports["EtwEventWrite"]
	writeChild(t, pid, ntdll.base+uintptr(rva), []byte{0x33, 0xC0, 0xC2, 0x14, 0x00}) // xor eax,eax; ret 14h
	ev := checkWow64(h, pid, "ping.exe", "test")
	if len(ev) != 1 || ev[0].Kind != "etw_patch" || ev[0].Shape != "early_return" ||
		!strings.Contains(ev[0].Function, "EtwEventWrite (32-bit)") {
		t.Fatalf("events %+v", ev)
	}
}

// A script host with the .NET runtime and AMSI loaded shows no stomping.
func TestNoStompingInAFreshPowerShell(t *testing.T) {
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.Command(ps, "-NoProfile", "-Command", "[void][System.Xml.XmlDocument]::new(); Start-Sleep 20")
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	time.Sleep(4 * time.Second)
	var s stomper
	budget := 1 << 30
	ev := s.checkStomping(cmd.Process.Pid, "powershell.exe", "test", &budget)
	for _, e := range ev {
		t.Errorf("%s", e.Line())
	}
	t.Logf("read %d MB of module code", ((1<<30)-budget)>>20)
}

// The parsed images hold whole files: their cache is bounded in bytes and
// emptied after every sweep, so the agent does not keep Office's DLLs.
func TestImageCacheIsBoundedInBytes(t *testing.T) {
	defer func(n int64) { imageCacheMax = n; dropImages() }(imageCacheMax)
	dropImages()
	imageCacheMax = 4 << 20
	sys := filepath.Join(os.Getenv("SystemRoot"), "System32")
	for _, dll := range []string{"kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll", "shell32.dll", "combase.dll", "ole32.dll"} {
		if imageOf(filepath.Join(sys, dll)) == nil {
			t.Fatalf("%s: not parsed", dll)
		}
		if n := cachedImageBytes(); n > imageCacheMax {
			t.Fatalf("after %s: %d bytes cached, max %d", dll, n, imageCacheMax)
		}
	}
	dropImages()
	if n := cachedImageBytes(); n != 0 {
		t.Fatalf("after a drop: %d bytes", n)
	}
}
