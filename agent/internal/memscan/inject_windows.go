//go:build windows

package memscan

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	ntdll                        = windows.NewLazySystemDLL("ntdll.dll")
	procNtQueryInformationThread = ntdll.NewProc("NtQueryInformationThread")
)

const (
	threadQuerySetWin32StartAddress = 9
	threadQueryInformation          = 0x0040
)

// threadStarts maps each thread of pid to its Win32 start address.
func threadStarts(pid int) map[int]uint64 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	out := map[int]uint64{}
	var te windows.ThreadEntry32
	te.Size = uint32(unsafe.Sizeof(te))
	for err = windows.Thread32First(snap, &te); err == nil; err = windows.Thread32Next(snap, &te) {
		if int(te.OwnerProcessID) != pid {
			continue
		}
		th, err := windows.OpenThread(threadQueryInformation, false, te.ThreadID)
		if err != nil {
			continue
		}
		var start uintptr
		r, _, _ := procNtQueryInformationThread.Call(uintptr(th), threadQuerySetWin32StartAddress,
			uintptr(unsafe.Pointer(&start)), unsafe.Sizeof(start), 0)
		windows.CloseHandle(th)
		if r == 0 {
			out[int(te.ThreadID)] = uint64(start)
		}
	}
	return out
}

// InspectProcess looks for injected program images and threads started in
// private memory in pid.
func InspectProcess(pid int, image string) []TamperEvent {
	regions, err := Regions(pid)
	if err != nil {
		return nil
	}
	m, err := Open(pid)
	if err != nil {
		return nil
	}
	defer m.Close()
	read := func(addr uint64, n int) []byte {
		b := make([]byte, n)
		k, _ := m.ReadAt(b, addr)
		return b[:k]
	}
	out := injectedHeaders(pid, image, regions, read)
	return append(out, unbackedStarts(pid, image, regions, threadStarts(pid))...)
}
