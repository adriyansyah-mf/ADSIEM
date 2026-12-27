//go:build windows

package credguard

import (
	"errors"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Registry is the Store over Root\<Prefix><key> (HKLM with no prefix; tests
// use a scratch key under HKCU).
type Registry struct {
	Root   registry.Key
	Prefix string
}

func (r Registry) Get(key, name string) (Value, error) {
	k, err := registry.OpenKey(r.Root, r.Prefix+key, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return Value{}, nil
	}
	if err != nil {
		return Value{}, err
	}
	defer k.Close()
	v, typ, err := k.GetIntegerValue(name)
	if errors.Is(err, registry.ErrNotExist) {
		return Value{}, nil
	}
	if err != nil {
		return Value{}, err
	}
	if typ != registry.DWORD {
		// not a DWORD: Windows ignores it, so it counts as absent but is
		// not ours to delete; Set overwrites it with a DWORD
		return Value{}, nil
	}
	return Value{Present: true, Data: uint32(v)}, nil
}

func (r Registry) Set(key, name string, v Value) error {
	if !v.Present {
		k, err := registry.OpenKey(r.Root, r.Prefix+key, registry.SET_VALUE)
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		defer k.Close()
		if err := k.DeleteValue(name); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return err
		}
		return nil
	}
	k, _, err := registry.CreateKey(r.Root, r.Prefix+key, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(name, v.Data)
}

// processProtectionInformation is PROCESSINFOCLASS 61 (PS_PROTECTION).
const processProtectionInformation = 61

// Probe reads the Windows build and what runs: "Secure System" (VBS),
// LsaIso.exe (Credential Guard) and whether lsass.exe is protected.
func Probe() Env {
	e := Env{Build: int(windows.RtlGetVersion().BuildNumber)}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return e
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	var lsass uint32
	for err = windows.Process32First(snap, &pe); err == nil; err = windows.Process32Next(snap, &pe) {
		switch name := strings.ToLower(windows.UTF16ToString(pe.ExeFile[:])); name {
		case "secure system":
			e.VBSRunning = true
		case "lsaiso.exe":
			e.CredGuardRunning = true
		case "lsass.exe":
			lsass = pe.ProcessID
		}
	}
	if lsass != 0 {
		e.LsaPPLRunning = protected(lsass)
	}
	return e
}

func protected(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var p byte
	if err := windows.NtQueryInformationProcess(h, processProtectionInformation, unsafe.Pointer(&p), 1, nil); err != nil {
		return false
	}
	return p&7 != 0 // PS_PROTECTED_TYPE: 1 light, 2 full
}
