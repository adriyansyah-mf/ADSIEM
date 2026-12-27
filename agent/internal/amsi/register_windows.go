//go:build windows

package amsi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Registry keys under the root (HKLM; tests use a scratch prefix in HKCU).
const (
	keyCLSID     = `SOFTWARE\Classes\CLSID\` + CLSID
	keyProviders = `SOFTWARE\Microsoft\AMSI\Providers\` + CLSID
	displayName  = "SIEM Agent AMSI Provider"
)

// Registrar writes the DLL next to the agent and registers it: the COM
// class (InprocServer32) and the AMSI provider entry.
type Registrar struct {
	Dir    string // where the DLL is written: the agent's install folder (admin-only)
	DLL    []byte
	Root   registry.Key
	Prefix string
}

// dllPath names the file after its content: an updated DLL never has to
// overwrite one that running processes still have loaded.
func (r *Registrar) dllPath() string {
	sum := sha256.Sum256(r.DLL)
	return filepath.Join(r.Dir, "siem_amsi-"+hex.EncodeToString(sum[:6])+".dll")
}

func (r *Registrar) writeDLL(path string) (bool, error) {
	if b, err := os.ReadFile(path); err == nil && bytes.Equal(b, r.DLL) {
		return false, nil
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, r.DLL, 0o644); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return false, err
	}
	return true, nil
}

// setString sets a REG_SZ value; it reports whether it differed.
func (r *Registrar) setString(key, name, value string) (bool, error) {
	k, _, err := registry.CreateKey(r.Root, r.Prefix+key, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false, err
	}
	defer k.Close()
	if cur, _, err := k.GetStringValue(name); err == nil && cur == value {
		return false, nil
	}
	return true, k.SetStringValue(name, value)
}

// Install writes the DLL (if new) and the registration, and removes DLLs of
// earlier versions no process holds any more.
func (r *Registrar) Install() (bool, error) {
	if len(r.DLL) == 0 {
		return false, errors.New("amsi: no provider DLL in this build")
	}
	path := r.dllPath()
	changed, err := r.writeDLL(path)
	if err != nil {
		return false, err
	}
	for _, v := range []struct{ key, name, value string }{
		{keyCLSID, "", displayName},
		{keyCLSID + `\InprocServer32`, "", path},
		{keyCLSID + `\InprocServer32`, "ThreadingModel", "Both"},
		{keyProviders, "", displayName},
	} {
		c, err := r.setString(v.key, v.name, v.value)
		if err != nil {
			return changed, err
		}
		changed = changed || c
	}
	r.removeOld(path)
	return changed, nil
}

// removeOld deletes the other versions' DLLs; one still loaded somewhere is
// left for the next try.
func (r *Registrar) removeOld(keep string) {
	old, _ := filepath.Glob(filepath.Join(r.Dir, "siem_amsi-*.dll"))
	for _, p := range old {
		if strings.EqualFold(p, keep) {
			continue
		}
		if os.Remove(p) != nil { // loaded somewhere: gone at the next restart
			if from, err := windows.UTF16PtrFromString(p); err == nil {
				windows.MoveFileEx(from, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
			}
		}
	}
}

func (r *Registrar) deleteTree(path string) (bool, error) {
	k, err := registry.OpenKey(r.Root, path, registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	subs, _ := k.ReadSubKeyNames(-1)
	k.Close()
	for _, s := range subs {
		if _, err := r.deleteTree(path + `\` + s); err != nil {
			return true, err
		}
	}
	if err := registry.DeleteKey(r.Root, path); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return true, err
	}
	return true, nil
}

// Uninstall removes the registration (the provider entry first: AMSI stops
// asking at once) and the DLLs no process holds.
func (r *Registrar) Uninstall() (bool, error) {
	a, err := r.deleteTree(r.Prefix + keyProviders)
	if err != nil {
		return a, err
	}
	b, err := r.deleteTree(r.Prefix + keyCLSID)
	if err != nil {
		return a || b, err
	}
	r.removeOld("")
	return a || b, nil
}

// ProcessImage is the executable of pid ("" when it cannot be read).
func ProcessImage(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}
