//go:build windows

package drivers

import (
	"errors"
	"fmt"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func systemRoot() string {
	if r := os.Getenv("SystemRoot"); r != "" {
		return r
	}
	return `C:\Windows`
}

// LoadedDrivers lists the files of the kernel and file system drivers
// running now, from the service manager and each service's ImagePath.
// EnumDeviceDrivers is not used: since Windows 11 24H2 it hides the
// addresses it needs from processes without SeDebugPrivilege.
func LoadedDrivers() ([]string, error) {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil, fmt.Errorf("OpenSCManager: %w", err)
	}
	defer windows.CloseServiceHandle(h)
	var need, count, resume uint32
	buf := make([]byte, 64<<10)
	for {
		err = windows.EnumServicesStatusEx(h, windows.SC_ENUM_PROCESS_INFO, windows.SERVICE_DRIVER,
			windows.SERVICE_ACTIVE, &buf[0], uint32(len(buf)), &need, &count, &resume, nil)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_MORE_DATA) || len(buf) >= 8<<20 {
			return nil, fmt.Errorf("EnumServicesStatusEx: %w", err)
		}
		buf = make([]byte, max(int(need), 2*len(buf)))
		resume = 0
	}
	if count == 0 {
		return nil, nil
	}
	entries := unsafe.Slice((*windows.ENUM_SERVICE_STATUS_PROCESS)(unsafe.Pointer(&buf[0])), count)
	root := systemRoot()
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		name := windows.UTF16PtrToString(e.ServiceName)
		p := NormalizePath(driverImagePath(name), root)
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out, nil
}

// driverImagePath is a driver service's ImagePath, or the default Windows
// uses when it has none.
func driverImagePath(name string) string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey+`\`+name, registry.QUERY_VALUE)
	if err == nil {
		img, _, err := k.GetStringValue("ImagePath")
		k.Close()
		if err == nil && img != "" {
			return img
		}
	}
	return `System32\drivers\` + name + ".sys"
}

const servicesKey = `SYSTEM\CurrentControlSet\Services`

// DisableService finds the kernel or file system driver service whose
// ImagePath is path, sets it to disabled (Start=4) and tries to stop it.
// A boot-start service (Start=0) is left as it is (ErrBootStart).
func DisableService(path string) (string, error) {
	root := systemRoot()
	want := NormalizePath(path, root)
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return "", err
	}
	names, err := k.ReadSubKeyNames(-1)
	k.Close()
	if err != nil {
		return "", err
	}
	for _, name := range names {
		sk, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey+`\`+name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		typ, _, terr := sk.GetIntegerValue("Type")
		start, _, _ := sk.GetIntegerValue("Start")
		sk.Close()
		if terr != nil || typ&(windows.SERVICE_KERNEL_DRIVER|windows.SERVICE_FILE_SYSTEM_DRIVER) == 0 ||
			NormalizePath(driverImagePath(name), root) != want {
			continue
		}
		if start == windows.SERVICE_BOOT_START {
			return name, ErrBootStart
		}
		wk, err := registry.OpenKey(registry.LOCAL_MACHINE, servicesKey+`\`+name, registry.SET_VALUE)
		if err != nil {
			return name, err
		}
		err = wk.SetDWordValue("Start", windows.SERVICE_DISABLED)
		wk.Close()
		if err != nil {
			return name, err
		}
		stopService(name)
		return name, nil
	}
	return "", ErrNoService
}

// stopService asks the driver to unload; many vulnerable drivers allow it,
// the rest stay in memory until the restart (the service is disabled).
func stopService(name string) {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return
	}
	defer s.Close()
	if _, err := s.Control(svc.Stop); err != nil {
		return
	}
	for i := 0; i < 10; i++ {
		st, err := s.Query()
		if err != nil || st.State == svc.Stopped {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

const (
	ciConfigKey    = `SYSTEM\CurrentControlSet\Control\CI\Config`
	blocklistValue = "VulnerableDriverBlocklistEnable"
)

type winRegistry struct{}

// NewRegistry is the blocklist value in the registry.
func NewRegistry() Registry { return winRegistry{} }

func (winRegistry) Get() (uint32, bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, ciConfigKey, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(blocklistValue)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return uint32(v), true, nil
}

func (winRegistry) Set(v uint32) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, ciConfigKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(blocklistValue, v)
}

func (winRegistry) Delete() error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, ciConfigKey, registry.SET_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.DeleteValue(blocklistValue); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

// Resolve turns a driver path as ETW reports it ("\SystemRoot\...") into a
// file path that can be opened.
func Resolve(p string) string { return NormalizePath(p, systemRoot()) }
