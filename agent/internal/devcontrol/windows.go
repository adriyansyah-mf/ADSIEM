//go:build windows

package devcontrol

import (
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Registry is the Store over HKLM (tests: Root HKCU and a scratch Prefix).
type Registry struct {
	Root   registry.Key
	Prefix string
}

func (r Registry) Get(key, name string) (uint32, bool, error) {
	k, err := registry.OpenKey(r.Root, r.Prefix+key, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	defer k.Close()
	v, typ, err := k.GetIntegerValue(name)
	if errors.Is(err, registry.ErrNotExist) || (err == nil && typ != registry.DWORD) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return uint32(v), true, nil
}

func (r Registry) Set(key, name string, v uint32, present bool) error {
	if !present {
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
	return k.SetDWordValue(name, v)
}

// wpdClass is the Windows Portable Devices setup class (MTP/PTP phones,
// cameras, media players).
var wpdClass = windows.GUID{Data1: 0xeec5ad98, Data2: 0x8080, Data3: 0x425f, Data4: [8]byte{0x92, 0x2a, 0xda, 0xbf, 0x3d, 0xe3, 0xf6, 0x9a}}

// Present lists the portable devices connected now and the paired
// Bluetooth devices.
func Present() []Device {
	var out []Device
	if set, err := windows.SetupDiGetClassDevsEx(&wpdClass, "", 0, windows.DIGCF_PRESENT, 0, ""); err == nil {
		for i := 0; ; i++ {
			data, err := set.EnumDeviceInfo(i)
			if err != nil {
				break
			}
			id, _ := set.DeviceInstanceID(data)
			name := ""
			if v, err := set.DeviceRegistryProperty(data, windows.SPDRP_FRIENDLYNAME); err == nil {
				name, _ = v.(string)
			}
			if name == "" {
				if v, err := set.DeviceRegistryProperty(data, windows.SPDRP_DEVICEDESC); err == nil {
					name, _ = v.(string)
				}
			}
			out = append(out, Device{Class: ClassPortable, ID: id, Name: name})
		}
		set.Close()
	}
	return append(out, bluetooth()...)
}

const btDevices = `SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices`

// bluetooth: the paired devices (subkey per address, Name as bytes).
func bluetooth() []Device {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, btDevices, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	names, _ := k.ReadSubKeyNames(-1)
	k.Close()
	var out []Device
	for _, addr := range names {
		if _, err := hex.DecodeString(addr); err != nil || len(addr) != 12 {
			continue
		}
		name := ""
		if dk, err := registry.OpenKey(registry.LOCAL_MACHINE, btDevices+`\`+addr, registry.QUERY_VALUE); err == nil {
			if b, _, err := dk.GetBinaryValue("Name"); err == nil {
				name = strings.TrimRight(string(b), "\x00")
				if !utf8.ValidString(name) {
					name = ""
				}
			}
			dk.Close()
		}
		out = append(out, Device{Class: ClassBluetooth, ID: addr, Name: name})
	}
	return out
}

// LinuxReadOnly is a no-op on Windows (the registry policy does it).
func LinuxReadOnly(bool) error { return nil }
