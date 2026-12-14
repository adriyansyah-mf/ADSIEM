//go:build windows

package firewall

import (
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// wfpLateral holds the lateral movement block in a dynamic WFP session of
// its own (gone when the agent stops, like the IoC list); a change builds
// the new session before closing the old one.
type wfpLateral struct {
	mu     sync.Mutex
	engine windows.Handle
}

func newPlatformLateral() LateralSetter {
	if procEngineOpen.Find() != nil || procFilterAdd.Find() != nil {
		return nil
	}
	return &wfpLateral{}
}

func (w *wfpLateral) SetLateral(ports []uint16, v4, v6 []string) error {
	filters, err := wfpLateralFilters(ports, v4, v6)
	if err != nil {
		return err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	var next windows.Handle
	if len(filters) > 0 {
		if next, err = wfpOpenDynamic(); err != nil {
			return err
		}
		if err := wfpInstallLateral(next, filters); err != nil {
			wfpClose(next)
			return err
		}
	}
	if w.engine != 0 {
		wfpClose(w.engine)
	}
	w.engine = next
	return nil
}

func wfpInstallLateral(h windows.Handle, filters []wfpLateralFilter) error {
	if err := wfpCall(procTransactionBegin, uintptr(h), 0); err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_, _, _ = procTransactionAbort.Call(uintptr(h))
		}
	}()
	key, err := windows.GenerateGUID()
	if err != nil {
		return err
	}
	sublayerKey := wfpGUID(key)
	slName, _ := windows.UTF16PtrFromString("SIEM lateral movement block")
	sublayer := &fwpmSublayer0{SubLayerKey: sublayerKey, DisplayData: fwpmDisplayData0{Name: slName},
		Weight: wfpSublayerWeight}
	err = wfpCall(procSubLayerAdd, uintptr(h), uintptr(unsafe.Pointer(sublayer)), 0)
	runtime.KeepAlive(sublayer)
	runtime.KeepAlive(slName)
	if err != nil {
		return err
	}
	for i := range filters {
		if err := wfpAddLateralFilter(h, sublayerKey, &filters[i]); err != nil {
			return err
		}
	}
	if err := wfpCall(procTransactionCommit, uintptr(h)); err != nil {
		return err
	}
	committed = true
	return nil
}

func wfpAddLateralFilter(h windows.Handle, sublayer wfpGUID, f *wfpLateralFilter) error {
	name, _ := windows.UTF16PtrFromString(f.Name)
	conds := f.Conds
	last := &conds[len(conds)-1]
	if f.V4 != nil {
		last.Value = fwpValue0{Type: fwpV4AddrMask, Value: uintptr(unsafe.Pointer(f.V4))}
	} else if f.V6 != nil {
		last.Value = fwpValue0{Type: fwpV6AddrMask, Value: uintptr(unsafe.Pointer(f.V6))}
	}
	action, weight := uint32(fwpActionBlock), uintptr(lateralBlockWeight)
	if f.Permit {
		action, weight = fwpActionPermit, lateralPermitWeight
	}
	filter := &fwpmFilter0{
		DisplayData:         fwpmDisplayData0{Name: name},
		LayerKey:            f.Layer,
		SubLayerKey:         sublayer,
		Weight:              fwpValue0{Type: fwpUint8, Value: weight},
		NumFilterConditions: uint32(len(conds)),
		FilterCondition:     &conds[0],
		Action:              fwpmAction0{Type: action},
	}
	var id uint64
	err := wfpCall(procFilterAdd, uintptr(h), uintptr(unsafe.Pointer(filter)), 0, uintptr(unsafe.Pointer(&id)))
	runtime.KeepAlive(filter)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(name)
	runtime.KeepAlive(f)
	return err
}
