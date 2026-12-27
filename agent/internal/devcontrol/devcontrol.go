// Package devcontrol is device control beyond USB mass storage
// (internal/usbguard), without a driver: Windows' own Removable Storage
// Access policies, set in the registry the way Group Policy sets them.
//
//   - usb_storage read_only: every USB disk can be read, not written
//     (Removable Disks: Deny_Write).
//   - portable_devices: phones, cameras and media players over MTP/PTP
//     (Windows Portable Devices): audit reports each one connected, block
//     denies reading and writing them (Deny_Read, Deny_Write).
//   - bluetooth audit: each newly paired Bluetooth device is reported.
//     Bluetooth is never blocked: keyboards and mice use it.
//
// The policies apply to devices connected after they are set. What the
// agent set is put back when the policy turns it off, and a value someone
// removes while it is on is set again and reported. On Linux, read_only is a
// udev rule that marks every new USB block device read-only.
package devcontrol

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"sync"

	"github.com/siem-platform/agent/internal/atomicfile"
)

// LogType of the package's lines (decoders/device_control.yaml).
const LogType = "device_control"

// Registry locations (HKLM) of the Removable Storage Access policies.
const (
	keyBase            = `SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`
	classRemovableDisk = `{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}`
	classWPD1          = `{6AC27878-A6FA-4155-BA85-F98F491D4F33}`
	classWPD2          = `{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}`
)

// Settings are the group policy's device settings.
type Settings struct {
	USB       string // usb_storage: off, audit, read_only, block
	Portable  string // portable_devices: off, audit, block
	Bluetooth string // bluetooth: off, audit
}

// Store reads and writes HKLM REG_DWORD values.
type Store interface {
	Get(key, name string) (v uint32, present bool, err error)
	Set(key, name string, v uint32, present bool) error // present false deletes
}

type value struct {
	key, name string
}

// setting is a group of registry values one policy choice sets to 1.
type setting struct {
	id     string
	values []value
	on     func(Settings) bool
}

var settings = []setting{
	{id: "usb_read_only", values: []value{{keyBase + `\` + classRemovableDisk, "Deny_Write"}},
		on: func(s Settings) bool { return s.USB == "read_only" }},
	{id: "portable_block", values: []value{
		{keyBase + `\` + classWPD1, "Deny_Read"}, {keyBase + `\` + classWPD1, "Deny_Write"},
		{keyBase + `\` + classWPD2, "Deny_Read"}, {keyBase + `\` + classWPD2, "Deny_Write"}},
		on: func(s Settings) bool { return s.Portable == "block" }},
}

// prev is a value before the agent set it.
type prev struct {
	V       uint32 `json:"v"`
	Present bool   `json:"present"`
}

type state struct {
	// Previous: setting id -> "key\name" -> the value before
	Previous map[string]map[string]prev `json:"previous"`
}

// Policies keeps the registry policies in line with the settings.
type Policies struct {
	Store     Store
	StatePath string
	Push      func(logType, line string)

	mu     sync.Mutex
	failed map[string]string
}

func (p *Policies) push(format string, args ...any) {
	if p.Push != nil {
		p.Push(LogType, "event=device_control "+fmt.Sprintf(format, args...))
	}
}

func (p *Policies) load() state {
	st := state{}
	if b, err := os.ReadFile(p.StatePath); err == nil {
		json.Unmarshal(b, &st)
	}
	if st.Previous == nil {
		st.Previous = map[string]map[string]prev{}
	}
	return st
}

func (p *Policies) save(st state) {
	if len(st.Previous) == 0 {
		if err := os.Remove(p.StatePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			p.push("action=failed error=%s", strconv.Quote(err.Error()))
		}
		return
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	if err := atomicfile.Write(p.StatePath, b, 0o600); err != nil {
		p.push("action=failed error=%s", strconv.Quote("saving what was changed: "+err.Error()))
	}
}

func (p *Policies) fail(id, msg string) {
	if p.failed == nil {
		p.failed = map[string]string{}
	}
	if p.failed[id] == msg {
		return
	}
	p.failed[id] = msg
	p.push("action=failed setting=%s error=%s", id, strconv.Quote(msg))
}

// Apply sets what s turns on and puts back what it no longer does; it is
// also the periodic check.
func (p *Policies) Apply(s Settings) {
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.load()
	changed := false
	for _, set := range settings {
		before, managed := st.Previous[set.id]
		if !set.on(s) {
			if !managed {
				continue
			}
			for _, v := range set.values {
				k := v.key + `\` + v.name
				cur, present, err := p.Store.Get(v.key, v.name)
				if err != nil || !present || cur != 1 {
					continue // changed since: theirs stays
				}
				if err := p.Store.Set(v.key, v.name, before[k].V, before[k].Present); err != nil {
					p.fail(set.id, err.Error())
				}
			}
			delete(st.Previous, set.id)
			changed = true
			p.push("action=restored setting=%s", set.id)
			continue
		}
		if !managed {
			before = map[string]prev{}
		}
		applied, reapplied := false, false
		for _, v := range set.values {
			k := v.key + `\` + v.name
			cur, present, err := p.Store.Get(v.key, v.name)
			if err != nil {
				p.fail(set.id, err.Error())
				continue
			}
			if present && cur == 1 {
				if _, ok := before[k]; !ok {
					before[k] = prev{V: cur, Present: true}
				}
				continue
			}
			if err := p.Store.Set(v.key, v.name, 1, true); err != nil {
				p.fail(set.id, err.Error())
				continue
			}
			if _, ok := before[k]; ok && managed {
				reapplied = true
			} else {
				before[k] = prev{V: cur, Present: present}
				applied = true
			}
		}
		if !managed || applied || reapplied {
			st.Previous[set.id] = before
			changed = true
		}
		switch {
		case !managed || applied:
			delete(p.failed, set.id)
			p.push("action=applied setting=%s", set.id)
		case reapplied:
			p.push("action=reapplied setting=%s why=%s", set.id, strconv.Quote("the policy value had been removed or changed"))
		}
	}
	if changed {
		p.save(st)
	}
}

// Device classes the watcher reports.
const (
	ClassPortable  = "portable"
	ClassBluetooth = "bluetooth"
)

// Device is a portable device or a paired Bluetooth device.
type Device struct {
	Class string
	ID    string
	Name  string
}

// Watcher reports devices as they appear.
type Watcher struct {
	Push func(logType, line string)

	mu   sync.Mutex
	seen map[string]string // class|id -> state reported
}

// Seen takes the devices present now.
func (w *Watcher) Seen(devs []Device, s Settings) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen == nil {
		w.seen = map[string]string{}
	}
	now := map[string]bool{}
	sort.Slice(devs, func(i, j int) bool { return devs[i].Class+devs[i].ID < devs[j].Class+devs[j].ID })
	for _, d := range devs {
		mode := s.Portable
		if d.Class == ClassBluetooth {
			mode = s.Bluetooth
		}
		if mode != "audit" && mode != "block" {
			continue
		}
		k := d.Class + "|" + d.ID
		now[k] = true
		action := "connected"
		if mode == "block" && d.Class == ClassPortable {
			action = "blocked"
		}
		if w.seen[k] == action {
			continue
		}
		w.seen[k] = action
		if w.Push != nil {
			w.Push(LogType, fmt.Sprintf("event=device_control action=%s class=%s name=%s id=%s",
				action, d.Class, strconv.Quote(d.Name), strconv.Quote(d.ID)))
		}
	}
	for k := range w.seen {
		if !now[k] {
			delete(w.seen, k)
		}
	}
}
