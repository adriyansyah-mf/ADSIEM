package drivers

import (
	"encoding/json"
	"fmt"
	"github.com/siem-platform/agent/internal/atomicfile"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// BlocklistLogType: lines about the Microsoft Vulnerable Driver Blocklist
// (decoders/driver_blocklist.yaml).
const BlocklistLogType = "driver_blocklist"

// BlocklistStateFile in the agent's state directory remembers the value the
// agent replaced, so turning block off gives the host its own setting back.
const BlocklistStateFile = "driver_blocklist.json"

// Registry is the blocklist's DWORD value
// (HKLM\SYSTEM\CurrentControlSet\Control\CI\Config\VulnerableDriverBlocklistEnable).
type Registry interface {
	Get() (value uint32, exists bool, err error)
	Set(value uint32) error
	Delete() error
}

// Blocklist switches Windows' Microsoft Vulnerable Driver Blocklist on while
// vulnerable_drivers is block. Windows refuses the listed drivers before they
// load from the next restart. A value of 1 that was there before the agent
// (Windows 11 22H2 and later turn it on themselves) is never changed.
type Blocklist struct {
	Reg       Registry
	StatePath string
	Push      func(logType, line string)

	mu        sync.Mutex
	lastError string
}

type blocklistState struct {
	Managed  bool   `json:"managed"`
	Previous string `json:"previous"` // "absent" or the DWORD as decimal
}

// Apply makes the value match the policy (on: block mode).
func (b *Blocklist) Apply(on bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.load()
	val, exists, err := b.Reg.Get()
	if err != nil {
		b.fail(err)
		return
	}
	switch {
	case on && !st.Managed:
		if exists && val == 1 {
			return // already on: not ours to manage
		}
		prev := "absent"
		if exists {
			prev = fmt.Sprint(val)
		}
		if err := b.Reg.Set(1); err != nil {
			b.fail(err)
			return
		}
		if err := b.save(blocklistState{Managed: true, Previous: prev}); err != nil {
			slog.Warn("drivers: blocklist state not saved", "err", err)
		}
		b.push(fmt.Sprintf("event=driver_blocklist action=enabled previous=%s reboot_required=true", prev))
	case on && st.Managed:
		if exists && val == 1 {
			return
		}
		if err := b.Reg.Set(1); err != nil {
			b.fail(err)
			return
		}
		b.push("event=driver_blocklist action=reenabled reboot_required=true")
	case !on && st.Managed:
		var err error
		if st.Previous == "absent" {
			err = b.Reg.Delete()
		} else {
			var v uint32
			if _, serr := fmt.Sscan(st.Previous, &v); serr != nil {
				v = 0
			}
			err = b.Reg.Set(v)
		}
		if err != nil {
			b.fail(err)
			return
		}
		if err := os.Remove(b.StatePath); err != nil && !os.IsNotExist(err) {
			slog.Warn("drivers: blocklist state not removed", "err", err)
		}
		b.push("event=driver_blocklist action=restored value=" + st.Previous)
	}
	b.lastError = ""
}

func (b *Blocklist) fail(err error) {
	msg := err.Error()
	if msg == b.lastError {
		return
	}
	b.lastError = msg
	slog.Warn("drivers: vulnerable driver blocklist not changed", "err", err)
	b.push(`event=driver_blocklist action=failed error="` + strings.ReplaceAll(msg, `"`, `'`) + `"`)
}

func (b *Blocklist) push(line string) {
	if b.Push != nil {
		b.Push(BlocklistLogType, line)
	}
}

func (b *Blocklist) load() blocklistState {
	var st blocklistState
	data, err := os.ReadFile(b.StatePath)
	if err == nil {
		_ = json.Unmarshal(data, &st)
	}
	return st
}

func (b *Blocklist) save(st blocklistState) error {
	data, _ := json.Marshal(st)
	if err := os.MkdirAll(filepath.Dir(b.StatePath), 0o700); err != nil {
		return err
	}
	return atomicfile.Write(b.StatePath, data, 0o600)
}
