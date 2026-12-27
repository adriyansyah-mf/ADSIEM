// Package credguard turns on Windows' own protection of the credentials
// LSASS holds, without a kernel driver. Group policy credential_protection:
//
//	off      nothing (what the agent set is put back)
//	audit    weak settings are reported (WDigest keeping cleartext
//	         passwords, LSA protection or Credential Guard off where the
//	         host could run them) and LSASS audit mode is turned on, so
//	         CodeIntegrity events 3065/3066 name the LSA plug-ins and
//	         drivers that LSA protection would refuse
//	enforce  LSA protection on (RunAsPPL=2: without the UEFI lock, so off
//	         can take it back; Windows 11 22H2 and later), WDigest cleartext
//	         caching off, and Credential Guard on (LsaCfgFlags=2, no UEFI
//	         lock) where virtualization-based security already runs. A
//	         setting someone weakens again is set back and reported.
//
// LSA protection and Credential Guard take effect after a restart. A value
// already at least as strong (an administrator's UEFI-locked 1) is left
// alone, and only what the agent changed is put back, when it still holds
// what the agent wrote.
package credguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"

	"github.com/siem-platform/agent/internal/atomicfile"
)

// LogType of the agent's lines (decoders/credential_protection.yaml).
const LogType = "credential_protection"

// Modes of the group policy credential_protection.
const (
	ModeOff     = "off"
	ModeAudit   = "audit"
	ModeEnforce = "enforce"
)

// Mode normalises the policy value (empty or unknown: off).
func Mode(s string) string {
	switch s {
	case ModeAudit, ModeEnforce:
		return s
	}
	return ModeOff
}

// Registry keys under HKEY_LOCAL_MACHINE.
const (
	KeyLsa       = `SYSTEM\CurrentControlSet\Control\Lsa`
	KeyWDigest   = `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`
	KeyLsassIFEO = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\LSASS.exe`
)

// BuildUnlockedPPL is the first Windows build that knows RunAsPPL=2 (LSA
// protection without the UEFI variable): Windows 11 22H2.
const BuildUnlockedPPL = 22621

// Value is a REG_DWORD (Present false: there is none).
type Value struct {
	Present bool
	Data    uint32
}

func (v Value) String() string {
	if !v.Present {
		return "absent"
	}
	return strconv.FormatUint(uint64(v.Data), 10)
}

// Store reads and writes REG_DWORD values under HKLM.
type Store interface {
	Get(key, name string) (Value, error)
	Set(key, name string, v Value) error // v.Present false deletes it
}

// Env is what the host runs now.
type Env struct {
	Build            int
	VBSRunning       bool // virtualization-based security ("Secure System")
	CredGuardRunning bool // LsaIso.exe
	LsaPPLRunning    bool // lsass.exe is a protected process
}

// Setting is one registry value the agent manages.
type Setting struct {
	ID      string
	Key     string
	Name    string
	Want    uint32
	Mode    string // the mode that sets it
	Restart bool
	Why     string
	strong  func(Value) bool
	needs   func(Env) string // why the host cannot use it ("" can)
}

func atLeastOn(v Value) bool { return v.Present && (v.Data == 1 || v.Data == 2) }

// Settings, in the order they are applied.
var Settings = []Setting{
	{ID: "lsass_audit", Key: KeyLsassIFEO, Name: "AuditLevel", Want: 8, Mode: ModeAudit, Restart: true,
		Why:    "CodeIntegrity 3065/3066 name what LSA protection would refuse to load into LSASS",
		strong: func(v Value) bool { return v.Present && v.Data == 8 }},
	{ID: "lsa_protection", Key: KeyLsa, Name: "RunAsPPL", Want: 2, Mode: ModeEnforce, Restart: true,
		Why:    "LSASS runs as a protected process: credential dumpers cannot read its memory",
		strong: atLeastOn,
		needs: func(e Env) string {
			if e.Build < BuildUnlockedPPL {
				return "needs Windows 11 22H2 or later (RunAsPPL 2, without the UEFI lock); set it by group policy"
			}
			return ""
		}},
	{ID: "credential_guard", Key: KeyLsa, Name: "LsaCfgFlags", Want: 2, Mode: ModeEnforce, Restart: true,
		Why:    "NTLM hashes and Kerberos tickets live in the isolated LsaIso process",
		strong: atLeastOn,
		needs: func(e Env) string {
			if !e.VBSRunning {
				return "virtualization-based security is not running on this host"
			}
			return ""
		}},
	{ID: "wdigest", Key: KeyWDigest, Name: "UseLogonCredential", Want: 0, Mode: ModeEnforce,
		Why:    "WDigest keeps no cleartext password in LSASS",
		strong: func(v Value) bool { return !v.Present || v.Data == 0 }},
}

func setting(id string) (Setting, bool) {
	for _, s := range Settings {
		if s.ID == id {
			return s, true
		}
	}
	return Setting{}, false
}

// Guard keeps the settings in line with the policy.
type Guard struct {
	Store     Store
	Probe     func() Env
	StatePath string // what the agent changed, to put back
	Push      func(logType, line string)

	mu        sync.Mutex
	reported  map[string]string // weak / unsupported lines already sent
	lastState string
}

// state: setting ID -> the value before the agent set it.
type state struct {
	Previous map[string]Value `json:"previous"`
	// Held: settings found strong in this mode; weakening one is reported
	// as reapplied like one the agent set.
	Held map[string]bool `json:"held,omitempty"`
}

func (g *Guard) load() state {
	st := state{}
	if b, err := os.ReadFile(g.StatePath); err == nil {
		json.Unmarshal(b, &st)
	}
	if st.Previous == nil {
		st.Previous = map[string]Value{}
	}
	if st.Held == nil {
		st.Held = map[string]bool{}
	}
	return st
}

func (g *Guard) save(st state) error {
	if len(st.Previous) == 0 && len(st.Held) == 0 {
		err := os.Remove(g.StatePath)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	return atomicfile.Write(g.StatePath, b, 0o600)
}

func kv(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (g *Guard) push(format string, args ...any) {
	if g.Push != nil {
		g.Push(LogType, "event=credential_protection "+fmt.Sprintf(format, args...))
	}
}

// once sends a line unless the same one went out for key already.
func (g *Guard) once(key, line string) {
	if g.reported[key] == line {
		return
	}
	g.reported[key] = line
	g.push("%s", line)
}

func restart(s Setting) string {
	if s.Restart {
		return "needed"
	}
	return "no"
}

// Apply brings the settings in line with mode; it is also the periodic
// check (a setting weakened while in force is set again).
func (g *Guard) Apply(mode string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	mode = Mode(mode)
	st := g.load()
	changed := g.restore(&st, mode)
	if mode == ModeOff {
		g.reported, g.lastState = nil, ""
		if changed {
			if err := g.save(st); err != nil {
				g.push("action=failed mode=off error=%s", kv(err.Error()))
			}
		}
		return
	}
	if g.reported == nil {
		g.reported = map[string]string{}
	}
	env := Env{}
	if g.Probe != nil {
		env = g.Probe()
	}
	for _, s := range Settings {
		if s.Mode != mode {
			continue
		}
		if s.needs != nil {
			if why := s.needs(env); why != "" {
				g.once("unsupported:"+s.ID, fmt.Sprintf("action=unsupported mode=%s setting=%s why=%s", mode, s.ID, kv(why)))
				continue
			}
		}
		cur, err := g.Store.Get(s.Key, s.Name)
		if err != nil {
			g.once("failed:"+s.ID, fmt.Sprintf("action=failed mode=%s setting=%s error=%s", mode, s.ID, kv("reading: "+err.Error())))
			continue
		}
		if s.strong(cur) {
			if !st.Held[s.ID] {
				st.Held[s.ID], changed = true, true
			}
			continue
		}
		want := Value{Present: true, Data: s.Want}
		if err := g.Store.Set(s.Key, s.Name, want); err != nil {
			g.once("failed:"+s.ID, fmt.Sprintf("action=failed mode=%s setting=%s error=%s", mode, s.ID, kv(err.Error())))
			continue
		}
		delete(g.reported, "failed:"+s.ID)
		// set before, or found strong: someone weakened it since. A held
		// setting records no previous value (off would bring back theirs).
		if _, managed := st.Previous[s.ID]; managed || st.Held[s.ID] {
			g.push("action=reapplied mode=%s setting=%s value=%s previous=%s", mode, s.ID, want, cur)
		} else {
			st.Previous[s.ID] = cur
			g.push("action=hardened mode=%s setting=%s value=%s previous=%s restart=%s why=%s",
				mode, s.ID, want, cur, restart(s), kv(s.Why))
		}
		changed = true
	}
	if mode == ModeAudit {
		g.audit(env)
	}
	if changed {
		if err := g.save(st); err != nil {
			g.push("action=failed mode=%s error=%s", mode, kv("saving what was changed: "+err.Error()))
		}
	}
	line := fmt.Sprintf("action=state mode=%s lsa_protection_running=%t credential_guard_running=%t vbs_running=%t build=%d",
		mode, env.LsaPPLRunning, env.CredGuardRunning, env.VBSRunning, env.Build)
	if line != g.lastState {
		g.lastState = line
		g.push("%s", line)
	}
}

// audit reports each enforce setting the host could use but has weak, once
// per value.
func (g *Guard) audit(env Env) {
	for _, s := range Settings {
		if s.Mode != ModeEnforce {
			continue
		}
		if s.needs != nil && s.needs(env) != "" {
			continue
		}
		cur, err := g.Store.Get(s.Key, s.Name)
		if err != nil || s.strong(cur) {
			delete(g.reported, "weak:"+s.ID)
			continue
		}
		g.once("weak:"+s.ID, fmt.Sprintf("action=weak mode=audit setting=%s value=%s want=%d why=%s", s.ID, cur, s.Want, kv(s.Why)))
	}
}

// restore puts back each value the agent set for another mode than mode,
// when it still holds what the agent wrote (else theirs stays). It reports
// whether the state changed.
func (g *Guard) restore(st *state, mode string) bool {
	changed := false
	for _, s := range Settings {
		if st.Held[s.ID] && s.Mode != mode {
			delete(st.Held, s.ID)
			changed = true
		}
		prev, managed := st.Previous[s.ID]
		if !managed || s.Mode == mode {
			continue
		}
		delete(st.Previous, s.ID)
		changed = true
		cur, err := g.Store.Get(s.Key, s.Name)
		if err != nil || cur != (Value{Present: true, Data: s.Want}) {
			continue
		}
		if err := g.Store.Set(s.Key, s.Name, prev); err != nil {
			g.push("action=failed mode=restore setting=%s error=%s", s.ID, kv(err.Error()))
			continue
		}
		g.push("action=restored setting=%s value=%s restart=%s", s.ID, prev, restart(s))
	}
	for id := range st.Previous {
		if _, ok := setting(id); !ok { // from a newer agent: not ours to judge
			delete(st.Previous, id)
			changed = true
		}
	}
	return changed
}
