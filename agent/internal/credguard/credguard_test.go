package credguard

import (
	"path/filepath"
	"strings"
	"testing"
)

type memStore map[string]Value

func (m memStore) Get(key, name string) (Value, error) { return m[key+`\`+name], nil }
func (m memStore) Set(key, name string, v Value) error {
	if !v.Present {
		delete(m, key+`\`+name)
		return nil
	}
	m[key+`\`+name] = v
	return nil
}

type lines struct{ got []string }

func (l *lines) push(logType, line string) {
	if logType != LogType {
		panic(logType)
	}
	l.got = append(l.got, line)
}

func (l *lines) take() []string {
	g := l.got
	l.got = nil
	return g
}

func (l *lines) has(sub string) bool {
	for _, s := range l.got {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

var (
	ppl     = KeyLsa + `\RunAsPPL`
	cg      = KeyLsa + `\LsaCfgFlags`
	wdigest = KeyWDigest + `\UseLogonCredential`
	audit   = KeyLsassIFEO + `\AuditLevel`
)

func newGuard(t *testing.T, st memStore, env Env) (*Guard, *lines) {
	var out lines
	return &Guard{Store: st, Probe: func() Env { return env }, StatePath: filepath.Join(t.TempDir(), "credguard.json"),
		Push: out.push}, &out
}

func TestEnforceSetsWhatTheHostSupports(t *testing.T) {
	st := memStore{wdigest: {true, 1}}
	g, out := newGuard(t, st, Env{Build: 22631, VBSRunning: true})
	g.Apply(ModeEnforce)
	if st[ppl] != (Value{true, 2}) || st[cg] != (Value{true, 2}) || st[wdigest] != (Value{true, 0}) {
		t.Fatalf("store = %v", st)
	}
	if _, ok := st[audit]; ok {
		t.Fatalf("enforce set the audit level: %v", st)
	}
	if !out.has("action=hardened mode=enforce setting=lsa_protection value=2 previous=absent restart=needed") ||
		!out.has("setting=credential_guard value=2 previous=absent restart=needed") ||
		!out.has("setting=wdigest value=0 previous=1 restart=no") {
		t.Fatalf("lines = %q", out.got)
	}
	out.take()
	g.Apply(ModeEnforce)
	for _, l := range out.take() {
		if !strings.Contains(l, "action=state") {
			t.Fatalf("enforce repeated itself: %q", l)
		}
	}
}

func TestEnforceSkipsWhatTheHostCannotRun(t *testing.T) {
	st := memStore{}
	g, out := newGuard(t, st, Env{Build: 19045}) // Windows 10, no VBS
	g.Apply(ModeEnforce)
	if _, ok := st[ppl]; ok {
		t.Fatalf("RunAsPPL set on a build without the unlocked value: %v", st)
	}
	if _, ok := st[cg]; ok {
		t.Fatalf("Credential Guard set without VBS: %v", st)
	}
	if !out.has("action=unsupported mode=enforce setting=lsa_protection") ||
		!out.has("action=unsupported mode=enforce setting=credential_guard") {
		t.Fatalf("lines = %q", out.got)
	}
	out.take()
	g.Apply(ModeEnforce)
	if out.has("action=unsupported") {
		t.Fatalf("unsupported reported twice: %q", out.got)
	}
}

func TestStrongerValueIsLeftAlone(t *testing.T) {
	st := memStore{ppl: {true, 1}, cg: {true, 1}} // UEFI-locked by an admin's GPO
	g, out := newGuard(t, st, Env{Build: 22631, VBSRunning: true})
	g.Apply(ModeEnforce)
	if st[ppl] != (Value{true, 1}) || st[cg] != (Value{true, 1}) {
		t.Fatalf("store = %v", st)
	}
	if out.has("setting=lsa_protection") || out.has("setting=credential_guard") {
		t.Fatalf("lines = %q", out.got)
	}
	g.Apply(ModeOff)
	if st[ppl] != (Value{true, 1}) {
		t.Fatalf("off removed the admin's own value: %v", st)
	}
}

func TestWeakenedSettingIsSetAgainAndReported(t *testing.T) {
	st := memStore{}
	g, out := newGuard(t, st, Env{Build: 22631})
	g.Apply(ModeEnforce)
	out.take()
	st[wdigest] = Value{true, 1} // what mimikatz's misc::wdigest-style tooling does
	g.Apply(ModeEnforce)
	if st[wdigest] != (Value{true, 0}) {
		t.Fatalf("wdigest = %v", st[wdigest])
	}
	if !out.has("action=reapplied mode=enforce setting=wdigest value=0 previous=1") {
		t.Fatalf("lines = %q", out.got)
	}
	// off must not bring back the value the attacker set
	g.Apply(ModeOff)
	if st[wdigest] != (Value{true, 0}) {
		t.Fatalf("off restored the weakened value: %v", st[wdigest])
	}
}

func TestOffPutsBackWhatTheAgentChanged(t *testing.T) {
	st := memStore{wdigest: {true, 1}}
	g, out := newGuard(t, st, Env{Build: 22631, VBSRunning: true})
	g.Apply(ModeEnforce)
	st[cg] = Value{true, 1} // an admin changed it since: theirs stays
	g.Apply(ModeOff)
	if st[wdigest] != (Value{true, 1}) {
		t.Fatalf("wdigest = %v", st[wdigest])
	}
	if _, ok := st[ppl]; ok {
		t.Fatalf("RunAsPPL left behind: %v", st)
	}
	if st[cg] != (Value{true, 1}) {
		t.Fatalf("an admin's later value was overwritten: %v", st[cg])
	}
	if !out.has("action=restored setting=wdigest value=1") || !out.has("action=restored setting=lsa_protection value=absent") {
		t.Fatalf("lines = %q", out.got)
	}
	// a new guard reading the same state file has nothing left to undo
	g2, out2 := newGuard(t, st, Env{Build: 22631})
	g2.StatePath = g.StatePath
	g2.Apply(ModeOff)
	if len(out2.got) != 0 {
		t.Fatalf("second off: %q", out2.got)
	}
}

func TestAuditReportsWeakSettingsAndTurnsOnLsassAudit(t *testing.T) {
	st := memStore{wdigest: {true, 1}}
	g, out := newGuard(t, st, Env{Build: 22631, VBSRunning: true})
	g.Apply(ModeAudit)
	if st[wdigest] != (Value{true, 1}) {
		t.Fatalf("audit changed wdigest: %v", st)
	}
	if st[audit] != (Value{true, 8}) {
		t.Fatalf("AuditLevel = %v", st[audit])
	}
	if !out.has("action=weak mode=audit setting=wdigest value=1 want=0") ||
		!out.has("action=weak mode=audit setting=lsa_protection value=absent want=2") ||
		!out.has("action=hardened mode=audit setting=lsass_audit value=8 previous=absent") {
		t.Fatalf("lines = %q", out.got)
	}
	out.take()
	g.Apply(ModeAudit)
	if out.has("action=weak") || out.has("action=hardened") {
		t.Fatalf("audit repeated itself: %q", out.got)
	}
	// moving to enforce takes the audit level back out
	g.Apply(ModeEnforce)
	if _, ok := st[audit]; ok {
		t.Fatalf("AuditLevel left in enforce: %v", st)
	}
}

func TestStateLineOnChange(t *testing.T) {
	env := Env{Build: 22631, VBSRunning: true}
	var out lines
	g := &Guard{Store: memStore{}, Probe: func() Env { return env }, StatePath: filepath.Join(t.TempDir(), "s.json"), Push: out.push}
	g.Apply(ModeAudit)
	if !out.has("action=state mode=audit lsa_protection_running=false credential_guard_running=false vbs_running=true build=22631") {
		t.Fatalf("lines = %q", out.got)
	}
	out.take()
	g.Apply(ModeAudit)
	if out.has("action=state") {
		t.Fatalf("state repeated: %q", out.got)
	}
	env.LsaPPLRunning = true
	g.Apply(ModeAudit)
	if !out.has("lsa_protection_running=true") {
		t.Fatalf("lines = %q", out.got)
	}
}

func TestOffWithNothingDoneIsQuiet(t *testing.T) {
	g, out := newGuard(t, memStore{}, Env{Build: 22631})
	g.Apply(ModeOff)
	g.Apply("")
	if len(out.got) != 0 {
		t.Fatalf("lines = %q", out.got)
	}
}
