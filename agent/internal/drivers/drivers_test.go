package drivers

import (
	"errors"
	"strings"
	"testing"

	"github.com/siem-platform/agent/internal/malhash"
)

const rtcore = "01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd"

type fake struct {
	lines       []string
	quarantined []string
	disabled    []string
	disableErr  error
	quarErr     error
	mode        string
	excluded    bool
	hashes      map[string]string
}

func newGuard(f *fake) *Guard {
	set := malhash.New(malhash.ActionDetect, map[string]string{rtcore: "LOLDrivers vulnerable: RTCore64.sys"})
	return &Guard{
		Mode: func() string { return f.mode },
		Set:  func() *malhash.Set { return set },
		Push: func(logType, line string) {
			if logType != malhash.LogType {
				panic(logType)
			}
			f.lines = append(f.lines, line)
		},
		Quarantine: func(p string) error { f.quarantined = append(f.quarantined, p); return f.quarErr },
		Disable: func(p string) (string, error) {
			f.disabled = append(f.disabled, p)
			if f.disableErr != nil {
				return "", f.disableErr
			}
			return "RTCore64", nil
		},
		Excluded: func(string, string) bool { return f.excluded },
		Hash: func(p string) (string, int64, error) {
			if h, ok := f.hashes[p]; ok {
				return h, 14024, nil
			}
			return "", 0, errors.New("no such file")
		},
	}
}

func TestDetectReportsAKnownDriverOnce(t *testing.T) {
	f := &fake{mode: ModeDetect, hashes: map[string]string{`C:\Temp\RTCore64.sys`: rtcore, `C:\ok.sys`: strings.Repeat("a", 64)}}
	g := newGuard(f)
	g.Check(`C:\Temp\RTCore64.sys`, EngineLoad)
	g.Check(`C:\Temp\RTCore64.sys`, EngineSweep)
	g.Check(`C:\ok.sys`, EngineLoad)
	g.Check(`C:\gone.sys`, EngineLoad)
	if len(f.lines) != 1 {
		t.Fatalf("lines = %v", f.lines)
	}
	want := `event=known_malware action=detected trigger=driver_load label="LOLDrivers vulnerable: RTCore64.sys" sha256=` + rtcore +
		` path="C:\\Temp\\RTCore64.sys" engine=etw size=14024`
	if f.lines[0] != want {
		t.Fatalf("line\n got %s\nwant %s", f.lines[0], want)
	}
	if len(f.disabled)+len(f.quarantined) != 0 {
		t.Fatal("detect mode touched the driver")
	}
}

func TestOffChecksNothing(t *testing.T) {
	f := &fake{mode: ModeOff, hashes: map[string]string{`C:\x.sys`: rtcore}}
	newGuard(f).Check(`C:\x.sys`, EngineLoad)
	f.mode = ""
	newGuard(f).Check(`C:\x.sys`, EngineLoad)
	if len(f.lines) != 0 {
		t.Fatalf("lines = %v", f.lines)
	}
}

func TestExcludedIsNotReported(t *testing.T) {
	f := &fake{mode: ModeBlock, excluded: true, hashes: map[string]string{`C:\x.sys`: rtcore}}
	newGuard(f).Check(`C:\x.sys`, EngineLoad)
	if len(f.lines)+len(f.disabled) != 0 {
		t.Fatalf("excluded driver handled: %v %v", f.lines, f.disabled)
	}
}

func TestBlockDisablesTheServiceAndQuarantines(t *testing.T) {
	f := &fake{mode: ModeBlock, hashes: map[string]string{`C:\x.sys`: rtcore}}
	newGuard(f).Check(`C:\x.sys`, EngineSweep)
	if len(f.disabled) != 1 || len(f.quarantined) != 1 {
		t.Fatalf("disabled %v quarantined %v", f.disabled, f.quarantined)
	}
	if !strings.Contains(f.lines[0], "action=quarantined ") || !strings.Contains(f.lines[0], " engine=driver_sweep") ||
		!strings.Contains(f.lines[0], ` service="RTCore64"`) {
		t.Fatalf("line = %s", f.lines[0])
	}
}

func TestBootStartDriverIsReportedNotTouched(t *testing.T) {
	f := &fake{mode: ModeBlock, disableErr: ErrBootStart, hashes: map[string]string{`C:\x.sys`: rtcore}}
	newGuard(f).Check(`C:\x.sys`, EngineLoad)
	if len(f.quarantined) != 0 {
		t.Fatal("a boot-start driver's file was quarantined: the host may not boot")
	}
	if !strings.Contains(f.lines[0], "action=detected ") || !strings.Contains(f.lines[0], "boot-start") {
		t.Fatalf("line = %s", f.lines[0])
	}
}

func TestDisabledButNotQuarantined(t *testing.T) {
	f := &fake{mode: ModeBlock, quarErr: errors.New("access denied"), hashes: map[string]string{`C:\x.sys`: rtcore}}
	newGuard(f).Check(`C:\x.sys`, EngineLoad)
	if !strings.Contains(f.lines[0], "action=disabled ") || !strings.Contains(f.lines[0], `error="quarantine: access denied"`) {
		t.Fatalf("line = %s", f.lines[0])
	}
}

func TestNoServiceStillQuarantines(t *testing.T) {
	// loaded through NtLoadDriver with a service key removed afterwards
	f := &fake{mode: ModeBlock, disableErr: ErrNoService, hashes: map[string]string{`C:\x.sys`: rtcore}}
	newGuard(f).Check(`C:\x.sys`, EngineLoad)
	if len(f.quarantined) != 1 || !strings.Contains(f.lines[0], "action=quarantined ") {
		t.Fatalf("quarantined %v line %s", f.quarantined, f.lines[0])
	}
}

func TestReportedAgainAfterForget(t *testing.T) {
	f := &fake{mode: ModeDetect, hashes: map[string]string{`C:\x.sys`: rtcore}}
	g := newGuard(f)
	g.Check(`C:\x.sys`, EngineLoad)
	g.Forget()
	g.Check(`C:\x.sys`, EngineSweep)
	if len(f.lines) != 2 {
		t.Fatalf("lines = %v", f.lines)
	}
}

func TestSweepChecksEveryDriver(t *testing.T) {
	f := &fake{mode: ModeDetect, hashes: map[string]string{`C:\a.sys`: rtcore, `C:\b.sys`: rtcore}}
	g := newGuard(f)
	g.Sweep(func() ([]string, error) { return []string{`C:\a.sys`, `C:\b.sys`}, nil })
	if len(f.lines) != 2 {
		t.Fatalf("lines = %v", f.lines)
	}
}

func TestNormalizeImagePath(t *testing.T) {
	cases := map[string]string{
		`\SystemRoot\System32\drivers\RTCore64.sys`: `c:\windows\system32\drivers\rtcore64.sys`,
		`System32\drivers\x.sys`:                    `c:\windows\system32\drivers\x.sys`,
		`system32\DRIVERS\x.sys`:                    `c:\windows\system32\drivers\x.sys`,
		`\??\C:\Temp\x.sys`:                         `c:\temp\x.sys`,
		`"C:\Program Files\X\x.sys"`:                `c:\program files\x\x.sys`,
		`%SystemRoot%\System32\drivers\x.sys`:       `c:\windows\system32\drivers\x.sys`,
		`C:\Temp\x.sys`:                             `c:\temp\x.sys`,
		``:                                          ``,
	}
	for in, want := range cases {
		if got := NormalizePath(in, `C:\Windows`); got != want {
			t.Errorf("NormalizePath(%q) = %q, want %q", in, got, want)
		}
	}
}
