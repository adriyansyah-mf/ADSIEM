package mlscan

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"strings"
	"testing"

	"github.com/siem-platform/agent/internal/filetrust"
	"github.com/siem-platform/agent/internal/mlscore"
)

var unsigned = filetrust.Info{PE: true, Status: filetrust.StatusUnsigned}

func TestRareMakesAnUnsignedMaliciousFileCertain(t *testing.T) {
	v := Verdict{Kind: "pe", Level: "malicious", Score: 0.95}
	got := Rare(v, unsigned, 1, true)
	if !got.Certain || got.Level != "malicious" || len(got.Reasons) != 1 ||
		!strings.Contains(got.Reasons[0], "no other host") {
		t.Fatalf("%+v", got)
	}
	if v.Certain || len(v.Reasons) != 0 {
		t.Fatal("Rare changed its argument")
	}
}

func TestRareLeavesEverythingElse(t *testing.T) {
	mal := Verdict{Kind: "pe", Level: "malicious", Score: 0.95}
	cases := map[string]struct {
		v     Verdict
		in    filetrust.Info
		hosts int
		ok    bool
	}{
		"seen on other hosts": {mal, unsigned, 2, true},
		"server unknown":      {mal, unsigned, 0, false},
		"signed":              {mal, filetrust.Info{PE: true, Status: filetrust.StatusVerified, Publisher: "X"}, 0, true},
		"no trust lookup":     {mal, filetrust.Info{}, 0, true},
		"only suspicious":     {Verdict{Kind: "pe", Level: "suspicious"}, unsigned, 0, true},
		"ELF":                 {Verdict{Kind: "elf", Level: "malicious"}, unsigned, 0, true},
		"already certain":     {Verdict{Kind: "pe", Level: "malicious", Certain: true}, unsigned, 0, true},
	}
	for name, c := range cases {
		got := Rare(c.v, c.in, c.hosts, c.ok)
		if got.Certain != c.v.Certain || len(got.Reasons) != len(c.v.Reasons) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// Through the checker: an unsigned file over the 0.1% but under the 0.01%
// threshold is quarantined when the fleet never ran it, reported only when
// it did, and the server is not asked about files Rare could not change.
func TestCheckerAsksTheFleet(t *testing.T) {
	pe := readPE(t)
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	fmt.Fprintf(w, `{"format":1,"dim":%d,"trees":[{"root":-1,"v":[4]}],"thresholds":{"fpr_1pct":0.5,"fpr_0_1pct":0.9,"fpr_0_01pct":0.99}}`, mlscore.Dim)
	w.Close()
	model, err := mlscore.LoadModel(gz.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	hosts, asked := 1, 0
	status := filetrust.StatusUnsigned
	var p pushed
	var q []string
	ch := &Checker{Model: model, Push: p.push,
		Quarantine: func(path string) error { q = append(q, path); return nil },
		Mode:       func(string, string) string { return ModeBlock },
		Trust:      func(string, string, []byte) filetrust.Info { return filetrust.Info{PE: true, Status: status} },
		Prevalence: func(string) (int, bool) { asked++; return hosts, true }}
	ch.Check(`C:\a.exe`, "a1", pe, "")
	if len(q) != 1 || !strings.Contains(p.lines[0], "action=quarantined") || !strings.Contains(p.lines[0], "no other host") {
		t.Fatalf("rare: %q %q", p.lines, q)
	}
	hosts = 5
	ch.Check(`C:\b.exe`, "b1", pe, "")
	if len(q) != 1 || !strings.Contains(p.lines[1], "action=detected") {
		t.Fatalf("common: %q %q", p.lines, q)
	}
	status = filetrust.StatusVerified
	ch.Check(`C:\c.exe`, "c1", pe, "")
	if asked != 2 {
		t.Fatalf("a signed file must not be asked about: asked=%d", asked)
	}
}

// Programs in folders whose starts are not hashed (Program Files, the
// system folders) never have sightings: 0 hosts there means unknown, and
// the fleet is not asked.
func TestCheckerDoesNotAskForUnsightedPaths(t *testing.T) {
	pe := readPE(t)
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	fmt.Fprintf(w, `{"format":1,"dim":%d,"trees":[{"root":-1,"v":[4]}],"thresholds":{"fpr_1pct":0.5,"fpr_0_1pct":0.9,"fpr_0_01pct":0.99}}`, mlscore.Dim)
	w.Close()
	model, err := mlscore.LoadModel(gz.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	var p pushed
	var q []string
	ch := &Checker{Model: model, Push: p.push,
		Quarantine: func(path string) error { q = append(q, path); return nil },
		Mode:       func(string, string) string { return ModeBlock },
		Trust:      func(string, string, []byte) filetrust.Info { return filetrust.Info{PE: true, Status: filetrust.StatusUnsigned} },
		Prevalence: func(string) (int, bool) { asked++; return 0, true },
		Sighted:    func(path string) bool { return !strings.HasPrefix(path, `C:\Program Files\`) }}
	ch.Check(`C:\Program Files\InHouse\tool.exe`, "t1", pe, "")
	if asked != 0 || len(q) != 0 || !strings.Contains(p.lines[0], "action=detected") {
		t.Fatalf("asked=%d q=%q lines=%q", asked, q, p.lines)
	}
}
