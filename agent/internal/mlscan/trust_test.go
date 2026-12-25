package mlscan

import (
	"strings"
	"testing"

	"github.com/siem-platform/agent/internal/filetrust"
)

func TestWeigh(t *testing.T) {
	pe := func(level string, certain bool) Verdict {
		return Verdict{Kind: "pe", Engine: "ember2024_lgbm", Level: level, Certain: certain}
	}
	signed := filetrust.Info{PE: true, Status: filetrust.StatusVerified, Publisher: "Acme", Zone: filetrust.ZoneNone}
	catalog := filetrust.Info{PE: true, Status: filetrust.StatusCatalog, Zone: filetrust.ZoneNone}
	invalid := filetrust.Info{PE: true, Status: filetrust.StatusInvalid, Zone: filetrust.ZoneNone}
	downloaded := filetrust.Info{PE: true, Status: filetrust.StatusUnsigned, Zone: filetrust.ZoneInternet}
	localUnsigned := filetrust.Info{PE: true, Status: filetrust.StatusUnsigned, Zone: filetrust.ZoneNone}
	untrusted := filetrust.Info{PE: true, Status: filetrust.StatusUntrusted, Zone: filetrust.ZoneInternet}
	for _, c := range []struct {
		name        string
		in          Verdict
		info        filetrust.Info
		level       string
		certain     bool
		reasonMatch string
	}{
		{"signed malicious goes to suspicious", pe("malicious", true), signed, "suspicious", false, "signed by Acme"},
		{"signed suspicious goes to clean", pe("suspicious", false), signed, "clean", false, "signature verified"},
		{"catalog malicious goes to suspicious", pe("malicious", false), catalog, "suspicious", false, "a Windows catalog"},
		{"invalid suspicious goes up", pe("suspicious", false), invalid, "malicious", false, "does not match"},
		{"invalid malicious stays, certainty kept", pe("malicious", true), invalid, "malicious", true, ""},
		{"downloaded unsigned suspicious goes up", pe("suspicious", false), downloaded, "malicious", false, "downloaded from the internet"},
		{"local unsigned suspicious stays", pe("suspicious", false), localUnsigned, "suspicious", false, ""},
		{"untrusted chain changes nothing", pe("suspicious", false), untrusted, "suspicious", false, ""},
		{"clean never goes up", pe("clean", false), downloaded, "clean", false, ""},
		{"elf untouched", Verdict{Kind: "elf", Level: "suspicious"}, signed, "suspicious", false, ""},
		{"no lookup untouched", pe("malicious", true), filetrust.Info{}, "malicious", true, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := Weigh(c.in, c.info)
			if v.Level != c.level || v.Certain != c.certain {
				t.Fatalf("got level %s certain %v, want %s %v", v.Level, v.Certain, c.level, c.certain)
			}
			joined := strings.Join(v.Reasons, "; ")
			if c.reasonMatch == "" && len(v.Reasons) != len(c.in.Reasons) {
				t.Fatalf("unexpected reason %q", joined)
			}
			if c.reasonMatch != "" && !strings.Contains(joined, c.reasonMatch) {
				t.Fatalf("reasons %q, want ...%s...", joined, c.reasonMatch)
			}
		})
	}
}

// A signed file that scores malicious is reported as suspicious and never
// quarantined; the line carries the signature and origin.
func TestCheckerWeighsTrust(t *testing.T) {
	pe := readPE(t)
	var p pushed
	var q []string
	ch := &Checker{Model: constModel(t, 4), Push: p.push,
		Quarantine: func(path string) error { q = append(q, path); return nil },
		Mode:       func(string, string) string { return ModeBlock },
		Trust: func(string, string, []byte) filetrust.Info {
			return filetrust.Info{PE: true, Status: filetrust.StatusVerified, Publisher: "Acme", Zone: 3, HostURL: "https://h/a.exe"}
		}}
	ch.Check(`C:\d.exe`, "abc", pe, "")
	if len(q) != 0 {
		t.Fatalf("a verified file was quarantined: %q", q)
	}
	if len(p.lines) != 1 {
		t.Fatalf("lines %q", p.lines)
	}
	for _, want := range []string{"level=suspicious", `signature=verified signer="Acme" zone=3 origin_url="https://h/a.exe"`} {
		if !strings.Contains(p.lines[0], want) {
			t.Fatalf("line %q, want ...%s...", p.lines[0], want)
		}
	}

	// a signed file at suspicious is not reported at all
	p = pushed{}
	ch.Model = constModel(t, 0.5)
	ch.Check(`C:\e.exe`, "def", pe, "")
	if len(p.lines) != 0 {
		t.Fatalf("lines %q, want none", p.lines)
	}
}
