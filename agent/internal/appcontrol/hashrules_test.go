package appcontrol

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/siem-platform/agent/internal/authenticode"
)

func digestOf(m map[string]authenticode.Hashes) func(string) (authenticode.Hashes, error) {
	return func(p string) (authenticode.Hashes, error) {
		if h, ok := m[p]; ok {
			return h, nil
		}
		return authenticode.Hashes{}, errors.New("not a PE")
	}
}

func hashes(n int) authenticode.Hashes {
	return authenticode.Hashes{SHA1: fmt.Sprintf("%040X", n), SHA256: fmt.Sprintf("%064X", n)}
}

func TestLearnFileDeniesByAuthenticodeHash(t *testing.T) {
	run := &fakeRun{out: "citool"}
	c := &Controller{Dir: t.TempDir(), Run: run.run, In: Inputs{Mode: func() string { return ModeEnforce }},
		Digest: digestOf(map[string]authenticode.Hashes{`C:\Users\a\Downloads\mal.exe`: hashes(1), `C:\x\signed.exe`: hashes(2)}),
		Trusted: func(p string) bool { return p == `C:\x\signed.exe` }}
	c.LearnFile(`C:\Users\a\Downloads\mal.exe`, "ml")
	c.LearnFile(`C:\Users\a\Downloads\mal.exe`, "yara") // same file again: one rule
	c.LearnFile(`C:\x\signed.exe`, "ml")                // signed and trusted: never denied by hash
	c.LearnFile(`C:\x\notes.txt`, "yara")               // not a PE
	c.Reconcile(context.Background())
	if len(run.scripts) != 1 {
		t.Fatalf("scripts = %d", len(run.scripts))
	}
	s := run.scripts[0]
	if strings.Count(s, "Add-SiemDeny ") != 2 || !strings.Contains(s, fmt.Sprintf("'%064X'", 1)) ||
		!strings.Contains(s, fmt.Sprintf("'%040X'", 1)) || strings.Contains(s, fmt.Sprintf("%064X", 2)) {
		t.Fatalf("script:\n%s", s)
	}
	if c.Health().Rules != 1 {
		t.Fatalf("rules = %d", c.Health().Rules)
	}
}

func TestForgetFileLiftsTheDeny(t *testing.T) {
	run := &fakeRun{out: "citool"}
	p := `C:\Users\a\tool.exe`
	c := &Controller{Dir: t.TempDir(), Run: run.run, In: Inputs{Mode: func() string { return ModeEnforce }},
		Digest: digestOf(map[string]authenticode.Hashes{p: hashes(7)})}
	c.LearnFile(p, "ml")
	c.Reconcile(context.Background())
	c.ForgetFile(p) // restored by an analyst: a false positive
	c.Reconcile(context.Background())
	if len(run.scripts) != 2 || strings.Contains(run.scripts[1], fmt.Sprintf("%064X", 7)) {
		t.Fatalf("scripts = %d", len(run.scripts))
	}
	// a restarted agent remembers neither
	c2 := &Controller{Dir: c.Dir, Run: run.run, In: c.In}
	c2.Reconcile(context.Background())
	if len(run.scripts) != 2 {
		t.Fatalf("restart re-applied: %d", len(run.scripts))
	}
}

func TestLearnedHashesAreBounded(t *testing.T) {
	m := map[string]authenticode.Hashes{}
	for i := 0; i < MaxHashes+5; i++ {
		m[fmt.Sprintf(`C:\m\%d.exe`, i)] = hashes(i)
	}
	c := &Controller{Dir: t.TempDir(), Digest: digestOf(m)}
	for i := 0; i < MaxHashes+5; i++ {
		c.LearnFile(fmt.Sprintf(`C:\m\%d.exe`, i), "ml")
	}
	c.mu.Lock()
	n, first := len(c.st.Hashes), c.st.Hashes[0].SHA256
	c.mu.Unlock()
	if n != MaxHashes || first != fmt.Sprintf("%064X", 5) {
		t.Fatalf("n=%d first=%s", n, first)
	}
}

func TestHashRuleNamesAreSafe(t *testing.T) {
	p := Plan{Mode: ModeEnforce}.WithHashes([]HashRule{{Name: "a'b\r\n<c>.exe", SHA1: fmt.Sprintf("%040X", 3), SHA256: fmt.Sprintf("%064x", 3)},
		{Name: "x", SHA1: "zz-not-hex", SHA256: "CD12"}, {Name: "y", SHA1: fmt.Sprintf("%040X", 4), SHA256: "short"}})
	if len(p.Hashes) != 1 || p.Hashes[0].Name != "a'b<c>.exe" || p.Hashes[0].SHA256 != fmt.Sprintf("%064X", 3) {
		t.Fatalf("hashes = %+v", p.Hashes)
	}
	if p.Rules() != 1 {
		t.Fatalf("rules = %d", p.Rules())
	}
}

// allowAll is the shape of Windows' AllowAll.xml example policy.
const allowAll = `<?xml version="1.0" encoding="utf-8"?>
<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy">
  <VersionEx>10.0.0.0</VersionEx>
  <FileRules>
    <Allow ID="ID_ALLOW_A_1" FileName="*" />
    <Allow ID="ID_ALLOW_A_2" FileName="*" />
  </FileRules>
  <Signers />
  <SigningScenarios>
    <SigningScenario Value="131" ID="ID_SIGNINGSCENARIO_DRIVERS_1">
      <ProductSigners><FileRulesRef><FileRuleRef RuleID="ID_ALLOW_A_1" /></FileRulesRef></ProductSigners>
    </SigningScenario>
    <SigningScenario Value="12" ID="ID_SIGNINGSCENARIO_WINDOWS">
      <ProductSigners><FileRulesRef><FileRuleRef RuleID="ID_ALLOW_A_2" /></FileRulesRef></ProductSigners>
    </SigningScenario>
  </SigningScenarios>
</SiPolicy>`

// The hash part of the apply script, run by PowerShell on an AllowAll-shaped
// policy, adds Deny rules referenced from the user-mode scenario only.
func TestHashScriptEditsThePolicy(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	dir := t.TempDir()
	xml := filepath.Join(dir, "p.xml")
	os.WriteFile(xml, []byte(allowAll), 0o644)
	p := Plan{Mode: ModeEnforce}.WithHashes([]HashRule{{Name: "mal.exe", SHA1: fmt.Sprintf("%040X", 1), SHA256: fmt.Sprintf("%064X", 1)}})
	script := "$ErrorActionPreference = 'Stop'\n$xml = " + psQuote(xml) + "\n[xml]$doc = Get-Content -LiteralPath $xml -Raw\n" +
		hashScript(p) + "$doc.Save($xml)\n"
	ps1 := filepath.Join(dir, "run.ps1")
	os.WriteFile(ps1, []byte(script), 0o644)
	cmd := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-File", ps1)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, script)
	}
	b, _ := os.ReadFile(xml)
	got := string(b)
	for _, want := range []string{
		`<Deny ID="ID_DENY_SIEM_H_1_SHA1" FriendlyName="mal.exe Hash Sha1" Hash="` + fmt.Sprintf("%040X", 1) + `"`,
		`<Deny ID="ID_DENY_SIEM_H_1_SHA256" FriendlyName="mal.exe Hash Sha256" Hash="` + fmt.Sprintf("%064X", 1) + `"`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("policy lacks %s:\n%s", want, got)
		}
	}
	um := got[strings.Index(got, `Value="12"`):]
	drivers := got[strings.Index(got, `Value="131"`):strings.Index(got, `Value="12"`)]
	if !strings.Contains(um, `RuleID="ID_DENY_SIEM_H_1_SHA256"`) || strings.Contains(drivers, "ID_DENY_SIEM") {
		t.Fatalf("references:\n%s", got)
	}
	if strings.Contains(got, `xmlns=""`) {
		t.Fatalf("elements outside the policy namespace:\n%s", got)
	}
}
