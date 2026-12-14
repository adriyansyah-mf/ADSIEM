//go:build windows

package persist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

func currentSID(t *testing.T) string {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return u.User.Sid.String()
}

// A Run value in the user's own hive (HKU\<SID>, no admin needed): block
// deletes it, the restore puts it back, a changed value gets the old one.
func TestRegistryRevertAndRestore(t *testing.T) {
	sid := currentSID(t)
	rel := `Software\SIEMAgentPersistTest\Microsoft\Windows\CurrentVersion\Run`
	key := sid + `\` + rel
	k, _, err := registry.CreateKey(registry.CURRENT_USER, rel, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		k.Close()
		for p := rel; p != "Software"; p = filepath.Dir(p) {
			registry.DeleteKey(registry.CURRENT_USER, p)
		}
	}()
	bad := `powershell -w hidden -enc SQBFAFgA`
	if err := k.SetStringValue("upd", bad); err != nil {
		t.Fatal(err)
	}
	var out lines
	g := &Guard{Mode: func() string { return ModeBlock }, Push: out.push}
	v := &Vault{Dir: t.TempDir()}
	Registry(g, v, RegChange{Hive: "HKU", Key: key, Name: "upd", Target: `HKU\` + key + `\upd`, New: bad, NewType: regSZ})
	if _, _, err := k.GetStringValue("upd"); err != registry.ErrNotExist {
		t.Fatalf("value still there: %v (%v)", err, out.got)
	}
	if len(out.got) != 1 || !strings.Contains(out.got[0], "action=reverted mechanism=run_key") {
		t.Fatalf("lines: %v", out.got)
	}
	id := out.got[0][strings.Index(out.got[0], "backup=")+len("backup="):]
	if _, err := g.Restore(v, id); err != nil {
		t.Fatal(err)
	}
	if s, _, err := k.GetStringValue("upd"); err != nil || s != bad {
		t.Fatalf("restored: %q %v", s, err)
	}

	// a hijack of an existing value gets the old value back
	good := `"C:\Program Files\Vendor\tray.exe"`
	k.SetStringValue("tray", bad)
	Registry(g, v, RegChange{Hive: "HKU", Key: key, Name: "tray", Target: `HKU\` + key + `\tray`, New: bad, NewType: regSZ,
		Old: good, OldType: regSZ, Existed: true})
	if s, _, _ := k.GetStringValue("tray"); s != good {
		t.Fatalf("old value not put back: %q (%v)", s, out.got)
	}
}

func TestUnsigned(t *testing.T) {
	if !Unsigned(os.Args[0]) {
		t.Error("the test binary is not signed")
	}
	if Unsigned(filepath.Join(t.TempDir(), "missing.exe")) {
		t.Error("a missing file counts as unsigned")
	}
}

func TestExpand(t *testing.T) {
	if got := Expand(`%SystemRoot%\x.exe`); !strings.HasSuffix(strings.ToLower(got), `\windows\x.exe`) {
		t.Errorf("Expand: %q", got)
	}
}

func TestStartupFolderPattern(t *testing.T) {
	ps := Patterns(&Vault{Dir: t.TempDir()})
	if len(ps) != 3 || ps[2].Mechanism != "scheduled_task" || !strings.HasSuffix(strings.ToLower(ps[2].Dir), `\system32\tasks`) {
		t.Fatalf("patterns: %+v", ps)
	}
	it, ok := ps[0].Assess(`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\a.vbs`, nil, []byte("x"))
	if !ok || it.Reasons[0] != ReasonUserScript {
		t.Fatalf("startup script: %+v", it)
	}
	if _, ok := ps[0].Assess(`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\desktop.ini`, nil, []byte("x")); ok {
		t.Fatal("desktop.ini judged")
	}
}
