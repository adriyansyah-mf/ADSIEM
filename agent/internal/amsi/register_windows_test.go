//go:build windows

package amsi

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

func scratch(t *testing.T) string {
	p := `Software\SIEMAgentTest\amsi` + strconv.FormatInt(time.Now().UnixNano(), 10) + `\`
	t.Cleanup(func() {
		r := &Registrar{Root: registry.CURRENT_USER}
		r.deleteTree(strings.TrimSuffix(p, `\`))
		k, err := registry.OpenKey(registry.CURRENT_USER, `Software\SIEMAgentTest`, registry.QUERY_VALUE)
		if err == nil {
			k.Close()
			registry.DeleteKey(registry.CURRENT_USER, `Software\SIEMAgentTest`) // only when empty
		}
	})
	return p
}

func value(t *testing.T, key, name string) string {
	k, err := registry.OpenKey(registry.CURRENT_USER, key, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue(name)
	return v
}

func TestRegistrarInstallsUpdatesAndRemoves(t *testing.T) {
	dir := t.TempDir()
	prefix := scratch(t)
	r := &Registrar{Dir: dir, DLL: []byte("MZ version one"), Root: registry.CURRENT_USER, Prefix: prefix}
	changed, err := r.Install()
	if err != nil || !changed {
		t.Fatalf("install: %v %v", changed, err)
	}
	p1 := r.dllPath()
	if b, _ := os.ReadFile(p1); string(b) != "MZ version one" {
		t.Fatalf("dll: %q", b)
	}
	if got := value(t, prefix+keyCLSID+`\InprocServer32`, ""); got != p1 {
		t.Fatalf("InprocServer32 = %q", got)
	}
	if value(t, prefix+keyCLSID+`\InprocServer32`, "ThreadingModel") != "Both" || value(t, prefix+keyProviders, "") != displayName {
		t.Fatal("registration incomplete")
	}
	if changed, err := r.Install(); err != nil || changed {
		t.Fatalf("second install changed something: %v %v", changed, err)
	}
	// someone points the class at another DLL: put back, reported as a change
	k, _ := registry.OpenKey(registry.CURRENT_USER, prefix+keyCLSID+`\InprocServer32`, registry.SET_VALUE)
	k.SetStringValue("", `C:\Users\Public\evil.dll`)
	k.Close()
	if changed, _ := r.Install(); !changed || value(t, prefix+keyCLSID+`\InprocServer32`, "") != p1 {
		t.Fatal("a changed registration must be put back")
	}
	// an update: a new file, the old one removed
	r.DLL = []byte("MZ version two")
	if _, err := r.Install(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p1); !os.IsNotExist(err) {
		t.Fatalf("old DLL left: %v", err)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "siem_amsi-*.dll")); len(m) != 1 {
		t.Fatalf("dlls: %v", m)
	}
	removed, err := r.Uninstall()
	if err != nil || !removed {
		t.Fatalf("uninstall: %v %v", removed, err)
	}
	if value(t, prefix+keyProviders, "") != "" || value(t, prefix+keyCLSID, "") != "" {
		t.Fatal("registration left")
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "siem_amsi-*.dll")); len(m) != 0 {
		t.Fatalf("dlls left: %v", m)
	}
	if removed, _ := r.Uninstall(); removed {
		t.Fatal("nothing to remove the second time")
	}
}

func TestProcessImageOfSelf(t *testing.T) {
	exe, _ := os.Executable()
	if got := ProcessImage(uint32(os.Getpid())); !strings.EqualFold(got, exe) {
		t.Fatalf("%q vs %q", got, exe)
	}
}
