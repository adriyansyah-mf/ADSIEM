//go:build windows

package credguard

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

func TestRegistryRoundTrip(t *testing.T) {
	prefix := `Software\SIEMAgentTest\credguard` + strconv.FormatInt(time.Now().UnixNano(), 10) + `\`
	t.Cleanup(func() { deleteTree(prefix) })
	r := Registry{Root: registry.CURRENT_USER, Prefix: prefix}
	if v, err := r.Get(KeyWDigest, "UseLogonCredential"); err != nil || v.Present {
		t.Fatalf("missing key: %v %v", v, err)
	}
	if err := r.Set(KeyWDigest, "UseLogonCredential", Value{true, 1}); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.Get(KeyWDigest, "UseLogonCredential"); v != (Value{true, 1}) {
		t.Fatalf("got %v", v)
	}
	k, _ := registry.OpenKey(registry.CURRENT_USER, prefix+KeyWDigest, registry.SET_VALUE)
	k.SetStringValue("Other", "x")
	k.Close()
	if v, _ := r.Get(KeyWDigest, "Other"); v.Present {
		t.Fatalf("a string value read as a DWORD: %v", v)
	}
	if err := r.Set(KeyWDigest, "UseLogonCredential", Value{}); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.Get(KeyWDigest, "UseLogonCredential"); v.Present {
		t.Fatalf("not deleted: %v", v)
	}
}

func TestGuardOnScratchRegistry(t *testing.T) {
	prefix := `Software\SIEMAgentTest\credguard` + strconv.FormatInt(time.Now().UnixNano(), 10) + `\`
	t.Cleanup(func() { deleteTree(prefix) })
	r := Registry{Root: registry.CURRENT_USER, Prefix: prefix}
	r.Set(KeyWDigest, "UseLogonCredential", Value{true, 1})
	var out lines
	g := &Guard{Store: r, Probe: func() Env { return Env{Build: 22631} }, StatePath: filepath.Join(t.TempDir(), "s.json"), Push: out.push}
	g.Apply(ModeEnforce)
	if v, _ := r.Get(KeyLsa, "RunAsPPL"); v != (Value{true, 2}) {
		t.Fatalf("RunAsPPL = %v (%q)", v, out.got)
	}
	g.Apply(ModeOff)
	if v, _ := r.Get(KeyWDigest, "UseLogonCredential"); v != (Value{true, 1}) {
		t.Fatalf("UseLogonCredential = %v", v)
	}
	if v, _ := r.Get(KeyLsa, "RunAsPPL"); v.Present {
		t.Fatalf("RunAsPPL = %v", v)
	}
}

func TestProbeReadsThisHost(t *testing.T) {
	e := Probe()
	if e.Build < 10240 {
		t.Fatalf("build = %d", e.Build)
	}
	t.Logf("%+v", e)
}

// deleteTree removes the scratch key and everything under it.
func deleteTree(path string) {
	path = strings.TrimSuffix(path, `\`)
	if k, err := registry.OpenKey(registry.CURRENT_USER, path, registry.ENUMERATE_SUB_KEYS); err == nil {
		subs, _ := k.ReadSubKeyNames(-1)
		k.Close()
		for _, s := range subs {
			deleteTree(path + `\` + s)
		}
	}
	registry.DeleteKey(registry.CURRENT_USER, path)
}
