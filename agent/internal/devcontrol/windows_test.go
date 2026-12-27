//go:build windows

package devcontrol

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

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

func TestPoliciesOnScratchRegistry(t *testing.T) {
	prefix := `Software\SIEMAgentTest\devcontrol` + strconv.FormatInt(time.Now().UnixNano(), 10) + `\`
	t.Cleanup(func() { deleteTree(prefix) })
	r := Registry{Root: registry.CURRENT_USER, Prefix: prefix}
	var out lines
	p := &Policies{Store: r, StatePath: filepath.Join(t.TempDir(), "s.json"), Push: out.push}
	p.Apply(Settings{USB: "read_only", Portable: "block"})
	if v, ok, _ := r.Get(keyBase+`\`+classRemovableDisk, "Deny_Write"); !ok || v != 1 {
		t.Fatalf("Deny_Write = %d %v (%q)", v, ok, out.got)
	}
	p.Apply(Settings{})
	if _, ok, _ := r.Get(keyBase+`\`+classWPD1, "Deny_Read"); ok {
		t.Fatal("left behind")
	}
}

func TestPresentRunsOnThisHost(t *testing.T) {
	for _, d := range Present() {
		t.Logf("%s %q %s", d.Class, d.Name, d.ID)
	}
}
