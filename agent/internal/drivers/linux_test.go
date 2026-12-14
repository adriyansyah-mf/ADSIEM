//go:build linux

package drivers

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestModuleName(t *testing.T) {
	for in, want := range map[string]string{
		"/lib/modules/6.1/kernel/drivers/x/foo-bar.ko":     "foo_bar",
		"/lib/modules/6.1/kernel/drivers/x/foo_bar.ko.zst": "foo_bar",
		"/lib/modules/6.1/kernel/fs/y.ko.xz":               "y",
	} {
		if got := moduleName(in); got != want {
			t.Fatalf("moduleName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoadedDriversMatchesProcModules(t *testing.T) {
	dir := t.TempDir()
	rel := "6.1.0-test"
	procModules = filepath.Join(dir, "modules")
	procRelease = filepath.Join(dir, "osrelease")
	modulesRoot = filepath.Join(dir, "lib")
	t.Cleanup(func() {
		procModules = "/proc/modules"
		procRelease = "/proc/sys/kernel/osrelease"
		modulesRoot = "/lib/modules"
	})
	os.WriteFile(procModules, []byte("foo_bar 16384 0 - Live 0x0\nunused 1 0 - Live 0x0\n"), 0o644)
	os.WriteFile(procRelease, []byte(rel+"\n"), 0o644)
	tree := filepath.Join(modulesRoot, rel, "kernel")
	os.MkdirAll(tree, 0o755)
	os.WriteFile(filepath.Join(tree, "foo-bar.ko.zst"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(tree, "other.ko"), []byte("x"), 0o644)

	got, err := LoadedDrivers()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !strings.HasSuffix(got[0], "foo-bar.ko.zst") {
		t.Fatalf("loaded = %v", got)
	}
}

func TestBlacklistAddRemoveKeepsOthers(t *testing.T) {
	modprobeDir = t.TempDir()
	t.Cleanup(func() { modprobeDir = "/etc/modprobe.d" })
	path := filepath.Join(modprobeDir, BlacklistFile)
	os.WriteFile(path, []byte("# admin line\nblacklist other\n"), 0o644)

	if err := writeBlacklist("foo_bar", true); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), "blacklist foo_bar\ninstall foo_bar /bin/false") || !strings.Contains(string(b), "blacklist other") {
		t.Fatalf("after add: %s", b)
	}
	if err := writeBlacklist("foo_bar", false); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(path)
	if strings.Contains(string(b), "foo_bar") || !strings.Contains(string(b), "blacklist other") {
		t.Fatalf("after remove: %s", b)
	}
	if err := writeBlacklist("other", false); err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(path)
	if strings.Contains(string(b), "blacklist other") || !strings.Contains(string(b), "# admin line") {
		t.Fatalf("after removing other: %s", b)
	}
	// with nothing of ours and nothing of theirs left, the file goes
	os.WriteFile(path, []byte("blacklist only\ninstall only /bin/false\n"), 0o644)
	if err := writeBlacklist("only", false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("empty file left behind")
	}
}

func TestBootLoadedFindsModulesLists(t *testing.T) {
	dir := t.TempDir()
	bootLists = []string{filepath.Join(dir, "modules")}
	t.Cleanup(func() { bootLists = []string{"/etc/modules", "/etc/modules-load.d"} })
	os.WriteFile(bootLists[0], []byte("# list\nfoo-bar\n"), 0o644)
	if !bootLoaded("foo_bar") || bootLoaded("other") {
		t.Fatal("boot list not read")
	}
	if !slices.Contains([]string{"foo_bar"}, moduleName("foo-bar.ko")) {
		t.Fatal("name mapping")
	}
}
