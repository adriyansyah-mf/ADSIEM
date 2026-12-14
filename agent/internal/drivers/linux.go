//go:build linux

package drivers

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Linux paths. Vars so tests can point them at a temp directory.
var (
	procModules = "/proc/modules"
	procRelease = "/proc/sys/kernel/osrelease"
	modulesRoot = "/lib/modules"
	modprobeDir = "/etc/modprobe.d"
	bootLists   = []string{"/etc/modules", "/etc/modules-load.d"}
)

// BlacklistFile is the modprobe.d file the agent owns.
const BlacklistFile = "90-siem-vulnerable-drivers.conf"

// moduleName is the kernel's name for a module file: "foo-bar.ko.zst" is
// "foo_bar" (the kernel uses underscores).
func moduleName(file string) string {
	base := filepath.Base(file)
	for _, ext := range []string{".zst", ".xz", ".gz", ".ko"} {
		base = strings.TrimSuffix(base, ext)
	}
	return strings.ReplaceAll(base, "-", "_")
}

// loadedNames reads the module names from a /proc/modules listing.
func loadedNames(r *os.File) ([]string, error) {
	var names []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		if f := strings.Fields(sc.Text()); len(f) > 0 {
			names = append(names, f[0])
		}
	}
	return names, sc.Err()
}

// LoadedDrivers lists the module files of the modules loaded now, found
// under /lib/modules/<release>.
func LoadedDrivers() ([]string, error) {
	pf, err := os.Open(procModules)
	if err != nil {
		return nil, err
	}
	loaded, err := loadedNames(pf)
	pf.Close()
	if err != nil {
		return nil, err
	}
	rel, err := os.ReadFile(procRelease)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, n := range loaded {
		want[n] = true
	}
	var paths []string
	dir := filepath.Join(modulesRoot, strings.TrimSpace(string(rel)))
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil // an unreadable folder is skipped, not the sweep
		}
		if d.IsDir() || !strings.Contains(d.Name(), ".ko") {
			return nil
		}
		if want[moduleName(d.Name())] {
			paths = append(paths, p)
		}
		return nil
	})
	return paths, err
}

// bootLoaded reports whether a boot-time list names the module.
func bootLoaded(name string) bool {
	for _, l := range bootLists {
		fi, err := os.Stat(l)
		if err != nil {
			continue
		}
		files := []string{l}
		if fi.IsDir() {
			files = nil
			ents, _ := os.ReadDir(l)
			for _, e := range ents {
				files = append(files, filepath.Join(l, e.Name()))
			}
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				if strings.ReplaceAll(line, "-", "_") == name {
					return true
				}
			}
		}
	}
	return false
}

// DisableService blacklists the module (no load on the next boot or by a
// request) and unloads it when nothing uses it. A module loaded at boot is
// reported with ErrBootStart and left in place.
func DisableService(path string) (string, error) {
	name := moduleName(path)
	if bootLoaded(name) {
		return name, ErrBootStart
	}
	if err := writeBlacklist(name, true); err != nil {
		return name, err
	}
	out, err := exec.Command("rmmod", name).CombinedOutput()
	if err != nil {
		// not loaded any more is fine; in use is reported
		if !strings.Contains(string(out), "not currently loaded") {
			return name, fmt.Errorf("rmmod %s: %v: %s", name, err, strings.TrimSpace(string(out)))
		}
	}
	return name, nil
}

// writeBlacklist adds (add) or removes the module from the agent's
// modprobe.d file, keeping the other lines; an empty file is deleted.
// ownsLine reports whether a modprobe.d line is one of the agent's lines for
// module name ("blacklist X" or "install X /bin/false"). Other lines are kept.
func ownsLine(line, name string) bool {
	f := strings.Fields(line)
	return len(f) >= 2 && (f[0] == "blacklist" || f[0] == "install") && f[1] == name
}

func writeBlacklist(name string, add bool) error {
	path := filepath.Join(modprobeDir, BlacklistFile)
	var keep []string
	if b, err := os.ReadFile(path); err == nil {
		for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
			if !ownsLine(l, name) {
				keep = append(keep, l)
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if add {
		keep = append(keep, "blacklist "+name, "install "+name+" /bin/false")
	}
	if len(keep) == 0 {
		err := os.Remove(path)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := os.MkdirAll(modprobeDir, 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(keep, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
