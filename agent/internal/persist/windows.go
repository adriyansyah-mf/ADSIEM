//go:build windows

package persist

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func init() {
	Expand = func(s string) string {
		if !strings.Contains(s, "%") {
			return s
		}
		if x, err := registry.ExpandString(s); err == nil {
			return x
		}
		return s
	}
}

// Unsigned reports a file that exists and carries no valid embedded
// Authenticode signature (WinVerifyTrust, no revocation check: the agent
// may be offline).
func Unsigned(path string) bool {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() {
		return false
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	data := &windows.WinTrustData{
		Size:             uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:         windows.WTD_UI_NONE,
		RevocationChecks: windows.WTD_REVOKE_NONE,
		UnionChoice:      windows.WTD_CHOICE_FILE,
		StateAction:      windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&windows.WinTrustFileInfo{
			Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
			FilePath: p,
		}),
	}
	verifyErr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	return verifyErr != nil
}

// Patterns are the Windows persistence files: the startup folders and the
// scheduled tasks (the registry comes from the registry watcher, Registry).
func Patterns(v *Vault) []Pattern {
	sysDrive := os.Getenv("SystemDrive")
	if sysDrive == "" {
		sysDrive = "C:"
	}
	programData := os.Getenv("ProgramData")
	if programData == "" {
		programData = sysDrive + `\ProgramData`
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = sysDrive + `\Windows`
	}
	startup := func(path string, prev, cur []byte) (Item, bool) {
		r := AssessFile(path, Unsigned)
		return Item{Command: path, Target: path, Reasons: r}, len(r) > 0
	}
	tasksDir := filepath.Join(sysRoot, "System32", "Tasks")
	return []Pattern{
		{Mechanism: "startup_folder", Glob: programData + `\Microsoft\Windows\Start Menu\Programs\StartUp\*`, Assess: startup},
		{Mechanism: "startup_folder", Glob: sysDrive + `\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*`, Assess: startup},
		{Mechanism: "scheduled_task", Dir: tasksDir,
			Assess: func(path string, prev, cur []byte) (Item, bool) { return assessTask(path, prev, cur) },
			Revert: func(path string, it Item, _ []byte) (string, error) {
				return disableTask(v, it, taskName(tasksDir, path))
			}},
	}
}

func taskName(dir, path string) string {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return path
	}
	return `\` + rel
}

func disableTask(v *Vault, it Item, name string) (string, error) {
	data, _ := readCapped(it.Location, maxVaultFile)
	id, err := v.Save(Record{Kind: KindTask, Mechanism: it.Mechanism, Location: it.Location, Command: it.Command,
		Task: name}, data)
	if err != nil {
		return "", err
	}
	return id, schtasks("/Change", "/TN", name, "/Disable")
}

func schtasks(args ...string) error {
	out, err := exec.Command("schtasks.exe", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks %s: %s: %w", strings.Join(args, " "), strings.TrimSpace(string(out)), err)
	}
	return nil
}

// AfterRevert: nothing to do on Windows.
func AfterRevert(string, string, bool) {}

// ─── registry ────────────────────────────────────────────────────────

func hiveOf(h string) (registry.Key, error) {
	switch h {
	case "HKLM":
		return registry.LOCAL_MACHINE, nil
	case "HKU":
		return registry.USERS, nil
	}
	return 0, fmt.Errorf("unknown hive %q", h)
}

// Registry judges a value the registry watcher saw set and, in block mode,
// deletes it or puts the previous one back (a new service is disabled).
func Registry(g *Guard, v *Vault, c RegChange) {
	if g.Off() {
		return
	}
	it, ok := AssessRegistry(c, Unsigned)
	if !ok {
		return
	}
	g.Handle(it, func() (string, error) { return revertRegistry(v, it, c) })
}

func revertRegistry(v *Vault, it Item, c RegChange) (string, error) {
	root, err := hiveOf(c.Hive)
	if err != nil {
		return "", err
	}
	if it.Mechanism == "service" && !(c.Existed && c.Old != "") {
		return disableService(v, it, root, c)
	}
	id, err := v.Save(Record{Kind: KindRegistry, Mechanism: it.Mechanism, Location: it.Location, Command: it.Command,
		Hive: c.Hive, Key: c.Key, Name: c.Name, Type: c.NewType, Value: c.New}, nil)
	if err != nil {
		return "", err
	}
	k, err := registry.OpenKey(root, c.Key, registry.SET_VALUE)
	if err != nil {
		return id, err
	}
	defer k.Close()
	if c.Existed && c.Old != "" && (c.OldType == regSZ || c.OldType == regExpandSZ) {
		return id, setString(k, c.Name, c.OldType, c.Old)
	}
	if err := k.DeleteValue(c.Name); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return id, err
	}
	return id, nil
}

func setString(k registry.Key, name string, typ uint32, val string) error {
	if typ == regExpandSZ {
		return k.SetExpandStringValue(name, val)
	}
	return k.SetStringValue(name, val)
}

// serviceKey: the service of an ImagePath (its key) or a ServiceDll (the
// key above Parameters).
func serviceKey(key string) string {
	if strings.EqualFold(filepath.Base(key), "Parameters") {
		return filepath.Dir(key)
	}
	return key
}

func disableService(v *Vault, it Item, root registry.Key, c RegChange) (string, error) {
	key := serviceKey(c.Key)
	k, err := registry.OpenKey(root, key, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return "", err
	}
	defer k.Close()
	start, _, err := k.GetIntegerValue("Start")
	if err != nil {
		start = 3 // demand start, the default of sc create
	}
	id, err := v.Save(Record{Kind: KindService, Mechanism: it.Mechanism, Location: it.Location, Command: it.Command,
		Hive: c.Hive, Key: key, Start: uint32(start)}, nil)
	if err != nil {
		return "", err
	}
	if err := k.SetDWordValue("Start", 4); err != nil { // SERVICE_DISABLED
		return id, err
	}
	stopService(filepath.Base(key))
	return id, nil
}

func stopService(name string) {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return
	}
	defer s.Close()
	s.Control(svc.Stop)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if st, err := s.Query(); err != nil || st.State == svc.Stopped {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func restorePlatform(rec Record) error {
	switch rec.Kind {
	case KindTask:
		return schtasks("/Change", "/TN", rec.Task, "/Enable")
	case KindRegistry, KindService:
		root, err := hiveOf(rec.Hive)
		if err != nil {
			return err
		}
		k, _, err := registry.CreateKey(root, rec.Key, registry.SET_VALUE)
		if err != nil {
			return err
		}
		defer k.Close()
		if rec.Kind == KindService {
			return k.SetDWordValue("Start", rec.Start)
		}
		return setString(k, rec.Name, rec.Type, rec.Value)
	}
	return fmt.Errorf("persistence restore: unknown kind %q", rec.Kind)
}
