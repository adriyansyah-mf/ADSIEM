package persist

import (
	"strings"
)

const (
	regSZ       = 1
	regExpandSZ = 2
)

// RegChange is a value the registry watcher saw set: Key under Hive (HKLM,
// or HKU with the user's SID first), Name ("" the default value); Old is
// what was there before (Existed).
type RegChange struct {
	Hive, Key, Name, Target string
	New                     string
	NewType                 uint32
	Old                     string
	OldType                 uint32
	Existed                 bool
}

// mechanismOf names the persistence a registry value belongs to; "" for
// the values that are watched but not judged here (RunMRU, BootExecute,
// flags).
func mechanismOf(key, name string) string {
	k := strings.ToLower(key)
	n := strings.ToLower(name)
	switch {
	case strings.Contains(k, `\explorer\runmru`):
		return ""
	case strings.HasSuffix(k, `\currentversion\run`), strings.HasSuffix(k, `\currentversion\runonce`),
		strings.HasSuffix(k, `\policies\explorer\run`):
		return "run_key"
	case strings.HasSuffix(k, `\winlogon`):
		if n == "shell" || n == "userinit" || n == "taskman" || n == "appsetup" {
			return "winlogon"
		}
	case strings.HasSuffix(k, `\windows nt\currentversion\windows`):
		switch n {
		case "appinit_dlls":
			return "appinit_dlls"
		case "load", "run":
			return "run_key"
		}
	case strings.Contains(k, `\image file execution options\`):
		if n == "debugger" {
			return "ifeo_debugger"
		}
	case strings.Contains(k, `\silentprocessexit\`):
		if n == "monitorprocess" {
			return "silent_process_exit"
		}
	case strings.Contains(k, `\active setup\installed components\`):
		if n == "stubpath" {
			return "active_setup"
		}
	case strings.Contains(k, `\currentcontrolset\services\`):
		if n == "imagepath" || n == "servicedll" {
			return "service"
		}
	case k == "environment" || strings.HasSuffix(k, `\environment`):
		if n == "userinitmprlogonscript" {
			return "logon_script"
		}
	}
	return ""
}

func lastElem(key string) string {
	if i := strings.LastIndex(key, `\`); i >= 0 {
		return key[i+1:]
	}
	return key
}

// AssessRegistry judges a value set in a persistence key.
func AssessRegistry(c RegChange, unsigned func(string) bool) (Item, bool) {
	mech := mechanismOf(c.Key, c.Name)
	if mech == "" || (c.NewType != regSZ && c.NewType != regExpandSZ) || strings.TrimSpace(c.New) == "" {
		return Item{}, false
	}
	if c.Existed && c.Old == c.New {
		return Item{}, false
	}
	it := Item{Mechanism: mech, Location: c.Target, Command: c.New}
	var r reasons
	switch mech {
	case "winlogon", "appinit_dlls":
		// lists: Userinit "userinit.exe,other.exe", AppInit_DLLs "a.dll b.dll"
		old := map[string]bool{}
		for _, p := range splitList(c.Old) {
			old[strings.ToLower(p)] = true
		}
		for _, p := range splitList(c.New) {
			if old[strings.ToLower(p)] {
				continue
			}
			for _, x := range AssessCommand(p, unsigned) {
				r.add(x)
			}
			if it.Target == "" {
				it.Target, _ = ProgramOf(Expand(p))
			}
		}
	default:
		if mech == "ifeo_debugger" && accessibility[strings.ToLower(lastElem(c.Key))] {
			r.add(ReasonAccessibility)
		}
		for _, x := range AssessCommand(c.New, unsigned) {
			r.add(x)
		}
		it.Target, _ = ProgramOf(Expand(c.New))
	}
	it.Reasons = r
	return it, len(r) > 0
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(c rune) bool { return c == ',' || c == ';' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
