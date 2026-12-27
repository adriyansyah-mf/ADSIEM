package winsensor

import (
	"strconv"
	"strings"
	"time"

	"github.com/siem-platform/agent/internal/etw"
)

// .NET assemblies loaded from memory: execute-assembly (Cobalt Strike,
// Sliver), PowerShell's [Reflection.Assembly]::Load($bytes) and loaders
// that unpack a .NET payload never write it to disk. The CLR's own ETW
// provider names every module it loads: one loaded from bytes has no file
// path, only the assembly's simple name ("Seatbelt", "Rubeus").
//
// Microsoft-Windows-DotNETRuntime, Loader keyword, event 152 ModuleLoad:
// ModuleILPath, ModuleNativePath, ModuleFlags (0x4 dynamic: Reflection.Emit,
// which serializers and PowerShell itself use all day, left out). The
// property names were read from the manifest (TdhGetManifestEventInformation).

const (
	dotnetProvider   = "{E13C0D23-CCBC-4E12-931B-D9CC2EEE27E4}"
	dotnetLoaderKW   = 0x8
	dotnetModuleLoad = 152
	dotnetDynamic    = 0x4
	// LogTypeDotNet: decoders/win_etw_dotnet_assembly.yaml.
	LogTypeDotNet = "windows_etw_dotnet"
	// GroupDotNet turns the .NET loader source off (etw disable list).
	GroupDotNet = "dotnet"
	// dotnetRepeat: the same program and assembly once per window (a host
	// that loads plugins from bytes does it on every start).
	dotnetRepeat = 24 * time.Hour
)

type dotnetTracker struct {
	j    *processJoiner
	self uint32
	seen map[string]time.Time
}

func newDotNetTracker(j *processJoiner, self uint32) *dotnetTracker {
	return &dotnetTracker{j: j, self: self, seen: map[string]time.Time{}}
}

// inMemoryPath: a module path that is not a file (no directory part).
func inMemoryPath(p string) bool {
	p = strings.TrimSpace(p)
	return p != "" && !strings.ContainsAny(p, `\/`) && !strings.Contains(p, ":")
}

// moduleLoad returns a line for a module loaded from memory, "" otherwise.
func (d *dotnetTracker) moduleLoad(ev *etw.Event, now time.Time) string {
	if ev.ID != dotnetModuleLoad || ev.PID == d.self || ev.PID == 0 || ev.PID == 4 {
		return ""
	}
	il, _ := ev.Get("ModuleILPath")
	native, _ := ev.Get("ModuleNativePath")
	if !inMemoryPath(il) || (native != "" && !inMemoryPath(native)) {
		return ""
	}
	if flags, ok := number(ev, "ModuleFlags"); ok && flags&dotnetDynamic != 0 {
		return ""
	}
	image, user := d.j.owner(ev.PID)
	key := strings.ToLower(image) + "|" + strings.ToLower(il)
	if t, ok := d.seen[key]; ok && now.Sub(t) < dotnetRepeat {
		return ""
	}
	if len(d.seen) > 20000 {
		d.seen = map[string]time.Time{}
	}
	d.seen[key] = now
	return "event=dotnet_memory_assembly pid=" + strconv.FormatUint(uint64(ev.PID), 10) +
		" image=" + quoteKV(image) + " user=" + quoteKV(user) + " assembly=" + quoteKV(il)
}

func quoteKV(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", " ", "\r", " ").Replace(s)
	return `"` + s + `"`
}
