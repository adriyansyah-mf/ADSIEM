// Package drivers stops bring-your-own-vulnerable-driver (BYOVD): a signed
// driver with a known flaw (LOLDrivers, the known-malware set's "loldrivers"
// source) is loaded to reach the kernel and kill security products.
//
// Every driver the ETW sensor sees loaded, and every driver already loaded
// when the agent starts or the hash set changes (Sweep), is hashed and looked
// up in the known-malware set. Group policy vulnerable_drivers:
//
//   - off: nothing is checked.
//   - detect: a known driver is reported (known_malware, trigger=driver_load).
//   - block: also its service is disabled (Start=4, a stop is tried) and the
//     file quarantined, so it does not load again; and Windows' own
//     Microsoft Vulnerable Driver Blocklist is switched on (Blocklist), which
//     refuses the listed drivers before they load. A driver already in memory
//     stays there until the host restarts: unloading one is not safe from
//     user mode.
//
// A boot-start driver (Start=0) is reported, never disabled or quarantined:
// the host might not boot without it.
package drivers

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/siem-platform/agent/internal/malhash"
)

// Policy values (vulnerable_drivers).
const (
	ModeOff    = "off"
	ModeDetect = "detect"
	ModeBlock  = "block"
)

// Engines named in the line: a load the sensor saw, or a sweep of the
// drivers already loaded.
const (
	EngineLoad  = "etw"
	EngineSweep = "driver_sweep"
)

// Trigger of the known_malware line.
const Trigger = "driver_load"

var (
	// ErrBootStart: the driver's service starts at boot; it is left alone.
	ErrBootStart = errors.New("boot-start driver: left enabled so the host still boots")
	// ErrNoService: no service names the driver (loaded and its key removed).
	ErrNoService = errors.New("no service loads this driver")
	// ErrUnsupported: only Windows has this.
	ErrUnsupported = errors.New("not supported on this platform")
)

// maxFileSize: larger files are not drivers worth hashing.
const maxFileSize = 64 << 20

// maxReported bounds the reported path|sha keys (Forget clears them).
const maxReported = 5000

// Guard checks loaded drivers against the known-malware set.
type Guard struct {
	Mode func() string       // vulnerable_drivers
	Set  func() *malhash.Set // the current known-malware set
	Push func(logType, line string)
	// Quarantine locks the file away (task.QuarantineFile).
	Quarantine func(path string) error
	// Disable sets the driver's service to disabled and tries to stop it;
	// it returns the service name, ErrBootStart or ErrNoService.
	Disable func(path string) (service string, err error)
	// Excluded: the group policy's malware-scope exclusions.
	Excluded func(path, sha string) bool
	// Hash defaults to HashFile.
	Hash func(path string) (sha string, size int64, err error)

	mu       sync.Mutex
	reported map[string]bool
}

// Check looks one loaded driver up and responds as the policy says.
func (g *Guard) Check(path, engine string) {
	mode := g.Mode()
	if mode != ModeDetect && mode != ModeBlock {
		return
	}
	hash := g.Hash
	if hash == nil {
		hash = HashFile
	}
	sha, size, err := hash(path)
	if err != nil {
		slog.Debug("drivers: not hashed", "path", path, "err", err)
		return
	}
	label, ok := g.Set().Lookup(sha)
	if !ok || (g.Excluded != nil && g.Excluded(path, sha)) || !g.first(path+"|"+sha) {
		return
	}
	e := malhash.Event{Action: "detected", Trigger: Trigger, Label: label, SHA256: sha, Path: path,
		Engine: engine, Size: size}
	if mode == ModeBlock {
		g.block(&e)
	}
	slog.Warn("drivers: known vulnerable or malicious driver loaded", "path", path, "label", label, "action", e.Action)
	g.Push(malhash.LogType, e.Line())
}

// block disables the driver's service and quarantines the file; e says what
// was done.
func (g *Guard) block(e *malhash.Event) {
	svc, err := g.Disable(e.Path)
	switch {
	case errors.Is(err, ErrBootStart):
		e.Service, e.Error = svc, err.Error()
		return
	case errors.Is(err, ErrNoService):
		err = nil
	case err != nil:
		e.Error = "disable: " + err.Error()
	}
	e.Service = svc
	disabled := err == nil && svc != ""
	if qerr := g.Quarantine(e.Path); qerr != nil {
		if disabled {
			e.Action = "disabled"
		}
		if e.Error != "" {
			e.Error += "; "
		}
		e.Error += "quarantine: " + qerr.Error()
		return
	}
	e.Action = "quarantined"
}

// Sweep checks every driver loaded now (list: LoadedDrivers).
func (g *Guard) Sweep(list func() ([]string, error)) {
	if m := g.Mode(); m != ModeDetect && m != ModeBlock {
		return
	}
	paths, err := list()
	if err != nil {
		slog.Warn("drivers: loaded drivers not listed", "err", err)
		return
	}
	for _, p := range paths {
		g.Check(p, EngineSweep)
	}
}

// Forget lets every driver be reported again (the set or the policy changed).
func (g *Guard) Forget() {
	g.mu.Lock()
	g.reported = nil
	g.mu.Unlock()
}

func (g *Guard) first(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.reported == nil || len(g.reported) >= maxReported {
		g.reported = map[string]bool{}
	}
	if g.reported[key] {
		return false
	}
	g.reported[key] = true
	return true
}

// HashFile is the SHA-256 of a file of at most maxFileSize bytes.
func HashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if st.Size() > maxFileSize {
		return "", 0, errors.New("too large")
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// NormalizePath turns the forms a driver path takes (service ImagePath,
// EnumDeviceDrivers, ETW) into one lower-case DOS path: "\SystemRoot\x",
// "System32\x", "%SystemRoot%\x", "\??\C:\x" and quoted paths.
func NormalizePath(p, systemRoot string) string {
	p = strings.TrimSpace(strings.Trim(strings.TrimSpace(p), `"`))
	if p == "" {
		return ""
	}
	root := strings.TrimRight(systemRoot, `\`)
	low := strings.ToLower(p)
	switch {
	case strings.HasPrefix(low, `\??\`):
		p = p[4:]
	case strings.HasPrefix(low, `\systemroot\`):
		p = root + p[len(`\systemroot`):]
	case strings.HasPrefix(low, `%systemroot%\`):
		p = root + p[len(`%systemroot%`):]
	case strings.HasPrefix(low, `system32\`):
		p = root + `\` + p
	}
	return strings.ToLower(p)
}
