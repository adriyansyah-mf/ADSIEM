//go:build windows

package prevent

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/siem-platform/agent/internal/authenticode"
	"golang.org/x/sys/windows"
)

// The Windows engine decides after the fact: without a kernel driver nothing
// can veto a program before it runs, so the ETW sensor (internal/winsensor)
// hands every process start to ObserveExec, and a block rule terminates the
// process right away (action=terminated: it did run, briefly). Detect rules
// only report.

// HelperEnv marks the fanotify helper process (Linux only).
const HelperEnv = "SIEM_AGENT_FANOTIFY_HELPER"

func IsHelper() bool { return false }
func RunHelper() int { return 1 }

func init() { decisionLogType = WindowsLogType }

type windowsEngine struct {
	report func(Decision)
	self   uint32

	mu     sync.RWMutex
	policy *Policy

	hashes  *hashCache
	signers *signerCache
	work    chan struct{} // bounds concurrent file reads (hash, signer: see matchBounded)
}

// startEngines: Windows has no veto before a program runs, so there is no
// pre-exec scan (the agent scans each new program as ETW reports its start).
func startEngines(report func(Decision), _ func(path, via string) bool) (engines, error) {
	return &windowsEngine{report: report, self: uint32(os.Getpid()), hashes: newHashCache(4096),
		signers: newSignerCache(4096), work: make(chan struct{}, 4)}, nil
}

func (e *windowsEngine) apply(p *Policy) {
	e.mu.Lock()
	e.policy = p
	e.mu.Unlock()
}

func (e *windowsEngine) close() {}

// observe runs off the sensor's goroutine: a hash rule reads the file.
func (e *windowsEngine) observe(ps ProcessStart) {
	e.mu.RLock()
	p := e.policy
	e.mu.RUnlock()
	if p == nil || !p.active() || ps.Image == "" || ps.PID == e.self || ps.PID <= 4 {
		return
	}
	go e.decide(p, ps)
}

func (e *windowsEngine) decide(p *Policy, ps ProcessStart) {
	c, sum, publisher := matchBounded(p, ps.Image, ps.ParentImage, e.work, e.hashes.get, e.signers.get)
	if c == nil {
		return
	}
	d := Decision{Rule: c, Engine: "etw", Path: ps.Image, Parent: ps.ParentImage, SHA256: sum,
		Comm: filepath.Base(ps.Image), PID: ps.PID, PPID: ps.PPID}
	if c.RuleType == TypeSigner {
		d.Signer = publisher
	}
	if c.block {
		if why := refuseKill(ps); why != "" {
			d.Error = why
		} else if err := terminate(ps.PID, ps.Image); err != nil {
			d.Error = err.Error()
		} else {
			d.Terminated = true
		}
	}
	if d.Error != "" {
		slog.Warn("prevent: block rule matched but the process was not terminated", "rule", c.Name,
			"image", ps.Image, "pid", ps.PID, "reason", d.Error)
	}
	e.report(d)
}

// refuseKill: never the System process, never a critical image running from
// the system directory (the guard keeps such rules detect-only, this also
// covers a hash or parent rule that happens to match one).
func refuseKill(ps ProcessStart) string {
	for _, p := range windowsProtected() {
		if strings.EqualFold(p, ps.Image) {
			return "protected Windows process " + filepath.Base(ps.Image)
		}
	}
	return ""
}

// terminate ends pid if it still runs image. The decision may come a while
// after the start (a hash rule reads the whole file, four at a time): a
// program that exited meanwhile can have its PID reused, and the process
// now behind it must not be the one terminated.
func terminate(pid uint32, image string) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return fmt.Errorf("open pid %d: %w", pid, err)
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return fmt.Errorf("pid %d: image unknown, not terminated: %w", pid, err)
	}
	if now := windows.UTF16ToString(buf[:n]); !sameImage(now, image) {
		return fmt.Errorf("pid %d now runs %s (the matched program exited, its PID reused): not terminated", pid, now)
	}
	if err := windows.TerminateProcess(h, 1); err != nil {
		return fmt.Errorf("terminate pid %d: %w", pid, err)
	}
	return nil
}

// signerCache keeps executables' Authenticode publisher by path, size and
// modification time ("" with an error for unsigned files, cached too).
type signerCache struct{ c *hashCache }

func newSignerCache(max int) *signerCache { return &signerCache{c: newHashCache(max)} }

func (s *signerCache) get(path string) (string, error) {
	return s.c.getWith(path, func(p string) (string, error) {
		sig, err := authenticode.ReadFile(p)
		if err != nil {
			return "", nil // remembered as unsigned
		}
		return sig.Publisher, nil
	})
}

// hashCache keeps executables' SHA-256 by path, size and modification time:
// the same program starts over and over.
type hashCache struct {
	mu  sync.Mutex
	max int
	m   map[string]hashEntry
}

type hashEntry struct {
	size  int64
	mtime time.Time
	sum   string
}

func newHashCache(max int) *hashCache { return &hashCache{max: max, m: map[string]hashEntry{}} }

func (h *hashCache) get(path string) (string, error) {
	return h.getWith(path, func(p string) (string, error) { return hashFile(p, 256<<20) })
}

// getWith is get with compute in place of the SHA-256.
func (h *hashCache) getWith(path string, compute func(string) (string, error)) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	key := strings.ToLower(path)
	h.mu.Lock()
	if e, ok := h.m[key]; ok && e.size == st.Size() && e.mtime.Equal(st.ModTime()) {
		h.mu.Unlock()
		return e.sum, nil
	}
	h.mu.Unlock()
	sum, err := compute(path)
	if err != nil {
		return "", err
	}
	h.mu.Lock()
	if len(h.m) >= h.max {
		h.m = map[string]hashEntry{}
	}
	h.m[key] = hashEntry{size: st.Size(), mtime: st.ModTime(), sum: sum}
	h.mu.Unlock()
	return sum, nil
}

// sameImage compares two Windows image paths: case-insensitively, without a
// `\\?\` prefix; two spellings of one path (an 8.3 short name) still match by
// file name.
func sameImage(a, b string) bool {
	norm := func(p string) string { return strings.ToLower(strings.TrimPrefix(p, `\\?\`)) }
	a, b = norm(a), norm(b)
	return a == b || filepath.Base(a) == filepath.Base(b)
}
