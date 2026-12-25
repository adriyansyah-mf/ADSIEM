package memscan

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/siem-platform/agent/internal/yara"
)

// Memory YARA for new risky processes. Most family rules (stealers,
// loaders, RATs, C2 implants) match the unpacked payload, which only ever
// exists in memory: on disk the file is packed or the script is obfuscated.
// Memory was scanned only on request (live response). Now a process that
// starts from a script host, a LOLBin, an Office app or a user-writable
// folder has its private memory scanned with the on-access rules twice,
// once it had time to unpack and once later; matches are memory_yara lines.

// LogTypeMemoryYara: decoders/memory_yara_match.yaml.
const LogTypeMemoryYara = "memory_yara"

// watchDelays: after the start, when the process is scanned.
var watchDelays = []time.Duration{20 * time.Second, 2 * time.Minute}

const (
	watchQueue     = 64
	watchPerMinute = 30 // new processes taken per minute; a build spawning hundreds is sampled
	watchMaxTotal  = 256 << 20
)

// riskyNames: hosts that run what attackers bring.
var riskyNames = map[string]bool{
	"powershell.exe": true, "pwsh.exe": true, "wscript.exe": true, "cscript.exe": true, "mshta.exe": true,
	"rundll32.exe": true, "regsvr32.exe": true, "msbuild.exe": true, "installutil.exe": true, "regasm.exe": true,
	"regsvcs.exe": true, "winword.exe": true, "excel.exe": true, "powerpnt.exe": true, "outlook.exe": true,
	"msaccess.exe": true, "wmic.exe": true, "msiexec.exe": true, "pwsh": true,
}

// Risky reports a program worth a memory scan when it starts.
func Risky(image string) bool {
	if image == "" {
		return false
	}
	if riskyNames[strings.ToLower(filepath.Base(strings.ReplaceAll(image, `\`, "/")))] {
		return true
	}
	l := strings.ToLower(strings.ReplaceAll(image, `\`, "/"))
	for _, part := range []string{"/appdata/local/temp/", "/downloads/", "/users/public/", "/windows/temp/", "/desktop/"} {
		if strings.Contains(l, part) {
			return true
		}
	}
	for _, pre := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/memfd:"} {
		if strings.HasPrefix(l, pre) {
			return true
		}
	}
	return strings.HasSuffix(l, " (deleted)")
}

type watchJob struct {
	pid   int
	image string
	pass  int
}

// ProcWatcher scans the private memory of new risky processes.
type ProcWatcher struct {
	Rules    func() *yara.Rules            // the on-access rules (nil or empty: nothing is scanned)
	Push     func(logType, line string)    //
	Severity func(meta []yara.Meta) string // yarascan.Severity
	RuleName func(namespace string) string // the server's rule set name
	Self     int

	once    sync.Once
	queue   chan watchJob
	mu      sync.Mutex
	taken   int
	window  time.Time
	seen    map[string]bool
	scan    func(ctx context.Context, rules *yara.Rules, pid int, lim Limits) (Result, error) // tests
	after   func(d time.Duration, f func())                                                   // tests
	started func(pid int) string                                                              // the image now, to skip a reused pid
}

func (w *ProcWatcher) init() {
	w.once.Do(func() {
		w.queue = make(chan watchJob, watchQueue)
		w.seen = map[string]bool{}
		if w.scan == nil {
			w.scan = Scan
		}
		if w.after == nil {
			w.after = func(d time.Duration, f func()) { time.AfterFunc(d, f) }
		}
		if w.started == nil {
			w.started = ProcessImage
		}
	})
}

// Offer schedules the scans of a process that just started; it never
// blocks the caller (the sensors).
func (w *ProcWatcher) Offer(pid int, image string) {
	if w == nil || pid <= 4 || pid == w.Self || !Risky(image) {
		return
	}
	w.init()
	w.mu.Lock()
	now := time.Now()
	if now.Sub(w.window) >= time.Minute {
		w.window, w.taken = now, 0
	}
	key := fmt.Sprintf("%d|%s", pid, image)
	if w.taken >= watchPerMinute || w.seen[key] {
		w.mu.Unlock()
		return
	}
	w.taken++
	if len(w.seen) > 10000 {
		w.seen = map[string]bool{}
	}
	w.seen[key] = true
	w.mu.Unlock()
	for i, d := range watchDelays {
		job := watchJob{pid: pid, image: image, pass: i + 1}
		w.after(d, func() {
			select {
			case w.queue <- job:
			default:
			}
		})
	}
}

// Run scans queued processes one at a time until ctx ends.
func (w *ProcWatcher) Run(ctx context.Context) {
	w.init()
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-w.queue:
			w.scanOne(ctx, j)
		}
	}
}

func (w *ProcWatcher) scanOne(ctx context.Context, j watchJob) {
	if w.Rules == nil {
		return
	}
	rules := w.Rules()
	if rules == nil || rules.Len() == 0 {
		return
	}
	if now := w.started(j.pid); now != "" && !strings.EqualFold(filepath.Base(now), filepath.Base(j.image)) {
		return // the pid was reused
	}
	res, err := w.scan(ctx, rules, j.pid, Limits{Chunk: 4 << 20, MaxTotal: watchMaxTotal, AnonOnly: true})
	if err != nil {
		return
	}
	reported := map[string]bool{}
	for _, m := range res.Matches {
		key := m.Namespace + "/" + m.Rule
		if reported[key] {
			continue
		}
		reported[key] = true
		sev := "high"
		if w.Severity != nil {
			sev = w.Severity(m.Meta)
		}
		name := m.Namespace
		if w.RuleName != nil {
			name = w.RuleName(m.Namespace)
		}
		strs := m.Strings
		if len(strs) > 4 {
			strs = strs[:4]
		}
		line := fmt.Sprintf("event=memory_yara_match pid=%d image=%s rule=%s namespace=%s severity=%s address=%s region=%s perms=%s kind=%s strings=%s trigger=process_start pass=%d",
			j.pid, kv(j.image), kv(m.Rule), kv(name), sev, hexAddr(m.Address), hexAddr(m.Region.Start), m.Region.Perms,
			m.Region.Kind, kv(strings.Join(strs, " | ")), j.pass)
		slog.Warn("memscan: YARA match in a new process's memory", "pid", j.pid, "image", j.image, "rule", m.Rule, "severity", sev)
		w.Push(LogTypeMemoryYara, line)
	}
}
