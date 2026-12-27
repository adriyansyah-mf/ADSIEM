// Package rootkit finds processes hidden from the usual listing on Linux,
// the cross-view check unhide made known: a userland rootkit (an
// LD_PRELOAD library hooking readdir) or a kernel one hooking getdents
// (Diamorphine, Reptile) drops a pid from /proc's directory listing, but the
// process still answers kill(pid, 0) and usually its /proc/<pid> entry
// still opens by name. A pid alive by signal and missing from two listings
// in a row, that is not a thread of a listed process, is reported once
// while it lives (log type evasion_detection, event hidden_process).
package rootkit

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// LogType: decoders/evasion_detection.yaml.
const LogType = "evasion_detection"

// Hidden is one process found by probing but not listed.
type Hidden struct {
	PID   int
	Comm  string // /proc/<pid>/comm when it opens ("" when hidden too)
	Exe   string // /proc/<pid>/exe target
	Tgid  int    // from /proc/<pid>/status (0 when unreadable)
	Proof string // what showed it: signal, or signal+stat
}

// Line encodes h for the decoder.
func (h Hidden) Line() string {
	return fmt.Sprintf("event=hidden_process pid=%d image=%s function=%s detail=%s trigger=sweep",
		h.PID, kv(h.Exe), kv(h.Comm), kv("found by "+h.Proof+", missing from the /proc listing"))
}

func kv(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", " ").Replace(s)
	return `"` + s + `"`
}

// host is what the check reads (tests replace it).
type host interface {
	listed() (map[int]bool, error) // pids in the /proc directory listing
	maxPID() int                   // the highest pid worth probing
	alive(pid int) bool            // kill(pid, 0) answers (EPERM counts)
	info(pid int) Hidden           // comm, exe, tgid as far as they open
}

// Find returns the hidden processes: probed alive, absent from the listing
// before and after the probe, and not a thread (a thread id answers the
// signal too but is listed only under its process's task directory).
func Find(h host) ([]Hidden, error) {
	before, err := h.listed()
	if err != nil {
		return nil, err
	}
	max := h.maxPID()
	var cand []int
	for pid := 1; pid <= max; pid++ {
		if !before[pid] && h.alive(pid) {
			cand = append(cand, pid)
		}
	}
	if len(cand) == 0 {
		return nil, nil
	}
	after, err := h.listed()
	if err != nil {
		return nil, err
	}
	var out []Hidden
	for _, pid := range cand {
		if after[pid] || !h.alive(pid) {
			continue // started or ended during the probe
		}
		in := h.info(pid)
		if in.Tgid != 0 && in.Tgid != pid && (before[in.Tgid] || after[in.Tgid]) {
			continue // a thread of a listed process
		}
		in.PID = pid
		in.Proof = "signal"
		if in.Comm != "" || in.Tgid != 0 {
			in.Proof = "signal+stat"
		}
		out = append(out, in)
	}
	return out, nil
}

// Checker runs Find every Interval and reports each hidden pid once while
// it lives.
type Checker struct {
	Push     func(logType, line string)
	Interval time.Duration // default 15 minutes

	host     host
	reported map[string]bool
}

// Check runs once and returns the new findings reported.
func (c *Checker) Check() int {
	h := c.host
	if h == nil {
		h = osHost()
	}
	if h == nil {
		return 0
	}
	found, err := Find(h)
	if err != nil {
		slog.Debug("rootkit: cross-view check skipped", "err", err)
		return 0
	}
	now := map[string]bool{}
	n := 0
	for _, f := range found {
		key := fmt.Sprintf("%d|%s|%s", f.PID, f.Comm, f.Exe)
		now[key] = true
		if c.reported[key] {
			continue
		}
		slog.Warn("rootkit: process hidden from /proc", "pid", f.PID, "comm", f.Comm, "exe", f.Exe)
		c.Push(LogType, f.Line())
		n++
	}
	c.reported = now
	return n
}

// Run checks every Interval until ctx ends. It does nothing on systems
// other than Linux.
func (c *Checker) Run(ctx context.Context) {
	if osHost() == nil && c.host == nil {
		return
	}
	if c.Interval <= 0 {
		c.Interval = 15 * time.Minute
	}
	t := time.NewTicker(c.Interval)
	defer t.Stop()
	for {
		c.Check()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
