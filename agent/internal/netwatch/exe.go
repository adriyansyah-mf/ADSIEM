//go:build linux

package netwatch

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// The kernel event carries only comm (16 bytes, the name a process gives
// itself). The worker tells programs apart by path for beaconing baselines, so
// a fake "sshd" in /dev/shm is not the real /usr/sbin/sshd's timer: each line
// gets exe=, read from /proc/<tgid>/exe in userspace. A process that already
// exited gets no exe= (the worker falls back to comm). " (deleted)" is kept:
// a program running from a deleted file is itself worth a look.

const (
	exeTTL      = 30 * time.Second // a PID can be reused; short enough to notice
	exeCacheMax = 4096             // past it the cache starts over
)

type exeEntry struct {
	path string
	at   time.Time
}

// exeCache keeps recent tgid → executable lookups: a beaconing or busy
// process connects many times a minute, one readlink per event would be waste.
// Used from the single read loop only, so it needs no lock.
type exeCache struct {
	m    map[uint32]exeEntry
	read func(tgid uint32) string
	now  func() time.Time
}

func newExeCache() *exeCache {
	return &exeCache{m: make(map[uint32]exeEntry), read: readExe, now: time.Now}
}

func readExe(tgid uint32) string {
	p, _ := os.Readlink("/proc/" + strconv.FormatUint(uint64(tgid), 10) + "/exe")
	return p
}

func (c *exeCache) lookup(tgid uint32) string {
	if tgid == 0 {
		return ""
	}
	now := c.now()
	if e, ok := c.m[tgid]; ok && now.Sub(e.at) < exeTTL {
		return e.path
	}
	if len(c.m) >= exeCacheMax {
		c.m = make(map[uint32]exeEntry)
	}
	p := c.read(tgid)
	c.m[tgid] = exeEntry{path: p, at: now}
	return p
}

// withExe appends exe= to a rendered line, quoted the way the worker's kv
// parser reads it back (\" and \\ inside quotes).
func withExe(line, exe string) string {
	if line == "" || exe == "" {
		return line
	}
	return line + " exe=" + quoteKV(exe)
}

func quoteKV(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\"=\\") {
		return s
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
