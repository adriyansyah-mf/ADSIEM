//go:build linux

package netwatch

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestWithExeAppendsQuotedPath(t *testing.T) {
	line := "ts=x comm=sshd action=network_connect"
	if got := withExe(line, "/dev/shm/sshd"); got != line+" exe=/dev/shm/sshd" {
		t.Fatalf("plain path: %q", got)
	}
	if got := withExe(line, "/tmp/a b/x (deleted)"); got != line+` exe="/tmp/a b/x (deleted)"` {
		t.Fatalf("path with spaces: %q", got)
	}
	if got := withExe(line, `/tmp/q"\x`); got != line+` exe="/tmp/q\"\\x"` {
		t.Fatalf("quote and backslash: %q", got)
	}
	if got := withExe(line, ""); got != line {
		t.Fatalf("no exe must leave the line alone: %q", got)
	}
	if got := withExe("", "/bin/x"); got != "" {
		t.Fatalf("a dropped event stays dropped: %q", got)
	}
}

func TestExeCacheReadsOncePerTTL(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	reads := 0
	c := newExeCache()
	c.now = func() time.Time { return now }
	c.read = func(tgid uint32) string { reads++; return "/usr/bin/p" + strings.Repeat("x", int(tgid%3)) }

	for i := 0; i < 50; i++ {
		if got := c.lookup(42); got != "/usr/bin/p" {
			t.Fatalf("lookup: %q", got)
		}
	}
	if reads != 1 {
		t.Fatalf("want 1 readlink within the TTL, got %d", reads)
	}
	now = now.Add(exeTTL + time.Second) // the PID may belong to another program now
	c.lookup(42)
	if reads != 2 {
		t.Fatalf("want a fresh readlink after the TTL, got %d", reads)
	}
	if c.lookup(0) != "" || reads != 2 {
		t.Fatal("tgid 0 must not be looked up")
	}
}

func TestExeCacheStartsOverWhenFull(t *testing.T) {
	c := newExeCache()
	c.read = func(uint32) string { return "/bin/x" }
	for i := uint32(1); i <= exeCacheMax+10; i++ {
		c.lookup(i)
	}
	if len(c.m) > exeCacheMax {
		t.Fatalf("cache grew past its cap: %d", len(c.m))
	}
}

func TestReadExeOfThisProcess(t *testing.T) {
	want, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	if got := readExe(uint32(os.Getpid())); got != want {
		t.Fatalf("readExe(self) = %q, want %q", got, want)
	}
}
