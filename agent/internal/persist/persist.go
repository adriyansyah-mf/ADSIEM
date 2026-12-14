// Package persist guards the places a program uses to start again after a
// restart, a logon or on a schedule (persistence, MITRE TA0003): Run keys,
// services, scheduled tasks and the startup folder on Windows; cron,
// systemd units, init scripts, shell profiles, ld.so.preload, udev rules
// and autostart entries on Linux.
//
// A new or changed entry is judged by what it runs, not by who wrote it:
// a script host or a download, a reverse shell, an unsigned program in a
// user-writable folder (Assess*). Group policy "persistence":
//
//	detect  report suspicious entries (persistence_guard lines)
//	block   also take them out: the value is deleted or put back, the file
//	        moved to the vault or its previous content restored, the task
//	        disabled, the service set to disabled. Each revert is kept in
//	        the vault and undone with the persistence_restore task.
//
// What was already there when the agent started is the baseline and never
// touched. Nothing here needs a kernel driver: registry notifications and
// polling (files, every few seconds).
package persist

import (
	"fmt"
	"strings"
	"sync"
)

// LogType of the lines (decoders/persistence_guard.yaml).
const LogType = "persistence_guard"

// Modes of the group policy "persistence".
const (
	ModeOff    = "off"
	ModeDetect = "detect"
	ModeBlock  = "block"
)

// Item is one persistence entry: where it is and what it runs.
type Item struct {
	Mechanism string // run_key, service, scheduled_task, startup_folder, cron, systemd, ...
	Location  string // registry value or file
	Command   string // what it runs (the value, the task's command, the suspicious line)
	Target    string // the program it starts, when known
	Reasons   []string
}

// Guard reports suspicious entries and, in block mode, reverts them.
type Guard struct {
	Mode     func() string
	Excluded func(Item) bool // the group's exclusions with scope persistence
	Push     func(logType, line string)

	mu      sync.Mutex
	seen    map[string]bool
	allowed map[string]bool
}

// Allow lets the next change at location through: what an operator put
// back with persistence_restore is not taken out again.
func (g *Guard) Allow(location string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.allowed == nil {
		g.allowed = map[string]bool{}
	}
	g.allowed[location] = true
}

func (g *Guard) allowOnce(location string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.allowed[location] {
		delete(g.allowed, location)
		return true
	}
	return false
}

// Restore undoes the revert kept as id in v (the persistence_restore task)
// and lets the entry stay.
func (g *Guard) Restore(v *Vault, id string) (Record, error) {
	rec, _, err := v.Load(id)
	if err != nil {
		return rec, err
	}
	if rec.Kind != KindService { // a service's Start is not watched: nothing to let through
		g.Allow(rec.Location)
	}
	rec, err = v.Restore(id)
	if err != nil {
		g.allowOnce(rec.Location)
	}
	return rec, err
}

// Handle reports it (Reasons set: it is suspicious) and, in block mode,
// calls revert, which returns the vault id. It reports whether the entry
// was reverted.
func (g *Guard) Handle(it Item, revert func() (string, error)) bool {
	if g == nil || len(it.Reasons) == 0 || g.allowOnce(it.Location) {
		return false
	}
	mode := ModeDetect
	if g.Mode != nil {
		mode = g.Mode()
	}
	if mode == ModeOff {
		return false
	}
	if g.Excluded != nil && g.Excluded(it) {
		return false
	}
	if mode != ModeBlock || revert == nil {
		if g.first(it.Location + "|" + it.Command) {
			g.push(Line(it, "detected", "", ""))
		}
		return false
	}
	id, err := revert()
	if err != nil {
		g.push(Line(it, "failed", id, err.Error()))
		return false
	}
	g.push(Line(it, "reverted", id, ""))
	return true
}

// Off: the policy turned the guard off (nothing needs judging).
func (g *Guard) Off() bool {
	return g == nil || g.Mode != nil && g.Mode() == ModeOff
}

func (g *Guard) first(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.seen == nil {
		g.seen = map[string]bool{}
	}
	if g.seen[key] {
		return false
	}
	if len(g.seen) > 10000 {
		g.seen = map[string]bool{}
	}
	g.seen[key] = true
	return true
}

func (g *Guard) push(line string) {
	if g.Push != nil {
		g.Push(LogType, line)
	}
}

func kv(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return `"` + s + `"`
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Line is the log line: action detected, reverted (backup = vault id) or
// failed (error).
func Line(it Item, action, backup, errMsg string) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "event=persistence_guard action=%s mechanism=%s location=%s command=%s reasons=%s",
		action, it.Mechanism, kv(it.Location), kv(clip(it.Command, 1024)), kv(strings.Join(it.Reasons, ",")))
	if it.Target != "" {
		fmt.Fprintf(&sb, " target=%s", kv(it.Target))
	}
	if backup != "" {
		fmt.Fprintf(&sb, " backup=%s", backup)
	}
	if errMsg != "" {
		fmt.Fprintf(&sb, " error=%s", kv(errMsg))
	}
	return sb.String()
}
