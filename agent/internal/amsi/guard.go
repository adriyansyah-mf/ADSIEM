package amsi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
)

// LogType of the guard's lines (decoders/amsi_provider.yaml). The verdicts
// themselves are script_scan lines (action blocked or detected).
const LogType = "amsi_provider"

// Modes of the group policy amsi_provider.
const (
	ModeOff = "off"
	ModeOn  = "on"
)

// ErrSquatted: another process holds the pipe name, so the DLL would talk
// to it instead of the agent.
var ErrSquatted = errors.New("amsi: the pipe name is held by another process")

// Installer registers the provider DLL with Windows.
type Installer interface {
	// Install writes the DLL and its registration; changed is true when
	// anything was missing or different.
	Install() (changed bool, err error)
	// Uninstall removes them; removed is true when there was something.
	Uninstall() (removed bool, err error)
}

// Guard keeps the provider in line with the policy: the pipe server runs
// and the DLL is registered while on; a registration someone removed is put
// back and reported.
type Guard struct {
	Inst      Installer
	Serve     func(ctx context.Context) error // the pipe server, until ctx ends
	Push      func(logType, line string)
	Available bool // the agent carries the DLL (ProviderDLL)

	mu        sync.Mutex
	cancel    context.CancelFunc
	running   bool
	installed bool   // registered by this agent run
	reported  string // the last failure line, sent once
	// squatted: the last server found its name taken. The registration is
	// removed then, and comes back only on a check that finds the next
	// server still running.
	squatted bool
}

func kv(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (g *Guard) push(format string, args ...any) {
	if g.Push != nil {
		g.Push(LogType, "event=amsi_provider "+fmt.Sprintf(format, args...))
	}
}

func (g *Guard) once(line string) {
	if g.reported == line {
		return
	}
	g.reported = line
	g.push("%s", line)
}

func (g *Guard) serving() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.running
}

// Apply brings the provider in line with mode; it is also the periodic
// check.
func (g *Guard) Apply(ctx context.Context, mode string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if mode != ModeOn {
		if g.cancel != nil {
			g.cancel()
			g.cancel, g.running = nil, false
		}
		g.reported = ""
		removed, err := g.Inst.Uninstall()
		g.installed = false
		if err != nil {
			g.push("action=failed mode=off error=%s", kv(err.Error()))
		} else if removed {
			g.push("action=unregistered")
		}
		return
	}
	if !g.Available {
		g.once("action=unavailable why=\"this agent build carries no provider DLL\"")
		return
	}
	// the server first: a registered DLL with nobody listening fails open,
	// but every scan would wait for the connection to fail
	if !g.running {
		sctx, cancel := context.WithCancel(ctx)
		g.cancel, g.running = cancel, true
		serve := g.Serve
		go func() {
			err := serve(sctx)
			g.mu.Lock()
			defer g.mu.Unlock()
			if sctx.Err() == nil {
				g.running = false
				g.cancel = nil
				if err != nil {
					slog.Warn("amsi: provider pipe stopped", "err", err)
					g.once(fmt.Sprintf("action=failed mode=on error=%s", kv(err.Error())))
				}
				if errors.Is(err, ErrSquatted) {
					// whoever holds the name would get every script
					g.squatted = true
					if removed, uerr := g.Inst.Uninstall(); uerr == nil && removed {
						g.push("action=unregistered why=\"another process holds the pipe name\"")
					}
					g.installed = false
				}
			}
			cancel()
		}()
		if g.squatted {
			return // register on the next check, if this server is still up
		}
	}
	changed, err := g.Inst.Install()
	if err != nil {
		g.once(fmt.Sprintf("action=failed mode=on error=%s", kv(err.Error())))
		return
	}
	g.squatted = false
	if changed {
		g.reported = ""
		if g.installed {
			g.push("action=reregistered why=\"the provider registration was removed or changed; put back\"")
		} else {
			g.push("action=registered")
		}
	}
	g.installed = true
}
