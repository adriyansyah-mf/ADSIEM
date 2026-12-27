package main

import (
	"log/slog"
	"path/filepath"

	"github.com/siem-platform/agent/internal/credguard"
	"github.com/siem-platform/agent/internal/devcontrol"
)

// restorePolicies puts back what the device and credential policies set,
// from the values saved in the state directory when the agent set them, for
// the uninstall cleanup: a removed agent must not leave USB disks read-only
// or phones blocked. A nil store is skipped.
func restorePolicies(stateDir string, dev devcontrol.Store, cg credguard.Store) {
	logLine := func(_, line string) { slog.Info("cleanup", "line", line) }
	if dev != nil {
		(&devcontrol.Policies{Store: dev, StatePath: filepath.Join(stateDir, "devcontrol.json"), Push: logLine}).
			Apply(devcontrol.Settings{})
	}
	if cg != nil {
		(&credguard.Guard{Store: cg, StatePath: filepath.Join(stateDir, "credguard.json"), Push: logLine}).
			Apply(credguard.ModeOff)
	}
}
