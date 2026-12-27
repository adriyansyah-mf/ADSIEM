//go:build windows

package main

import (
	"golang.org/x/sys/windows/registry"

	"github.com/siem-platform/agent/internal/credguard"
	"github.com/siem-platform/agent/internal/devcontrol"
)

// policyCleanup undoes the Removable Storage Access policies and the
// credential settings the agent set (uninstall).
func policyCleanup(stateDir string) {
	if stateDir == "" {
		return
	}
	restorePolicies(stateDir, devcontrol.Registry{Root: registry.LOCAL_MACHINE}, credguard.Registry{Root: registry.LOCAL_MACHINE})
}
