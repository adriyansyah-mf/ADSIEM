//go:build !windows

package main

import (
	"log/slog"

	"github.com/siem-platform/agent/internal/devcontrol"
)

// policyCleanup removes the USB read-only udev rule (uninstall).
func policyCleanup(string) {
	if err := devcontrol.LinuxReadOnly(false); err != nil {
		slog.Error("cleanup: usb read-only rule", "err", err)
	}
}
