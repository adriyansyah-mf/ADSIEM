//go:build !windows

package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/siem-platform/agent/internal/config"
	"github.com/siem-platform/agent/internal/devcontrol"
	"github.com/siem-platform/agent/internal/policy"
)

// startDeviceControl: on Linux usb_storage read_only is a udev rule; the
// other device settings are Windows only.
func startDeviceControl(ctx context.Context, _ *config.Config, pol *policy.Store, _ func(logType, line string)) {
	go func() {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		last := ""
		for {
			mode := pol.Current().Settings.USBStorage
			if mode != last {
				if err := devcontrol.LinuxReadOnly(mode == "read_only"); err != nil {
					slog.Warn("usb read-only rule", "err", err)
				} else {
					last = mode
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}
