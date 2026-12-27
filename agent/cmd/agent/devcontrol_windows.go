//go:build windows

package main

import (
	"context"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/siem-platform/agent/internal/config"
	"github.com/siem-platform/agent/internal/devcontrol"
	"github.com/siem-platform/agent/internal/policy"
	"github.com/siem-platform/agent/internal/task"
)

// startDeviceControl keeps Windows' Removable Storage Access policies in
// line with usb_storage read_only and portable_devices block, and reports
// portable and Bluetooth devices as they appear (every 15 s).
func startDeviceControl(ctx context.Context, cfg *config.Config, pol *policy.Store, push func(logType, line string)) {
	p := &devcontrol.Policies{Store: devcontrol.Registry{Root: registry.LOCAL_MACHINE},
		StatePath: filepath.Join(task.StateDir(cfg), "devcontrol.json"), Push: push}
	w := &devcontrol.Watcher{Push: push}
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			s := deviceSettings(pol)
			p.Apply(s)
			w.Seen(devcontrol.Present(), s)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

func deviceSettings(pol *policy.Store) devcontrol.Settings {
	s := pol.Current().Settings
	return devcontrol.Settings{USB: s.USBStorage, Portable: s.PortableDevices, Bluetooth: s.Bluetooth}
}
