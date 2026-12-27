//go:build windows

package main

import (
	"context"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/siem-platform/agent/internal/config"
	"github.com/siem-platform/agent/internal/credguard"
	"github.com/siem-platform/agent/internal/policy"
	"github.com/siem-platform/agent/internal/task"
)

// startCredGuard keeps LSA protection, Credential Guard and WDigest in line
// with the group policy credential_protection: on every change, and every
// 10 minutes (a setting weakened in enforce is set again and reported).
func startCredGuard(ctx context.Context, cfg *config.Config, pol *policy.Store, push func(logType, line string)) {
	g := &credguard.Guard{Store: credguard.Registry{Root: registry.LOCAL_MACHINE}, Probe: credguard.Probe,
		StatePath: filepath.Join(task.StateDir(cfg), "credguard.json"), Push: push}
	kick := make(chan struct{}, 1)
	pol.OnChange(func(*policy.Policy) { // also runs it now
		select {
		case kick <- struct{}{}:
		default:
		}
	})
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-kick:
			case <-t.C:
			}
			g.Apply(pol.Current().Settings.CredentialProtection)
		}
	}()
}
