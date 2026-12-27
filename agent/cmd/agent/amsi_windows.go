//go:build windows

package main

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/siem-platform/agent/internal/amsi"
	"github.com/siem-platform/agent/internal/policy"
	"github.com/siem-platform/agent/internal/scriptscan"
)

// startAMSIProvider keeps the agent's AMSI provider in line with the group
// policy amsi_provider (on every change, and every 5 minutes: a removed
// registration is put back and reported). Scripts Windows hands it are
// judged by the script scanner before they run; script_scan block refuses
// high and critical ones.
func startAMSIProvider(ctx context.Context, pol *policy.Store, scripts *scriptscan.Scanner, push func(logType, line string)) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	srv := &amsi.Server{Judge: func(ctx context.Context, pid uint32, r amsi.Request) bool {
		jctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond) // the DLL gives up after 2 s
		defer cancel()
		return scripts.Judge(jctx, scriptscan.Script{PID: pid, Image: amsi.ProcessImage(pid), App: r.App,
			Name: r.Name, Content: amsi.Text(r.Content)})
	}}
	g := &amsi.Guard{
		Inst:      &amsi.Registrar{Dir: filepath.Dir(exe), DLL: amsi.ProviderDLL, Root: registry.LOCAL_MACHINE},
		Serve:     srv.Serve,
		Push:      push,
		Available: len(amsi.ProviderDLL) > 0,
	}
	kick := make(chan struct{}, 1)
	pol.OnChange(func(*policy.Policy) { // also runs it now
		select {
		case kick <- struct{}{}:
		default:
		}
	})
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-kick:
			case <-t.C:
			}
			g.Apply(ctx, pol.Current().Settings.AMSIProvider)
		}
	}()
}

// amsiCleanup removes the AMSI provider registration and DLL (uninstall).
func amsiCleanup() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	(&amsi.Registrar{Dir: filepath.Dir(exe), Root: registry.LOCAL_MACHINE}).Uninstall()
}
