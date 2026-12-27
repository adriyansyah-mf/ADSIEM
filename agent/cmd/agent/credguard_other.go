//go:build !windows

package main

import (
	"context"

	"github.com/siem-platform/agent/internal/config"
	"github.com/siem-platform/agent/internal/policy"
)

// startCredGuard: credential_protection is Windows only (LSASS); on Linux
// ptrace_scope is part of exploit_protection.
func startCredGuard(context.Context, *config.Config, *policy.Store, func(logType, line string)) {}
