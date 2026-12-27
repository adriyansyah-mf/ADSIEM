//go:build !windows

package main

import (
	"context"

	"github.com/siem-platform/agent/internal/policy"
	"github.com/siem-platform/agent/internal/scriptscan"
)

// startAMSIProvider: AMSI is Windows only.
func startAMSIProvider(context.Context, *policy.Store, *scriptscan.Scanner, func(logType, line string)) {}

func amsiCleanup() {}
