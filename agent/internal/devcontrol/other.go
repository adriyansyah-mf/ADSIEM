//go:build !windows && !linux

package devcontrol

func LinuxReadOnly(bool) error { return nil }

func Present() []Device { return nil }
