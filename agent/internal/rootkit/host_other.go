//go:build !linux

package rootkit

// osHost: the cross-view check is Linux's (Windows has no /proc listing to
// compare with, and its rootkits need a kernel driver this agent does not
// load to see).
func osHost() host { return nil }
