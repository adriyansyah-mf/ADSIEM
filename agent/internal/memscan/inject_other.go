//go:build !windows && !linux

package memscan

// InspectProcess: no process memory access on this system.
func InspectProcess(int, string) []TamperEvent { return nil }
