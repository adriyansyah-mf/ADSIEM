//go:build !linux && !windows

package persist

import "errors"

// Patterns: none on this OS.
func Patterns(_ *Vault) []Pattern { return nil }

// AfterRevert: nothing on this OS.
func AfterRevert(string, string, bool) {}

func restorePlatform(rec Record) error {
	return errors.New("persistence restore: " + rec.Kind + " is not supported on this OS")
}

// Unsigned: signatures are a Windows matter.
func Unsigned(string) bool { return false }

// Registry: the registry is a Windows matter.
func Registry(*Guard, *Vault, RegChange) {}
