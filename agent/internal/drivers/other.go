//go:build !windows && !linux

package drivers

// LoadedDrivers: only Windows and Linux check loaded drivers.
func LoadedDrivers() ([]string, error) { return nil, ErrUnsupported }

// DisableService is Windows and Linux only.
func DisableService(string) (string, error) { return "", ErrUnsupported }
