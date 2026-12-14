//go:build !windows && !linux

package drivers

// LoadedDrivers: Linux kernel modules are not checked (only Windows).
func LoadedDrivers() ([]string, error) { return nil, ErrUnsupported }

// DisableService is Windows only.
func DisableService(string) (string, error) { return "", ErrUnsupported }

type noRegistry struct{}

// NewRegistry is Windows only: every call fails with ErrUnsupported.
func NewRegistry() Registry { return noRegistry{} }

func (noRegistry) Get() (uint32, bool, error) { return 0, false, ErrUnsupported }
func (noRegistry) Set(uint32) error           { return ErrUnsupported }
func (noRegistry) Delete() error              { return ErrUnsupported }

// Resolve is the identity off Windows.
func Resolve(p string) string { return p }
