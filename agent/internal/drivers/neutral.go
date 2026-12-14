//go:build !windows

package drivers

// The Windows service-start registry and path resolution do not exist off
// Windows: the registry stub fails every call and Resolve is the identity.
// Both are needed on Linux too (cmd/agent calls them on every platform).

type noRegistry struct{}

// NewRegistry is Windows only: every call fails with ErrUnsupported.
func NewRegistry() Registry { return noRegistry{} }

func (noRegistry) Get() (uint32, bool, error) { return 0, false, ErrUnsupported }
func (noRegistry) Set(uint32) error           { return ErrUnsupported }
func (noRegistry) Delete() error              { return ErrUnsupported }

// Resolve is the identity off Windows.
func Resolve(p string) string { return p }
