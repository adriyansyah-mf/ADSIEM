//go:build windows

package drivers

import (
	"strings"
	"testing"
)

// The TCP/IP driver always runs, as a file that can be hashed.
func TestLoadedDriversListsTcpip(t *testing.T) {
	paths, err := LoadedDrivers()
	if err != nil {
		t.Fatal(err)
	}
	var kernel string
	for _, p := range paths {
		if strings.HasSuffix(p, `\drivers\tcpip.sys`) {
			kernel = p
		}
	}
	if kernel == "" {
		t.Fatalf("no tcpip.sys in %d drivers: %v", len(paths), paths[:min(5, len(paths))])
	}
	if _, _, err := HashFile(kernel); err != nil {
		t.Fatalf("hash %s: %v", kernel, err)
	}
}

func TestRegistryReads(t *testing.T) {
	if _, _, err := NewRegistry().Get(); err != nil {
		t.Fatal(err)
	}
}

func TestDisableServiceFindsNoServiceForAnUnknownFile(t *testing.T) {
	if _, err := DisableService(`C:\nowhere\none.sys`); err != ErrNoService {
		t.Fatalf("err = %v", err)
	}
}
