//go:build windows

package firewall

import (
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// On a real (elevated) Windows host: a listener on a test port is reachable,
// the lateral block (loopback not allowed, for the test) refuses new
// connections to it, an allowed network gets through, and clearing the
// block restores it.
func TestWFPLateralBlocksAPortExceptAllowed(t *testing.T) {
	setter := newPlatformLateral()
	if setter == nil {
		t.Fatal("fwpuclnt.dll has no FwpmEngineOpen0/FwpmFilterAdd0")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	dial := func() error {
		c, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := dial(); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	t.Cleanup(func() { _ = setter.SetLateral(nil, nil, nil) })
	if err := setter.SetLateral([]uint16{port}, []string{"10.0.0.0/8"}, nil); err != nil {
		if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			t.Skip("needs an elevated test run")
		}
		t.Fatalf("SetLateral: %v", err)
	}
	if err := dial(); err == nil {
		t.Fatal("a connection from outside the allow list got through")
	}
	if err := setter.SetLateral([]uint16{port}, []string{"127.0.0.0/8"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := dial(); err != nil {
		t.Fatalf("an allowed address was blocked: %v", err)
	}
	if err := setter.SetLateral(nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := dial(); err != nil {
		t.Fatalf("not released: %v", err)
	}
}
