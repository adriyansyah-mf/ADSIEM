package firewall

import (
	"net"
	"os"
	"testing"
)

// TestMain: the guard refuses to block the host's own addresses. Tests run on
// machines with arbitrary ones (a CI runner's 10.1.0.x, docker0's 172.17.0.1),
// so they start with none; a test that needs some sets them with stubSelf.
func TestMain(m *testing.M) {
	interfaceAddrs = func() ([]net.Addr, error) { return nil, nil }
	os.Exit(m.Run())
}
