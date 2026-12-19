package firewall

import (
	"errors"
	"net"
	"slices"
	"testing"
	"time"
)

func TestGuardProtectsLoopbackAndUnspecified(t *testing.T) {
	g := NewGuard("", nil)

	for _, cidr := range []string{"127.0.0.1", "127.5.5.5", "0.0.0.0", "127.0.0.0/8"} {
		r := Rule{Action: ActionBlock, CIDR: cidr, Direction: DirBoth}.normalize()
		if err := g.Protect(r); err == nil {
			t.Errorf("expected guard to block %s", cidr)
		}
	}
}

func TestGuardProtectsServerIP(t *testing.T) {
	g := NewGuard("https://203.0.113.10:8443/", nil)

	r := Rule{Action: ActionBlock, CIDR: "203.0.113.10", Direction: DirBoth}.normalize()
	if err := g.Protect(r); err == nil {
		t.Fatal("expected guard to refuse blocking the SIEM server")
	}

	neighbour := Rule{Action: ActionBlock, CIDR: "203.0.113.11", Direction: DirBoth}.normalize()
	if err := g.Protect(neighbour); err != nil {
		t.Fatalf("neighbouring IP should be blockable, got %v", err)
	}
}

func TestGuardProtectsExtraIPsAndCIDRs(t *testing.T) {
	g := NewGuard("", []string{"198.51.100.7", "10.20.0.0/16"})

	direct := Rule{Action: ActionBlock, CIDR: "198.51.100.7", Direction: DirBoth}.normalize()
	if err := g.Protect(direct); err == nil {
		t.Fatal("expected explicit protected IP to be refused")
	}

	inside := Rule{Action: ActionBlock, CIDR: "10.20.30.40", Direction: DirBoth}.normalize()
	if err := g.Protect(inside); err == nil {
		t.Fatal("expected address inside protected CIDR to be refused")
	}

	outside := Rule{Action: ActionBlock, CIDR: "10.21.0.1", Direction: DirBoth}.normalize()
	if err := g.Protect(outside); err != nil {
		t.Fatalf("address outside protected CIDR should pass, got %v", err)
	}
}

func TestGuardIgnoresAllowRules(t *testing.T) {
	g := NewGuard("https://203.0.113.10/", nil)
	r := Rule{Action: ActionAllow, CIDR: "203.0.113.10", Direction: DirBoth}.normalize()
	if err := g.Protect(r); err != nil {
		t.Fatalf("allow rules must never be rejected, got %v", err)
	}
}

func TestGuardCatchesCidrContainingServer(t *testing.T) {
	g := NewGuard("", []string{"192.168.50.10"})
	r := Rule{Action: ActionBlock, CIDR: "192.168.50.0/24", Direction: DirInbound}.normalize()
	if err := g.Protect(r); err == nil {
		t.Fatal("a /24 containing a protected address must be refused")
	}
}

func TestParseHexIPv4LE(t *testing.T) {
	cases := map[string]string{
		"0102A8C0": "192.168.2.1",
		"00000000": "0.0.0.0",
		"0A000001": "1.0.0.10",
	}
	for in, want := range cases {
		ip := parseHexIPv4LE(in)
		if ip == nil {
			t.Fatalf("%s: parse failed", in)
		}
		if ip.String() != want {
			t.Errorf("%s: got %s want %s", in, ip.String(), want)
		}
	}
	if parseHexIPv4LE("zz") != nil {
		t.Error("expected nil for malformed input")
	}
}

func TestHostFromURL(t *testing.T) {
	cases := map[string]string{
		"https://siem.example.com:8443/api": "siem.example.com",
		"http://server-api:8000":            "server-api",
		"":                                  "",
		"not a url":                         "",
	}
	for in, want := range cases {
		if got := hostFromURL(in); got != want {
			t.Errorf("hostFromURL(%q)=%q want %q", in, got, want)
		}
	}
}

func TestHostNetMask(t *testing.T) {
	n := hostNet(net.ParseIP("203.0.113.5"))
	ones, bits := n.Mask.Size()
	if ones != 32 || bits != 32 {
		t.Fatalf("expected /32, got /%d of %d", ones, bits)
	}
}

// stubSelf makes the host's own addresses `addrs` for one test.
func stubSelf(t *testing.T, addrs ...string) {
	t.Helper()
	orig := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) {
		var out []net.Addr
		for _, a := range addrs {
			ip, n, err := net.ParseCIDR(a)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, &net.IPNet{IP: ip, Mask: n.Mask})
		}
		return out, nil
	}
	t.Cleanup(func() { interfaceAddrs = orig })
}

func TestGuardRefusesTheHostsOwnAddresses(t *testing.T) {
	stubSelf(t, "103.204.15.5/24", "2001:db8::5/64", "127.0.0.1/8", "fe80::1/64")
	g := NewGuard("https://192.0.2.10", nil)

	for _, cidr := range []string{"103.204.15.5", "103.204.15.0/24", "103.204.0.0/16", "2001:db8::5", "2001:db8::/32"} {
		if err := g.Protect(Rule{Action: ActionBlock, CIDR: cidr, Direction: DirBoth}.normalize()); err == nil {
			t.Errorf("expected guard to refuse blocking %s (covers this host's own address)", cidr)
		}
	}
	// the host's subnet neighbours stay blockable: only its own address is protected
	for _, cidr := range []string{"103.204.15.250", "103.204.15.4", "2001:db8::6"} {
		if err := g.Protect(Rule{Action: ActionBlock, CIDR: cidr, Direction: DirBoth}.normalize()); err != nil {
			t.Errorf("neighbour %s should be blockable, got %v", cidr, err)
		}
	}
}

func TestGuardOwnAddressesAreNotIsolationAllowEntries(t *testing.T) {
	stubSelf(t, "103.204.15.5/24")
	g := NewGuard("https://192.0.2.10", nil)
	for _, c := range g.IsolationAllow() {
		if c == "103.204.15.5/32" {
			t.Fatalf("own address leaked into the isolation allow list: %v", g.IsolationAllow())
		}
	}
}

func TestGuardRereadsOwnAddressesAfterTTLAndKeepsThemOnError(t *testing.T) {
	stubSelf(t, "198.51.100.5/24")
	g := NewGuard("", nil)
	if err := g.Protect(Rule{Action: ActionBlock, CIDR: "198.51.100.5", Direction: DirBoth}.normalize()); err == nil {
		t.Fatal("expected own address to be refused")
	}
	// the address moved (DHCP): cached until the TTL runs out, then re-read
	stubSelf(t, "198.51.100.6/24")
	g.mu.Lock()
	g.selfAt = time.Now().Add(-2 * selfTTL)
	g.mu.Unlock()
	if err := g.Protect(Rule{Action: ActionBlock, CIDR: "198.51.100.6", Direction: DirBoth}.normalize()); err == nil {
		t.Fatal("expected the new own address to be refused after the TTL")
	}
	// a failed read keeps the last list
	orig := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) { return nil, errors.New("netlink busy") }
	t.Cleanup(func() { interfaceAddrs = orig })
	g.mu.Lock()
	g.selfAt = time.Now().Add(-2 * selfTTL)
	g.mu.Unlock()
	if err := g.Protect(Rule{Action: ActionBlock, CIDR: "198.51.100.6", Direction: DirBoth}.normalize()); err == nil {
		t.Fatal("a failed interface read must keep the last known own addresses")
	}
}

// A server on the endpoint's own LAN: its subnet is protected from block
// rules, but isolation keeps only the server itself, or an isolated host
// would still reach every peer on that LAN.
func TestIsolationAllowsTheServerNotItsSubnet(t *testing.T) {
	g := NewGuard("https://192.0.2.10", []string{"198.51.100.7"})
	_, lan, _ := net.ParseCIDR("192.0.2.0/24")
	g.mu.Lock()
	g.resolved = append(g.resolved, lan) // what localNetFor adds for an on-link server
	g.serverNets = append(g.serverNets, lan)
	g.mu.Unlock()

	allow := g.IsolationAllow()
	if !slices.Contains(allow, "192.0.2.10/32") || !slices.Contains(allow, "198.51.100.7/32") || !slices.Contains(allow, "127.0.0.0/8") {
		t.Fatalf("server, configured IP and loopback must stay reachable: %v", allow)
	}
	if slices.Contains(allow, "192.0.2.0/24") {
		t.Fatalf("the server's LAN leaked into the isolation allow list: %v", allow)
	}
	if !slices.Contains(g.ProtectedCIDRs(), "192.0.2.0/24") {
		t.Fatal("the server's LAN must stay protected from block rules")
	}
	if got := g.ServerAddrs(); len(got) != 1 || got[0] != "192.0.2.10" {
		t.Fatalf("ServerAddrs = %v", got)
	}
}

// The server's last good addresses outlive a failed lookup: the dial
// fallback of an isolated host (no DNS) depends on them.
func TestServerAddrsSurviveAFailedLookup(t *testing.T) {
	orig := lookupHost
	t.Cleanup(func() { lookupHost = orig })
	lookupHost = func(string) ([]string, error) { return []string{"203.0.113.9"}, nil }
	g := NewGuard("https://siem.example", nil)
	lookupHost = func(string) ([]string, error) { return nil, errors.New("no DNS while isolated") }
	g.Refresh()
	if got := g.ServerAddrs(); len(got) != 1 || got[0] != "203.0.113.9" {
		t.Fatalf("ServerAddrs after a failed lookup = %v", got)
	}
	e := &Engine{guard: g}
	if got := e.ServerAddrsFor("SIEM.example"); len(got) != 1 {
		t.Fatalf("fallback for the server's name = %v", got)
	}
	if got := e.ServerAddrsFor("evil.example"); got != nil {
		t.Fatalf("fallback must not answer for another host: %v", got)
	}
}
