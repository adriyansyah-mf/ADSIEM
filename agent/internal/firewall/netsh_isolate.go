package firewall

import (
	"fmt"
	"strings"
)

// Windows isolation: the firewall profiles block both directions by default
// (IPv4 and IPv6: the policy is per profile, not per address family), and two
// allow rules keep what isolation must not cut. A block rule can't do this on
// Windows: block rules win over allow rules there, so 0.0.0.0/0 would cut the
// server too. The rule names are the ones the native isolate task uses, so
// either path releases the other's isolation.
const (
	isolateAllowOut = "SIEM-Isolate-Allow-Out"
	isolateAllowIn  = "SIEM-Isolate-Allow-In"
	// block rules win over allow rules on Windows: DNS stays closed even to
	// an allowed address (the gateway is often the LAN's resolver, and a DNS
	// tunnel through it is C2 all the same)
	isolateBlockDNSUDP = "SIEM-Isolate-Block-DNS-UDP"
	isolateBlockDNSTCP = "SIEM-Isolate-Block-DNS-TCP"
)

// isolationRuleNames are every rule an isolation adds, for removal.
var isolationRuleNames = []string{isolateAllowOut, isolateAllowIn, isolateBlockDNSUDP, isolateBlockDNSTCP}

// Isolate (and, when already isolated, an allow list update).
func (b *NetshBackend) Isolate(allow []string) error {
	remote := netshRemoteIPs(withoutLinkScoped(allow))
	if remote == "" {
		return fmt.Errorf("no address to keep reachable: refusing to isolate")
	}
	b.deleteIsolationRules()
	steps := [][]string{
		{"firewall", "add", "rule", "name=" + isolateAllowOut, "dir=out", "action=allow", "remoteip=" + remote, "enable=yes"},
		{"firewall", "add", "rule", "name=" + isolateAllowIn, "dir=in", "action=allow", "remoteip=" + remote, "enable=yes"},
		{"firewall", "add", "rule", "name=" + isolateBlockDNSUDP, "dir=out", "action=block", "protocol=UDP", "remoteport=53,853", "enable=yes"},
		{"firewall", "add", "rule", "name=" + isolateBlockDNSTCP, "dir=out", "action=block", "protocol=TCP", "remoteport=53,853", "enable=yes"},
		{"set", "allprofiles", "state", "on"},
		{"set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"},
	}
	for _, s := range steps {
		if err := b.netsh(s...); err != nil {
			_ = b.Unisolate() // never leave it half applied
			return err
		}
	}
	return nil
}

// Unisolate restores Windows' default policy (block unsolicited inbound,
// allow outbound) and removes the allow rules.
func (b *NetshBackend) Unisolate() error {
	if err := b.netsh("set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"); err != nil {
		return err
	}
	b.deleteIsolationRules()
	return nil
}

func (b *NetshBackend) deleteIsolationRules() {
	for _, n := range isolationRuleNames {
		_ = b.netsh("firewall", "delete", "rule", "name="+n) // absent: fine
	}
}

// netshRemoteIPs joins addresses for remoteip=, IPv4 and IPv6, dropping
// anything that isn't one, and loopback: Windows Firewall never filters
// loopback traffic, and netsh rejects ::1 in remoteip ("A specified IP
// address or address keyword is not valid"), which failed the whole isolation
// since the guard's always-protected list carries ::1/128.
func netshRemoteIPs(allow []string) string {
	var out []string
	for _, c := range allow {
		if _, n, err := parseTarget(strings.TrimSpace(c)); err == nil && !n.IP.IsLoopback() {
			out = append(out, n.String())
		}
	}
	return strings.Join(out, ",")
}
