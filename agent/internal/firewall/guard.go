package firewall

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

var alwaysProtected = []string{
	"127.0.0.0/8",
	"169.254.0.0/16",
	"0.0.0.0/32",
	"::1/128",
	"fe80::/10", // IPv6 link-local: neighbour discovery, router advertisements
	"ff02::/16", // IPv6 link-local multicast (neighbour discovery)
}

type Guard struct {
	serverURL   string
	extraIPs    []string
	mu          sync.RWMutex
	resolved    []*net.IPNet
	resolveErr  error
	gateway     *net.IPNet
	gatewayRead bool
	// serverNets are the server's addresses (and their local subnets) from the
	// last lookup that worked: a failed lookup keeps them, or an isolated host
	// whose DNS hiccups would drop the server from its allow list.
	serverNets []*net.IPNet
	// serverHosts are the server's own addresses (no subnets), kept the same
	// way: what an isolated host may still reach, and where the agent dials
	// the server when DNS is cut (isolation closes it).
	serverHosts []*net.IPNet
	// selfNets are the host's own interface addresses, re-read at most every
	// selfTTL. Kept apart from resolved: they are never blocked, but they are
	// not isolation allow entries either (an "allow from my own address" rule
	// would let all outbound traffic through).
	selfNets []*net.IPNet
	// trusted are the server's IoC-whitelisted IPs and networks (SetTrusted):
	// never blocked, whoever asks (server rule, task, local detection, IoC list).
	trusted []netip.Prefix
	selfAt  time.Time
}

// selfTTL: how long the host's interface addresses are cached; DHCP or a new
// interface changes them, and SetIOCs checks thousands of entries at once.
const selfTTL = 30 * time.Second

func NewGuard(serverURL string, extraIPs []string) *Guard {
	g := &Guard{serverURL: serverURL, extraIPs: extraIPs}
	g.Refresh()
	return g
}

func (g *Guard) SetServerURL(raw string) {
	g.mu.Lock()
	if raw != g.serverURL {
		g.serverNets, g.serverHosts = nil, nil // another server: the old addresses are not it
	}
	g.serverURL = raw
	g.mu.Unlock()
	g.Refresh()
}

func (g *Guard) Refresh() {
	g.mu.RLock()
	host := hostFromURL(g.serverURL)
	extra := g.extraIPs
	g.mu.RUnlock()

	var nets []*net.IPNet
	for _, c := range alwaysProtected {
		if _, n, err := net.ParseCIDR(c); err == nil {
			nets = append(nets, n)
		}
	}

	var resolveErr error
	var server, hosts []*net.IPNet
	addServer := func(ip net.IP) {
		server = append(server, hostNet(ip))
		hosts = append(hosts, hostNet(ip))
		if n := localNetFor(ip); n != nil {
			server = append(server, n)
		}
	}
	if host != "" {
		if ip := net.ParseIP(host); ip != nil {
			addServer(ip)
		} else {
			addrs, err := lookupHost(host)
			if err != nil || len(addrs) == 0 {
				resolveErr = fmt.Errorf("cannot resolve %s: %w", host, err)
			} else {
				for _, a := range addrs {
					if ip := net.ParseIP(a); ip != nil {
						addServer(ip)
					}
				}
			}
		}
	}
	if len(server) == 0 { // lookup failed: keep the last addresses that worked
		g.mu.RLock()
		server, hosts = g.serverNets, g.serverHosts
		g.mu.RUnlock()
	}
	nets = append(nets, server...)

	for _, c := range extra {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if ip := net.ParseIP(c); ip != nil {
			nets = append(nets, hostNet(ip))
			continue
		}
		if _, n, err := net.ParseCIDR(c); err == nil {
			nets = append(nets, n)
		}
	}

	g.mu.Lock()
	g.resolved = nets
	g.resolveErr = resolveErr
	g.serverNets = server
	g.serverHosts = hosts
	g.mu.Unlock()
}

// ServerAddrs are the server's addresses from the last lookup that worked
// (or the literal IP in its URL), for dialing it without DNS.
func (g *Guard) ServerAddrs() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]string, 0, len(g.serverHosts))
	for _, n := range g.serverHosts {
		out = append(out, n.IP.String())
	}
	return out
}

// ServerHost is the host name (or IP) in the server URL.
func (g *Guard) ServerHost() string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return hostFromURL(g.serverURL)
}

// HasServer: the server's address is known (now, or from the last lookup that
// worked). Isolating without it would cut the host off from the server, and
// with it the unisolate command.
func (g *Guard) HasServer() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.serverNets) > 0
}

// IsolationAllow is what an isolated host may still talk to: loopback, the
// server's own addresses, the default gateway and the
// configured IPs. Not the server's subnet (protected from block rules, but
// allowing it would leave an isolated host its whole LAN when the server
// sits on it) and not the DNS servers: DNS is how a C2 implant tunnels out
// through the office resolver, so isolation closes it (the backends also
// drop DNS to the gateway) and the agent dials the server's last good
// addresses instead (ServerAddrs).
func (g *Guard) IsolationAllow() []string {
	var out []string
	seen := map[string]bool{}
	add := func(c string) {
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	for _, c := range alwaysProtected {
		if !linkScoped(c) {
			add(c)
		}
	}
	g.mu.RLock()
	for _, n := range g.serverHosts {
		add(n.String())
	}
	extra := g.extraIPs
	g.mu.RUnlock()
	for _, c := range extra {
		c = strings.TrimSpace(c)
		if ip := net.ParseIP(c); ip != nil {
			add(hostNet(ip).String())
		} else if _, n, err := net.ParseCIDR(c); err == nil {
			add(n.String())
		}
	}
	if gw := g.Gateway(); gw != nil {
		add(gw.String())
	}
	return out
}

// linkScoped: IPv4/IPv6 link-local and IPv6 multicast. Isolation does not
// keep them open: every LAN neighbour has an fe80:: address (SMB, WinRM or
// SSH to fe80::x%eth0 need no routed one) and 169.254.169.254 is the cloud
// metadata service. Neighbour discovery and DHCP, what the host needs of
// them, the backends allow by protocol (nft) or Windows' Core Networking
// rules already do.
func linkScoped(cidr string) bool {
	ip, _, err := net.ParseCIDR(cidr)
	return err == nil && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast())
}

// withoutLinkScoped drops link-scoped ranges from an isolation allow list:
// the backends apply it so a list saved by an earlier version (which kept
// fe80::/10 and 169.254.0.0/16), merged back in at a restart, can't reopen
// them.
func withoutLinkScoped(allow []string) []string {
	out := make([]string, 0, len(allow))
	for _, c := range allow {
		if _, n, err := parseTarget(strings.TrimSpace(c)); err == nil && linkScoped(n.String()) {
			continue
		}
		out = append(out, c)
	}
	return out
}

func (g *Guard) Gateway() *net.IPNet {
	g.mu.RLock()
	if g.gatewayRead {
		gw := g.gateway
		g.mu.RUnlock()
		return gw
	}
	g.mu.RUnlock()

	gw := readDefaultGateway()

	g.mu.Lock()
	g.gateway = gw
	g.gatewayRead = true
	g.mu.Unlock()
	return gw
}

func (g *Guard) Protect(rule Rule) error {
	if rule.Action != ActionBlock {
		return nil
	}

	targetIP, targetNet, err := parseTarget(rule.CIDR)
	if err != nil {
		return err
	}

	g.mu.RLock()
	nets := g.resolved
	trusted := g.trusted
	g.mu.RUnlock()

	if t, ok := overlapping(rule.CIDR, trusted); ok {
		return fmt.Errorf("refusing to block %s: whitelisted (%s)", rule.CIDR, t)
	}

	// The host's own addresses: blocking one drops the host's own traffic. A
	// case that named the victim host as an attacker once cut a Zimbra proxy
	// off from its mailbox server on the same public address.
	for _, p := range g.selfAddrs() {
		if targetNet.Contains(p.IP) {
			return fmt.Errorf("refusing to block %s: it is or contains this host's own address %s", rule.CIDR, p.IP)
		}
	}

	for _, p := range nets {
		if p.Contains(targetIP) {
			return fmt.Errorf("refusing to block %s: overlaps protected network %s", rule.CIDR, p.String())
		}
		if targetNet.Contains(p.IP) {
			return fmt.Errorf("refusing to block %s: it contains protected address %s", rule.CIDR, p.IP)
		}
	}

	if gw := g.Gateway(); gw != nil {
		if gw.Contains(targetIP) {
			return fmt.Errorf("refusing to block %s: it is the default gateway", rule.CIDR)
		}
		if targetNet.Contains(gw.IP) {
			return fmt.Errorf("refusing to block %s: it contains the default gateway %s", rule.CIDR, gw.IP)
		}
	}

	return nil
}

// selfAddrs: the host's interface addresses (loopback and link-local are in
// alwaysProtected already), cached for selfTTL. A failed read keeps the last list.
func (g *Guard) selfAddrs() []*net.IPNet {
	g.mu.RLock()
	nets, at := g.selfNets, g.selfAt
	g.mu.RUnlock()
	if !at.IsZero() && time.Since(at) < selfTTL {
		return nets
	}
	addrs, err := interfaceAddrs()
	if err == nil {
		nets = nil
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
			nets = append(nets, hostNet(ip))
		}
	}
	g.mu.Lock()
	if err == nil {
		g.selfNets = nets
	}
	g.selfAt = time.Now()
	g.mu.Unlock()
	return nets
}

func (g *Guard) ProtectedCIDRs() []string {
	gw := g.Gateway()

	g.mu.RLock()
	out := make([]string, 0, len(g.resolved)+1)
	for _, n := range g.resolved {
		out = append(out, n.String())
	}
	g.mu.RUnlock()

	if gw != nil {
		out = append(out, gw.String())
	}
	return out
}

func (g *Guard) ResolveError() error {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.resolveErr
}

func parseTarget(cidr string) (net.IP, *net.IPNet, error) {
	if ip := net.ParseIP(cidr); ip != nil {
		return ip, hostNet(ip), nil
	}
	_, n, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid cidr %q: %w", cidr, err)
	}
	return n.IP, n, nil
}

func hostNet(ip net.IP) *net.IPNet {
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
}

func hostFromURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Hostname()
}

func readDefaultGateway() *net.IPNet {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Scan()
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		if fields[1] != "00000000" {
			continue
		}
		ip := parseHexIPv4LE(fields[2])
		if ip == nil {
			return nil
		}
		return hostNet(ip)
	}
	return nil
}

func parseHexIPv4LE(hex string) net.IP {
	if len(hex) != 8 {
		return nil
	}
	b := make([]byte, 4)
	for i := 0; i < 4; i++ {
		var v int
		if _, err := fmt.Sscanf(hex[i*2:i*2+2], "%02x", &v); err != nil {
			return nil
		}
		b[3-i] = byte(v)
	}
	return net.IPv4(b[0], b[1], b[2], b[3])
}

// lookupHost resolves the server's name (tests replace it).
var lookupHost = net.LookupHost

// interfaceAddrs lists the host's own addresses (tests replace it).
var interfaceAddrs = net.InterfaceAddrs
