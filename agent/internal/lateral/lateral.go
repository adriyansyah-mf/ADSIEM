// Package lateral keeps other hosts off this host's remote administration
// ports (SSH, SMB, RPC, RDP, WinRM): what an attacker who owns one machine
// uses to reach the next. Group policy lateral_movement:
//
//	audit  report inbound connections to those ports from addresses outside
//	       lateral_allow (lateral_guard action=inbound), block nothing
//	block  the firewall drops new inbound connections to those ports from
//	       outside lateral_allow (nftables on Linux, WFP or netsh on
//	       Windows); connections already open stay up
//
// The SIEM server, the gateway, the protected IPs and loopback are always
// allowed (internal/firewall SetLateral). Block needs a non-empty allow
// list: the jump hosts, admin subnets and servers that manage this host.
package lateral

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/siem-platform/agent/internal/firewall"
	"github.com/siem-platform/agent/internal/tailer"
)

// LogType of the lines (decoders/lateral_guard.yaml).
const LogType = "lateral_guard"

// Modes of the group policy lateral_movement.
const (
	ModeOff   = "off"
	ModeAudit = "audit"
	ModeBlock = "block"
)

// DefaultPorts: SSH, RPC, NetBIOS session, SMB, RDP, WinRM.
var DefaultPorts = []uint16{22, 135, 139, 445, 3389, 5985, 5986}

// Plan is what the policy asks for.
type Plan struct {
	Mode  string
	Ports []uint16
	Allow []string
}

// NewPlan reads the policy fields (empty mode: off; no ports: DefaultPorts).
func NewPlan(mode string, ports []int, allow []string) Plan {
	p := Plan{Mode: ModeOff}
	if mode == ModeAudit || mode == ModeBlock {
		p.Mode = mode
	}
	for _, x := range ports {
		if x > 0 && x < 65536 {
			p.Ports = append(p.Ports, uint16(x))
		}
	}
	if len(p.Ports) == 0 {
		p.Ports = append(p.Ports, DefaultPorts...)
	}
	sort.Slice(p.Ports, func(i, j int) bool { return p.Ports[i] < p.Ports[j] })
	for _, a := range allow {
		if a = strings.TrimSpace(a); a != "" {
			p.Allow = append(p.Allow, a)
		}
	}
	sort.Strings(p.Allow)
	return p
}

func (p Plan) key() string {
	return p.Mode + "|" + ports(p.Ports) + "|" + strings.Join(p.Allow, ",")
}

func ports(ps []uint16) string {
	s := make([]string, len(ps))
	for i, x := range ps {
		s[i] = strconv.Itoa(int(x))
	}
	return strings.Join(s, ",")
}

// Firewall is what enforces the block (firewall.Engine).
type Firewall interface {
	SetLateral(ports []uint16, allow []string) (firewall.LateralResult, error)
}

// Guard applies the plan and watches inbound connections.
type Guard struct {
	FW   Firewall
	Push func(logType, line string)

	mu       sync.Mutex
	applied  string
	enforced bool
	plan     atomic.Pointer[matcher]

	seenMu sync.Mutex
	seen   map[string]time.Time
	window time.Time
	count  int
	now    func() time.Time
	locals func() map[netip.Addr]bool
}

func kv(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return `"` + s + `"`
}

func (g *Guard) push(format string, args ...any) {
	if g.Push != nil {
		g.Push(LogType, "event=lateral_guard "+fmt.Sprintf(format, args...))
	}
}

// Apply puts the plan in force; an unchanged plan does nothing.
func (g *Guard) Apply(p Plan) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.plan.Store(newMatcher(p))
	if p.key() == g.applied {
		return
	}
	g.applied = p.key()
	if p.Mode != ModeBlock {
		if g.enforced {
			if _, err := g.FW.SetLateral(nil, nil); err != nil {
				g.push("action=failed mode=%s error=%s", p.Mode, kv("removing the block: "+err.Error()))
				return
			}
			g.enforced = false
			g.push("action=removed mode=%s", p.Mode)
		}
		return
	}
	if len(p.Allow) == 0 {
		g.applied = "" // tried again on the next policy
		g.push("action=failed mode=block ports=%s error=%s", ports(p.Ports),
			kv("lateral_allow is empty: name the jump hosts and admin networks that manage this host first"))
		return
	}
	res, err := g.FW.SetLateral(p.Ports, p.Allow)
	if err != nil {
		g.applied = ""
		g.push("action=failed mode=block ports=%s error=%s", ports(p.Ports), kv(err.Error()))
		return
	}
	g.enforced = true
	line := fmt.Sprintf("action=enforced mode=block ports=%s allow=%s backend=%s", ports(res.Ports),
		kv(strings.Join(res.Allowed, ",")), res.Backend)
	if len(res.Rejected) > 0 {
		line += " rejected=" + kv(strings.Join(res.Rejected, "; "))
	}
	g.push("%s", line)
}

// Enforced reports whether the firewall holds the block.
func (g *Guard) Enforced() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.enforced
}

// matcher answers "is this inbound connection one to report".
type matcher struct {
	mode  string
	ports map[uint16]bool
	allow []netip.Prefix
}

func newMatcher(p Plan) *matcher {
	m := &matcher{mode: p.Mode, ports: map[uint16]bool{}}
	for _, x := range p.Ports {
		m.ports[x] = true
	}
	for _, a := range p.Allow {
		if pr, err := netip.ParsePrefix(a); err == nil {
			m.allow = append(m.allow, pr.Masked())
		} else if ad, err := netip.ParseAddr(a); err == nil {
			m.allow = append(m.allow, netip.PrefixFrom(ad.Unmap(), ad.Unmap().BitLen()))
		}
	}
	return m
}

func (m *matcher) allowed(a netip.Addr) bool {
	for _, p := range m.allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

const (
	dedupeFor    = time.Hour
	maxPerMinute = 30
)

// Observe takes one buffered entry (tailer-encoded): an inbound connection
// to a watched port from outside the allow list is reported. In block mode
// one seen here got past the firewall (the block failed, or it is not
// there yet).
func (g *Guard) Observe(entry string) {
	m := g.plan.Load()
	if m == nil || m.mode == ModeOff {
		return
	}
	logType, _, line := tailer.Decode(entry)
	c, ok := parse(logType, line)
	if !ok || !m.ports[c.port] {
		return
	}
	locals := g.localAddrs()
	for _, raw := range c.remote {
		a, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if a.IsLoopback() || a.IsUnspecified() || locals[a] || m.allowed(a) {
			continue
		}
		g.report(m.mode, a.String(), c)
		return
	}
}

func (g *Guard) report(mode, src string, c conn) {
	now := time.Now()
	if g.now != nil {
		now = g.now()
	}
	g.seenMu.Lock()
	if g.seen == nil {
		g.seen = map[string]time.Time{}
	}
	key := src + "|" + strconv.Itoa(int(c.port))
	if t, ok := g.seen[key]; ok && now.Sub(t) < dedupeFor {
		g.seenMu.Unlock()
		return
	}
	if now.Sub(g.window) >= time.Minute {
		g.window, g.count = now, 0
		for k, t := range g.seen {
			if now.Sub(t) >= dedupeFor {
				delete(g.seen, k)
			}
		}
	}
	if g.count >= maxPerMinute {
		g.seenMu.Unlock()
		return
	}
	g.count++
	g.seen[key] = now
	g.seenMu.Unlock()
	g.push("action=inbound mode=%s src=%s port=%d service=%s pid=%s image=%s", mode, src, c.port,
		Service(c.port), c.pid, kv(c.image))
}

// Service names a port.
func Service(p uint16) string {
	switch p {
	case 22:
		return "ssh"
	case 135:
		return "rpc"
	case 139, 445:
		return "smb"
	case 3389:
		return "rdp"
	case 5985, 5986:
		return "winrm"
	}
	return "tcp"
}

var (
	localMu    sync.Mutex
	localAt    time.Time
	localCache map[netip.Addr]bool
)

// localAddrs: this host's addresses (refreshed every minute): on a Linux
// accept line either side may be the remote one.
func (g *Guard) localAddrs() map[netip.Addr]bool {
	if g.locals != nil {
		return g.locals()
	}
	localMu.Lock()
	defer localMu.Unlock()
	if localCache != nil && time.Since(localAt) < time.Minute {
		return localCache
	}
	out := map[netip.Addr]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				if ad, ok := netip.AddrFromSlice(n.IP); ok {
					out[ad.Unmap()] = true
				}
			}
		}
	}
	localCache, localAt = out, time.Now()
	return out
}
