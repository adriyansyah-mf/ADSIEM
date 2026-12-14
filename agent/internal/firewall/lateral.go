package firewall

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// LateralSetter is a backend that can hold the lateral movement block
// (internal/lateral): new inbound TCP connections to ports are dropped
// unless they come from allow4/allow6. Replaced whole on every change;
// empty ports remove it.
type LateralSetter interface {
	SetLateral(ports []uint16, allow4, allow6 []string) error
}

// ErrLateralUnsupported: the backend in force (noop, disabled, degraded)
// cannot enforce the lateral movement block.
var ErrLateralUnsupported = errors.New("firewall backend cannot enforce the lateral movement block")

// LateralResult is what SetLateral enforced.
type LateralResult struct {
	Ports    []uint16
	Allowed  []string // the allow list as enforced, protected networks included
	Rejected []string // "entry: why"
	Backend  string
}

// alwaysAllowed: the host's own loopback.
var alwaysAllowed = []string{"127.0.0.0/8", "::1/128"}

// SetLateral drops new inbound TCP connections to ports unless they come
// from allow (addresses or CIDRs). The protected networks (the SIEM server,
// the gateway, configured protected IPs) and loopback are always allowed;
// connections already open are left alone. Empty ports remove the block.
func (e *Engine) SetLateral(ports []uint16, allow []string) (LateralResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	res := LateralResult{Backend: e.backend.Name()}
	setter, ok := e.backend.(LateralSetter)
	if !ok {
		return res, ErrLateralUnsupported
	}
	ports = cleanPorts(ports)
	var v4, v6 []string
	if len(ports) > 0 {
		seen := map[netip.Prefix]bool{}
		add := func(raw string, mine bool) {
			p, err := parseIOC(raw)
			if err != nil {
				if mine {
					res.Rejected = append(res.Rejected, fmt.Sprintf("%s: %v", raw, err))
				}
				return
			}
			if seen[p] {
				return
			}
			seen[p] = true
			if p.Addr().Is4() {
				v4 = append(v4, p.String())
			} else {
				v6 = append(v6, p.String())
			}
		}
		for _, a := range allow {
			add(a, true)
		}
		for _, a := range append(e.guard.ProtectedCIDRs(), alwaysAllowed...) {
			add(a, false)
		}
		sort.Strings(v4)
		sort.Strings(v6)
	}
	if err := setter.SetLateral(ports, v4, v6); err != nil {
		e.emit("lateral_set_failed", Rule{Reason: "lateral"}, err.Error())
		return res, err
	}
	res.Ports = ports
	res.Allowed = append(append([]string{}, v4...), v6...)
	if via, ok := e.backend.(interface{ LateralVia() string }); ok && via.LateralVia() != "" {
		res.Backend += "/" + via.LateralVia()
	}
	if len(ports) > 0 {
		e.emit("lateral_set_applied", Rule{Reason: fmt.Sprintf("lateral: ports %s, %d allowed", portList(ports), len(res.Allowed))}, "")
	}
	return res, nil
}

func cleanPorts(ports []uint16) []uint16 {
	seen := map[uint16]bool{}
	out := make([]uint16, 0, len(ports))
	for _, p := range ports {
		if p != 0 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func portList(ports []uint16) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(int(p))
	}
	return strings.Join(s, ",")
}

// ── nftables ────────────────────────────────────────────────────────────────

const lateralTable = "siem_lateral"

// SetLateral rebuilds the siem_lateral table in one nft transaction.
func (b *NftBackend) SetLateral(ports []uint16, v4, v6 []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*nftTimeoutMs)
	defer cancel()
	return b.script(ctx, nftLateralScript(ports, v4, v6))
}

// nftLateralScript: only new connections (ct state new) are dropped, so an
// SSH session open when the block arrives stays up.
func nftLateralScript(ports []uint16, v4, v6 []string) string {
	var s strings.Builder
	fmt.Fprintf(&s, "add table inet %s\ndelete table inet %s\n", lateralTable, lateralTable)
	if len(ports) == 0 {
		return s.String()
	}
	pl := strings.ReplaceAll(portList(ports), ",", ", ")
	fmt.Fprintf(&s, "table inet %s {\n", lateralTable)
	fmt.Fprintf(&s, "  set allow4 { type ipv4_addr ; flags interval ; auto-merge ;%s }\n", nftElements(v4))
	fmt.Fprintf(&s, "  set allow6 { type ipv6_addr ; flags interval ; auto-merge ;%s }\n", nftElements(v6))
	s.WriteString("  chain input { type filter hook input priority -5 ; policy accept ;\n")
	s.WriteString("    iif \"lo\" accept\n")
	fmt.Fprintf(&s, "    tcp dport { %s } ct state new ip saddr != @allow4 drop\n", pl)
	fmt.Fprintf(&s, "    tcp dport { %s } ct state new ip6 saddr != @allow6 drop\n", pl)
	s.WriteString("  }\n}\n")
	return s.String()
}

// ── netsh / WFP ─────────────────────────────────────────────────────────────

const (
	netshLateral      = "SIEM-LAT-in"
	netshLateralChunk = 200
)

// SetLateral holds the block in WFP (block filter on the ports, permit
// filters for the allowed networks, a dynamic session) when WFP works, and
// otherwise in SIEM-LAT-in firewall rules that block the ports from every
// address outside the allow list. Whichever is not in use is emptied.
func (b *NetshBackend) SetLateral(ports []uint16, v4, v6 []string) error {
	if b.lat != nil {
		err := b.lat.SetLateral(ports, v4, v6)
		if err == nil {
			if b.latVia != "wfp" {
				_ = b.setNetshLateral(nil, nil, nil)
			}
			b.latVia = "wfp"
			if len(ports) == 0 {
				b.latVia = ""
			}
			return nil
		}
		slog.Warn("firewall: WFP refused the lateral movement block, using netsh rules", "err", err)
		_ = b.lat.SetLateral(nil, nil, nil)
	}
	if err := b.setNetshLateral(ports, v4, v6); err != nil {
		return err
	}
	b.latVia = "netsh"
	if len(ports) == 0 {
		b.latVia = ""
	}
	return nil
}

// LateralVia names what holds the lateral block ("wfp", "netsh", "").
func (b *NetshBackend) LateralVia() string { return b.latVia }

// setNetshLateral: Windows Firewall block rules win over allow rules but
// have no "except", so they name the complement of the allow list.
func (b *NetshBackend) setNetshLateral(ports []uint16, v4, v6 []string) error {
	_ = b.netsh("firewall", "delete", "rule", "name="+netshLateral)
	if len(ports) == 0 {
		return nil
	}
	blocked, err := lateralComplement(v4, v6)
	if err != nil {
		return err
	}
	for start := 0; start < len(blocked); start += netshLateralChunk {
		end := min(start+netshLateralChunk, len(blocked))
		if err := b.netsh("firewall", "add", "rule", "name="+netshLateral, "dir=in", "action=block",
			"enable=yes", "profile=any", "protocol=TCP", "localport="+portList(ports),
			"remoteip="+strings.Join(blocked[start:end], ",")); err != nil {
			return fmt.Errorf("netsh lateral rule: %w", err)
		}
	}
	return nil
}

// lateralComplement is every address outside the allow lists, as CIDRs.
func lateralComplement(v4, v6 []string) ([]string, error) {
	var a4, a6 []netip.Prefix
	for _, c := range append(append([]string{}, v4...), v6...) {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, err
		}
		if p.Addr().Is4() {
			a4 = append(a4, p.Masked())
		} else {
			a6 = append(a6, p.Masked())
		}
	}
	var out []string
	for _, p := range complement(netip.MustParsePrefix("0.0.0.0/0"), a4) {
		out = append(out, p.String())
	}
	for _, p := range complement(netip.MustParsePrefix("::/0"), a6) {
		out = append(out, p.String())
	}
	return out, nil
}

// complement is the part of space not covered by allow, as few prefixes.
func complement(space netip.Prefix, allow []netip.Prefix) []netip.Prefix {
	var overlap []netip.Prefix
	for _, a := range allow {
		if a.Bits() <= space.Bits() && a.Contains(space.Addr()) {
			return nil // all of space is allowed
		}
		if a.Overlaps(space) {
			overlap = append(overlap, a)
		}
	}
	if len(overlap) == 0 {
		return []netip.Prefix{space}
	}
	lo, hi := split(space)
	return append(complement(lo, overlap), complement(hi, overlap)...)
}

// split halves a prefix.
func split(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits()
	b := p.Addr().AsSlice()
	lo := netip.PrefixFrom(p.Addr(), bits+1)
	b[bits/8] |= 0x80 >> (bits % 8)
	a, _ := netip.AddrFromSlice(b)
	return lo, netip.PrefixFrom(a, bits+1)
}

// ── noop ────────────────────────────────────────────────────────────────────

// SetLateral on the noop backend records the plan in dry-run mode only.
func (n *NoopBackend) SetLateral(ports []uint16, v4, v6 []string) error {
	if !n.DryRun {
		return ErrLateralUnsupported
	}
	n.ops = append(n.ops, plannedOp{Op: "lateral", Argv: [][]string{{"-f", "-", nftLateralScript(ports, v4, v6)}}})
	return nil
}
