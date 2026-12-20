package firewall

import (
	"net/netip"
	"slices"
	"strings"
)

// parsePrefix reads an address or a CIDR (IPv4-mapped IPv6 as IPv4).
func parsePrefix(raw string) (netip.Prefix, bool) {
	raw = strings.TrimSpace(raw)
	if p, err := netip.ParsePrefix(raw); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), true
		}
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(raw); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// overlapping returns the trusted prefix that equals, contains or sits inside cidr.
func overlapping(cidr string, trusted []netip.Prefix) (netip.Prefix, bool) {
	if len(trusted) == 0 {
		return netip.Prefix{}, false
	}
	p, ok := parsePrefix(cidr)
	if !ok {
		return netip.Prefix{}, false
	}
	for _, t := range trusted {
		if t.Overlaps(p) {
			return t, true
		}
	}
	return netip.Prefix{}, false
}

// SetTrusted replaces the whitelisted addresses; it reports whether they changed.
func (g *Guard) SetTrusted(cidrs []string) bool {
	next := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		if p, ok := parsePrefix(raw); ok && !slices.Contains(next, p) {
			next = append(next, p)
		}
	}
	slices.SortFunc(next, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	g.mu.Lock()
	defer g.mu.Unlock()
	if slices.Equal(next, g.trusted) {
		return false
	}
	g.trusted = next
	return true
}

// Trusted lists the whitelisted prefixes.
func (g *Guard) Trusted() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]string, len(g.trusted))
	for i, p := range g.trusted {
		out[i] = p.String()
	}
	return out
}

// SetTrusted takes the server's IoC whitelist (IPs and CIDRs): from now on no
// block may cover one of them, and blocks already in force that do are lifted
// at once, whatever put them there. It reports whether the list changed (the
// caller then re-applies the IoC blocklist so whitelisted entries leave it)
// and how many rules it lifted.
func (e *Engine) SetTrusted(cidrs []string) (changed bool, lifted int) {
	changed = e.guard.SetTrusted(cidrs)
	e.mu.Lock()
	defer e.mu.Unlock()
	trusted := e.guard.trustedPrefixes()
	for id, r := range e.applied {
		if r.Action != ActionBlock {
			continue
		}
		t, hit := overlapping(r.CIDR, trusted)
		if !hit {
			continue
		}
		if err := e.backend.Remove(r); err != nil {
			continue // stays listed; the next call retries
		}
		delete(e.applied, id)
		e.emit("firewall_rule_whitelisted", r, "whitelisted ("+t.String()+")")
		lifted++
	}
	if lifted > 0 {
		e.persist()
	}
	return changed, lifted
}

func (g *Guard) trustedPrefixes() []netip.Prefix {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.trusted
}

// TrustedCovering returns the whitelisted prefix covering cidr, if any (for
// the blocks made outside the engine: netsh directly on Windows).
func (e *Engine) TrustedCovering(cidr string) (string, bool) {
	t, ok := overlapping(cidr, e.guard.trustedPrefixes())
	if !ok {
		return "", false
	}
	return t.String(), true
}
