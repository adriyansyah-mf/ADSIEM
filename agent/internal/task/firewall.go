package task

import (
	"fmt"
	"sync"
	"time"

	"github.com/siem-platform/agent/internal/firewall"
)

func (r *Runner) firewallEngine() (*firewall.Engine, error) {
	if r.fw == nil {
		return nil, fmt.Errorf("firewall gate not initialised")
	}
	return r.fw, nil
}

// requireEnforcing fails a block or isolation the engine would only pretend
// to apply: on the no-op backend (firewall disabled in the agent config, or nft
// unavailable) Add succeeds and nothing is enforced, so the task, the console
// and SOAR all reported a block that never happened. Dry-run is the
// operator's explicit choice and still succeeds (the result says dry_run).
func requireEnforcing(eng *firewall.Engine) error {
	if eng.Enforcing() {
		return nil
	}
	st := eng.Status()
	if dry, _ := st["dry_run"].(bool); dry {
		return nil
	}
	reason, _ := st["degraded"].(string)
	if reason == "" {
		reason = "no enforcing backend"
	}
	return fmt.Errorf("firewall not enforcing on this agent (%s): set firewall.enabled: true in the agent config and restart it", reason)
}

// useNativeBlock: on Windows, block_ip goes through the firewall engine (its
// anti-lockout guard, persistence and expiry) when the engine enforces rules
// (firewall.enabled), and through netsh directly otherwise, as before.
func (r *Runner) useNativeBlock() bool {
	return nativeFirewall && (r.fw == nil || !r.fw.Enforcing())
}

func (r *Runner) handleBlockIP(params map[string]any) (any, error) {
	if r.useNativeBlock() {
		rule, err := firewall.ParseRule(params)
		if err != nil {
			return nil, err
		}
		if r.fw != nil {
			if t, ok := r.fw.TrustedCovering(rule.CIDR); ok {
				return nil, fmt.Errorf("refusing to block %s: whitelisted (%s)", rule.CIDR, t)
			}
		}
		if err := nativeBlock(rule); err != nil {
			return nil, err
		}
		nativeBlocks.add(rule)
		return map[string]any{"cidr": rule.CIDR, "action": "block", "ttl": rule.TTLSeconds(), "backend": "netsh"}, nil
	}
	eng, err := r.firewallEngine()
	if err != nil {
		return nil, err
	}

	rule, err := firewall.ParseRule(params)
	if err != nil {
		return nil, err
	}
	if err := requireEnforcing(eng); err != nil {
		return nil, err
	}

	// a task's block is not on the server's rule list: marked as such, the
	// next heartbeat's Sync leaves it in place until its TTL or an unblock
	rule.Origin = firewall.OriginTask
	applied, err := eng.Add(rule)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"rule_id":   applied.ID,
		"cidr":      applied.CIDR,
		"action":    applied.Action,
		"direction": applied.Direction,
		"ttl":       applied.TTLSeconds(),
		"backend":   eng.Status()["backend"],
		"dry_run":   eng.Status()["dry_run"],
	}, nil
}

func (r *Runner) handleUnblockIP(params map[string]any) (any, error) {
	if r.useNativeBlock() {
		rule, err := firewall.ParseRule(params)
		if err != nil {
			return nil, fmt.Errorf("a valid ip is required: %w", err)
		}
		if err := nativeUnblock(rule); err != nil {
			return nil, err
		}
		nativeBlocks.remove(rule.CIDR)
		return map[string]any{"removed": rule.CIDR}, nil
	}
	eng, err := r.firewallEngine()
	if err != nil {
		return nil, err
	}

	id, _ := params["rule_id"].(string)
	if id == "" {
		rule, perr := firewall.ParseRule(params)
		if perr != nil {
			return nil, fmt.Errorf("rule_id or a valid ip is required: %w", perr)
		}
		id = rule.ID
	}

	if err := eng.Remove(id); err != nil {
		// blocked through netsh before the engine enforced (Windows)
		if cidr := paramCIDR(params); nativeFirewall && cidr != "" && nativeBlocks.has(cidr) {
			if nerr := nativeUnblock(firewall.Rule{CIDR: cidr}); nerr != nil {
				return nil, nerr
			}
			nativeBlocks.remove(cidr)
			return map[string]any{"removed": cidr, "backend": "netsh"}, nil
		}
		return nil, err
	}
	return map[string]any{"removed": id}, nil
}

// IsolateHost isolates the host for a task or for anti-ransomware. The
// firewall engine does it when it enforces rules (both directions, IPv4 and
// IPv6, the server re-resolved, released when the server stays unreachable);
// on Windows without an enforcing engine, netsh directly as before.
// Elsewhere, a firewall that blocks nothing is an error, never a fake success.
func IsolateHost(eng *firewall.Engine, serverURL string) error {
	_, err := isolateWith(eng, serverURL)
	return err
}

func isolateWith(eng *firewall.Engine, serverURL string) (map[string]any, error) {
	if nativeFirewall && (eng == nil || !eng.Enforcing()) {
		err := nativeIsolate(serverURL)
		nativeStatus.invalidate() // isolated, or rolled back half way
		if err != nil {
			return nil, err
		}
		return map[string]any{"isolated": true, "backend": "netsh", "direction": firewall.DirBoth}, nil
	}
	if eng == nil {
		return nil, fmt.Errorf("firewall gate not initialised")
	}
	if err := requireEnforcing(eng); err != nil {
		return nil, err
	}
	return eng.Isolate()
}

// HostIsolated reports for the heartbeat whether the host is isolated, by a
// task, by ransomguard or by an isolation re-applied at start: the server
// shows it on the agent's page. nil when it cannot tell (netsh did not run).
func HostIsolated(eng *firewall.Engine) *bool {
	return hostIsolated(eng != nil && eng.Isolated(), nativeFirewall, nativeStatus.get)
}

// nativeStatusTTL is how long a netsh answer is reused. The heartbeat asked
// every few seconds, and each netsh (with its conhost) was a process event the
// agent itself shipped as evidence: thousands a day on an idle host. The
// agent's own isolate and unisolate invalidate it at once; only a rule added
// or removed outside the agent (an analyst, an older agent) waits for the TTL.
const nativeStatusTTL = 5 * time.Minute

var nativeStatus = &isolationProbe{check: nativeIsolated, now: time.Now, ttl: nativeStatusTTL}

// isolationProbe caches a successful isolation check for ttl. A failed check
// (netsh did not run) is not cached: the next heartbeat tries again.
type isolationProbe struct {
	check func() (isolated, ok bool)
	now   func() time.Time
	ttl   time.Duration

	mu       sync.Mutex
	valid    bool
	isolated bool
	at       time.Time
}

func (p *isolationProbe) get() (isolated, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.valid && p.now().Sub(p.at) < p.ttl {
		return p.isolated, true
	}
	isolated, ok = p.check()
	p.valid = ok
	if ok {
		p.isolated, p.at = isolated, p.now()
	}
	return isolated, ok
}

func (p *isolationProbe) invalidate() {
	p.mu.Lock()
	p.valid = false
	p.mu.Unlock()
}

func hostIsolated(engine, native bool, check func() (isolated, ok bool)) *bool {
	isolated := engine
	if !isolated && native {
		v, ok := check()
		if !ok {
			return nil
		}
		isolated = v
	}
	return &isolated
}

func (r *Runner) handleIsolateHost() (any, error) {
	return isolateWith(r.fw, r.cfg.Server.URL)
}

func (r *Runner) handleUnisolateHost() (any, error) {
	if nativeFirewall && (r.fw == nil || !r.fw.Isolated()) {
		// isolated by netsh directly (or by an older agent): same rule names
		err := nativeUnisolate()
		nativeStatus.invalidate()
		if err != nil {
			return nil, err
		}
		return map[string]any{"isolated": false}, nil
	}
	eng, err := r.firewallEngine()
	if err != nil {
		return nil, err
	}
	if err := eng.Unisolate(); err != nil {
		return nil, err
	}
	return map[string]any{"isolated": false}, nil
}

func (r *Runner) handleFirewallList() (any, error) {
	eng, err := r.firewallEngine()
	if err != nil {
		return nil, err
	}
	rules := eng.List()
	return map[string]any{
		"count":     len(rules),
		"rules":     rules,
		"status":    eng.Status(),
		"protected": eng.Status()["protected"],
	}, nil
}

func (r *Runner) handleFirewallFlush() (any, error) {
	eng, err := r.firewallEngine()
	if err != nil {
		return nil, err
	}
	if err := eng.Flush(); err != nil {
		return nil, err
	}
	return map[string]any{"flushed": true}, nil
}

func paramCIDR(params map[string]any) string {
	if v, _ := params["cidr"].(string); v != "" {
		return v
	}
	v, _ := params["ip"].(string)
	return v
}

// nativeBlocks remembers the blocks made through netsh directly (Windows,
// engine not enforcing) so the heartbeat can report them. In memory only:
// after a restart the SIEM-Block-* rules stay but are no longer listed.
var nativeBlocks = &nativeBlockSet{rules: map[string]firewall.Rule{}, now: time.Now}

type nativeBlockSet struct {
	mu    sync.Mutex
	rules map[string]firewall.Rule
	now   func() time.Time
}

func (s *nativeBlockSet) add(r firewall.Rule) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r.Origin = firewall.OriginTask
	r.ID = "netsh:" + r.CIDR
	r.CreatedAt = s.now().UTC()
	s.rules[r.CIDR] = r
}

func (s *nativeBlockSet) remove(cidr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rules, cidr)
}

func (s *nativeBlockSet) has(cidr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.rules[cidr]
	return ok
}

// list returns the blocks still in force (nativeBlock's timer removes an
// expired one from netsh; it is dropped here as well).
func (s *nativeBlockSet) list() []firewall.Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	out := make([]firewall.Rule, 0, len(s.rules))
	for cidr, r := range s.rules {
		if r.TTL > 0 && !now.Before(r.CreatedAt.Add(r.TTL)) {
			delete(s.rules, cidr)
			continue
		}
		out = append(out, r)
	}
	return out
}

// FirewallReport is the heartbeat's firewall_blocks: the engine's rules plus
// the blocks made through netsh directly.
func FirewallReport(eng *firewall.Engine) firewall.Report {
	rep := firewall.Report{Backend: "none", Rules: []firewall.ReportedRule{}}
	if eng != nil {
		rep = eng.Report()
	}
	native := nativeBlocks.list()
	firewall.SortNewestFirst(native)
	rep.Total += len(native)
	for _, r := range native {
		if len(rep.Rules) >= firewall.MaxReportedRules {
			break
		}
		item := firewall.Reported(r)
		item.Backend = "netsh"
		rep.Rules = append(rep.Rules, item)
	}
	return rep
}

// ApplyTrusted hands the server's IoC whitelist to the firewall: no block may
// cover a whitelisted address from now on, and blocks in force that do (the
// engine's and the ones made through netsh directly) are lifted. It reports
// whether the whitelist changed.
func ApplyTrusted(eng *firewall.Engine, cidrs []string) bool {
	if eng == nil {
		return false
	}
	changed, _ := eng.SetTrusted(cidrs)
	for _, r := range nativeBlocks.list() {
		if _, ok := eng.TrustedCovering(r.CIDR); !ok {
			continue
		}
		if err := nativeUnblock(r); err == nil {
			nativeBlocks.remove(r.CIDR)
		}
	}
	return changed
}
