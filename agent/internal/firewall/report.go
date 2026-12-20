package firewall

import (
	"sort"
	"time"
)

// MaxReportedRules caps the rules one heartbeat reports (Report.Total still
// counts all of them).
const MaxReportedRules = 200

// ReportedRule is one rule in force on the host, as the dashboard lists it.
type ReportedRule struct {
	ID        string     `json:"id"`
	Action    Action     `json:"action"`
	CIDR      string     `json:"cidr"`
	Proto     string     `json:"proto"`
	Port      int        `json:"port,omitempty"`
	Direction Direction  `json:"direction"`
	Origin    string     `json:"origin"`
	Reason    string     `json:"reason,omitempty"`
	Backend   string     `json:"backend,omitempty"` // set when the rule is not the engine's (netsh)
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// Report is what the agent tells the server, on each heartbeat, about the
// addresses it blocks: the engine's rules (server, task and local detection)
// and the size of the IP IoC blocklist it enforces (listed on the server).
type Report struct {
	Enforcing   bool           `json:"enforcing"`
	DryRun      bool           `json:"dry_run"`
	Backend     string         `json:"backend"`
	Degraded    string         `json:"degraded,omitempty"`
	Total       int            `json:"total"`
	Rules       []ReportedRule `json:"rules"`
	IOCEntries  int            `json:"ioc_entries"`
	IOCRejected int            `json:"ioc_rejected"`
}

// Reported turns a rule into its report entry.
func Reported(r Rule) ReportedRule {
	out := ReportedRule{
		ID: r.ID, Action: r.Action, CIDR: r.CIDR, Proto: r.Proto, Port: r.Port,
		Direction: r.Direction, Origin: r.Source(), Reason: r.Reason, CreatedAt: r.CreatedAt,
	}
	if r.TTL > 0 {
		exp := r.CreatedAt.Add(r.TTL)
		out.ExpiresAt = &exp
	}
	return out
}

// Report lists the rules in force, newest first, at most MaxReportedRules.
func (e *Engine) Report() Report {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, noop := e.backend.(*NoopBackend)
	rep := Report{
		Enforcing: !noop, DryRun: e.dryRun, Backend: e.backend.Name(), Degraded: e.degraded,
		Total: len(e.applied), Rules: make([]ReportedRule, 0, min(len(e.applied), MaxReportedRules)),
		IOCEntries: e.iocApplied, IOCRejected: e.iocRejected,
	}
	rules := make([]Rule, 0, len(e.applied))
	for _, r := range e.applied {
		rules = append(rules, r)
	}
	SortNewestFirst(rules)
	for _, r := range rules[:min(len(rules), MaxReportedRules)] {
		rep.Rules = append(rep.Rules, Reported(r))
	}
	return rep
}

// SortNewestFirst orders rules by creation time, newest first (ties by ID).
func SortNewestFirst(rules []Rule) {
	sort.Slice(rules, func(i, j int) bool {
		if !rules[i].CreatedAt.Equal(rules[j].CreatedAt) {
			return rules[i].CreatedAt.After(rules[j].CreatedAt)
		}
		return rules[i].ID < rules[j].ID
	})
}
