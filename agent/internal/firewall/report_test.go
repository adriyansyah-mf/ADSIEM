package firewall

import (
	"fmt"
	"testing"
	"time"
)

func TestReportListsRulesNewestFirstWithOrigin(t *testing.T) {
	e := newSyncEngine(t)
	old := time.Now().UTC().Add(-time.Hour)
	if _, err := e.Add(Rule{Action: ActionBlock, CIDR: "198.51.100.1", Reason: "local:ssh_bruteforce",
		Origin: OriginLocal, TTL: 2 * time.Hour, CreatedAt: old}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Add(Rule{Action: ActionBlock, CIDR: "198.51.100.2", Reason: "case 9", Origin: OriginTask}); err != nil {
		t.Fatal(err)
	}
	rep := e.Report()
	if rep.Total != 2 || len(rep.Rules) != 2 || rep.Backend == "" {
		t.Fatalf("report: %+v", rep)
	}
	if rep.Rules[0].CIDR != "198.51.100.2" || rep.Rules[0].Origin != OriginTask || rep.Rules[0].ExpiresAt != nil {
		t.Fatalf("newest first, a permanent task block: %+v", rep.Rules[0])
	}
	r := rep.Rules[1]
	if r.Origin != OriginLocal || r.ExpiresAt == nil || !r.ExpiresAt.Equal(old.Add(2*time.Hour)) {
		t.Fatalf("local detection block with its expiry: %+v", r)
	}
	if !rep.DryRun || rep.Enforcing {
		t.Fatalf("a dry-run engine says so: %+v", rep)
	}
}

func TestReportCapsRulesButCountsAll(t *testing.T) {
	e := newSyncEngine(t)
	for i := 0; i < MaxReportedRules+5; i++ {
		if _, err := e.Add(Rule{Action: ActionBlock, CIDR: fmt.Sprintf("198.18.%d.%d", i/250, i%250+1)}); err != nil {
			t.Fatal(err)
		}
	}
	rep := e.Report()
	if rep.Total != MaxReportedRules+5 || len(rep.Rules) != MaxReportedRules {
		t.Fatalf("total %d, listed %d", rep.Total, len(rep.Rules))
	}
}
