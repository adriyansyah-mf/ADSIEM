package task

import (
	"testing"
	"time"

	"github.com/siem-platform/agent/internal/firewall"
)

func TestBlockTaskSurvivesHeartbeatSync(t *testing.T) {
	if nativeFirewall {
		t.Skip("a dry-run engine on Windows sends block_ip to netsh")
	}
	eng := newEngine(t, true, true)
	r := &Runner{fw: eng}
	if _, err := r.handleBlockIP(map[string]any{"ip": "198.51.100.20", "reason": "soar", "duration_seconds": float64(600)}); err != nil {
		t.Fatal(err)
	}
	eng.Sync(nil) // the next heartbeat, with no server rules
	rep := FirewallReport(eng)
	if rep.Total != 1 || rep.Rules[0].CIDR != "198.51.100.20" || rep.Rules[0].Origin != firewall.OriginTask {
		t.Fatalf("the block must still be in force and reported as a task's: %+v", rep)
	}
	if _, err := r.handleUnblockIP(map[string]any{"rule_id": rep.Rules[0].ID, "cidr": "198.51.100.20"}); err != nil {
		t.Fatal(err)
	}
	if rep := FirewallReport(eng); rep.Total != 0 {
		t.Fatalf("unblocked: %+v", rep)
	}
}

func TestNativeBlocksAreReportedUntilTheyExpire(t *testing.T) {
	now := time.Now()
	set := &nativeBlockSet{rules: map[string]firewall.Rule{}, now: func() time.Time { return now }}
	saved := nativeBlocks
	nativeBlocks = set
	t.Cleanup(func() { nativeBlocks = saved })

	set.add(firewall.Rule{Action: firewall.ActionBlock, CIDR: "198.51.100.30", TTL: time.Minute})
	set.add(firewall.Rule{Action: firewall.ActionBlock, CIDR: "198.51.100.31"})
	rep := FirewallReport(nil)
	if rep.Total != 2 || rep.Rules[0].Backend != "netsh" || rep.Rules[0].Origin != firewall.OriginTask {
		t.Fatalf("report: %+v", rep)
	}
	now = now.Add(2 * time.Minute)
	rep = FirewallReport(nil)
	if rep.Total != 1 || rep.Rules[0].CIDR != "198.51.100.31" {
		t.Fatalf("the expired block is gone: %+v", rep)
	}
	set.remove("198.51.100.31")
	if FirewallReport(nil).Total != 0 {
		t.Fatal("unblocked")
	}
}

func TestApplyTrustedLiftsNativeBlocks(t *testing.T) {
	set := &nativeBlockSet{rules: map[string]firewall.Rule{}, now: time.Now}
	saved := nativeBlocks
	nativeBlocks = set
	t.Cleanup(func() { nativeBlocks = saved })
	set.add(firewall.Rule{Action: firewall.ActionBlock, CIDR: "198.51.100.40"})
	set.add(firewall.Rule{Action: firewall.ActionBlock, CIDR: "198.51.100.41"})

	eng := newEngine(t, true, true)
	if !ApplyTrusted(eng, []string{"198.51.100.40"}) {
		t.Fatal("a new whitelist is a change")
	}
	// lifting the whitelisted one runs netsh (Windows, elevated): not checked here
	if !set.has("198.51.100.41") {
		t.Fatal("the other block stays")
	}
	r := &Runner{fw: eng}
	if nativeFirewall {
		if _, err := r.handleBlockIP(map[string]any{"ip": "198.51.100.40"}); err == nil {
			t.Fatal("a whitelisted address is refused on the netsh path too")
		}
	} else if _, err := r.handleBlockIP(map[string]any{"ip": "198.51.100.40"}); err == nil {
		t.Fatal("a whitelisted address is refused by the engine")
	}
}
