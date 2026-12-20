package firewall

import (
	"testing"
	"time"
)

func TestTrustedAddressesAreNeverBlocked(t *testing.T) {
	e := newSyncEngine(t)
	if changed, _ := e.SetTrusted([]string{"198.51.100.10", "203.0.113.0/28"}); !changed {
		t.Fatal("a new whitelist is a change")
	}
	for _, cidr := range []string{"198.51.100.10", "198.51.100.0/24", "203.0.113.5"} {
		if _, err := e.Add(Rule{Action: ActionBlock, CIDR: cidr, Origin: OriginTask}); err == nil {
			t.Errorf("%s overlaps the whitelist and must be refused", cidr)
		}
	}
	if err := e.BlockFromDetection("ssh_bruteforce", "198.51.100.10", 600); err == nil {
		t.Error("local detection must not block a whitelisted address")
	}
	_, _, rejected := e.Sync([]ServerRule{{ID: "s1", Action: "block", CIDR: "203.0.113.1", Direction: "both"}})
	if len(rejected) != 1 {
		t.Errorf("a server rule on a whitelisted address is rejected, got %v", rejected)
	}
	if _, err := e.Add(Rule{Action: ActionBlock, CIDR: "198.51.100.11", Origin: OriginTask}); err != nil {
		t.Fatalf("the address next to it is not whitelisted: %v", err)
	}
	if _, err := e.Add(Rule{Action: ActionAllow, CIDR: "198.51.100.10"}); err != nil {
		t.Fatalf("allowing a whitelisted address is fine: %v", err)
	}
}

func TestWhitelistingLiftsBlocksInForce(t *testing.T) {
	e := newSyncEngine(t)
	if _, err := e.Add(Rule{Action: ActionBlock, CIDR: "198.51.100.20", Origin: OriginTask, TTL: time.Hour}); err != nil {
		t.Fatal(err)
	}
	if err := e.BlockFromDetection("ssh_bruteforce", "198.51.100.21", 600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Add(Rule{Action: ActionBlock, CIDR: "198.51.100.99", Origin: OriginTask}); err != nil {
		t.Fatal(err)
	}
	changed, lifted := e.SetTrusted([]string{"198.51.100.16/29"})
	if !changed || lifted != 2 {
		t.Fatalf("changed=%v lifted=%d, want the task and the local block lifted", changed, lifted)
	}
	if rules := e.List(); len(rules) != 1 || rules[0].CIDR != "198.51.100.99" {
		t.Fatalf("only the address outside the whitelist stays blocked: %+v", rules)
	}
	if changed, _ := e.SetTrusted([]string{"198.51.100.16/29"}); changed {
		t.Fatal("the same whitelist again is no change")
	}
	// removed from the whitelist: blockable again
	e.SetTrusted(nil)
	if _, err := e.Add(Rule{Action: ActionBlock, CIDR: "198.51.100.20", Origin: OriginTask}); err != nil {
		t.Fatalf("no longer whitelisted: %v", err)
	}
}

func TestTrustedPrefixParsing(t *testing.T) {
	g := NewGuard("", nil)
	g.SetTrusted([]string{"10.1.2.3", "10.1.2.3/32", " 192.0.2.0/24 ", "::ffff:192.0.2.9", "bogus"})
	got := g.Trusted()
	want := []string{"10.1.2.3/32", "192.0.2.0/24", "192.0.2.9/32"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestIOCBlocklistSkipsTrustedAddresses(t *testing.T) {
	e := newSyncEngine(t)
	e.SetTrusted([]string{"198.51.100.10"})
	res, err := e.SetIOCs([]string{"198.51.100.10", "198.51.100.0/24", "203.0.113.7"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Applied != 1 || len(res.Rejected) != 2 {
		t.Fatalf("only 203.0.113.7 may be enforced: %+v", res)
	}
	if rep := e.Report(); rep.IOCEntries != 1 || rep.IOCRejected != 2 {
		t.Fatalf("report: %+v", rep)
	}
}
