package firewall

import (
	"math/rand"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

func TestSetLateralAllowsTheProtectedNetworksAndLoopback(t *testing.T) {
	eng := New(Options{Enabled: true, DryRun: true, ServerURL: "https://172.20.0.4",
		ProtectedIPs: []string{"198.51.100.0/24"}, StatePath: filepath.Join(t.TempDir(), "fw.json")})
	res, err := eng.SetLateral([]uint16{445, 22, 22, 3389, 0}, []string{"10.1.0.0/16", "10.9.9.9", "fd00::/8", "jump-host"})
	if err != nil {
		t.Fatal(err)
	}
	if portList(res.Ports) != "22,445,3389" || len(res.Rejected) != 1 || !strings.HasPrefix(res.Rejected[0], "jump-host") {
		t.Fatalf("result: %+v", res)
	}
	planned := strings.Join(eng.backend.(*NoopBackend).PlannedCommands(), "\n")
	for _, want := range []string{"table inet siem_lateral", "10.1.0.0/16", "10.9.9.9/32", "127.0.0.0/8",
		"172.20.0.4/32", "198.51.100.0/24", "fd00::/8", "::1/128", `iif "lo" accept`,
		"tcp dport { 22, 445, 3389 } ct state new ip saddr != @allow4 drop",
		"tcp dport { 22, 445, 3389 } ct state new ip6 saddr != @allow6 drop", "priority -5"} {
		if !strings.Contains(planned, want) {
			t.Fatalf("planned script lacks %q:\n%s", want, planned)
		}
	}
}

func TestSetLateralWithoutPortsRemovesTheTable(t *testing.T) {
	if s := nftLateralScript(nil, []string{"10.0.0.0/8"}, nil); s != "add table inet siem_lateral\ndelete table inet siem_lateral\n" {
		t.Fatalf("script: %q", s)
	}
}

func TestSetLateralOnADisabledFirewallIsUnsupported(t *testing.T) {
	eng := New(Options{Enabled: false, StatePath: filepath.Join(t.TempDir(), "fw.json")})
	if _, err := eng.SetLateral([]uint16{22}, nil); err != ErrLateralUnsupported {
		t.Fatalf("err: %v", err)
	}
}

// The netsh fallback blocks the complement of the allow list: it must
// cover every address outside it and none inside.
func TestLateralComplement(t *testing.T) {
	allow4 := []string{"10.1.0.0/16", "192.168.5.7/32", "127.0.0.0/8"}
	allow6 := []string{"fd00::/8", "::1/128"}
	out, err := lateralComplement(allow4, allow6)
	if err != nil {
		t.Fatal(err)
	}
	var blocked []netip.Prefix
	for _, c := range out {
		blocked = append(blocked, netip.MustParsePrefix(c))
	}
	var allowed []netip.Prefix
	for _, c := range append(allow4, allow6...) {
		allowed = append(allowed, netip.MustParsePrefix(c))
	}
	in := func(set []netip.Prefix, a netip.Addr) bool {
		for _, p := range set {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	r := rand.New(rand.NewSource(1))
	probes := []netip.Addr{netip.MustParseAddr("10.1.255.255"), netip.MustParseAddr("10.2.0.0"),
		netip.MustParseAddr("192.168.5.7"), netip.MustParseAddr("192.168.5.6"), netip.MustParseAddr("0.0.0.0"),
		netip.MustParseAddr("255.255.255.255"), netip.MustParseAddr("fd12::1"), netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("::1"), netip.MustParseAddr("::2")}
	for i := 0; i < 2000; i++ {
		var b4 [4]byte
		r.Read(b4[:])
		probes = append(probes, netip.AddrFrom4(b4))
		var b16 [16]byte
		r.Read(b16[:])
		probes = append(probes, netip.AddrFrom16(b16))
	}
	for _, a := range probes {
		if in(allowed, a) == in(blocked, a) {
			t.Fatalf("%s: allowed=%v blocked=%v", a, in(allowed, a), in(blocked, a))
		}
	}
	if len(out) > 200 {
		t.Fatalf("complement too large: %d prefixes", len(out))
	}
	if all, _ := lateralComplement(nil, nil); strings.Join(all, " ") != "0.0.0.0/0 ::/0" {
		t.Fatalf("nothing allowed: %v", all)
	}
}

func TestWFPLateralFilters(t *testing.T) {
	fs, err := wfpLateralFilters([]uint16{22, 445}, []string{"10.0.0.0/8"}, []string{"fd00::/8"})
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 4 {
		t.Fatalf("filters: %d", len(fs))
	}
	block := fs[0]
	if block.Permit || block.Layer != layerALEAuthRecvAcceptV4 || len(block.Conds) != 3 ||
		block.Conds[0].FieldKey != conditionIPProtocol || block.Conds[0].Value.Value != ipProtoTCP ||
		block.Conds[1].FieldKey != conditionIPLocalPort || block.Conds[1].Value.Type != fwpUint16 || block.Conds[2].Value.Value != 445 {
		t.Fatalf("block filter: %+v", block)
	}
	if fs[1].Layer != layerALEAuthRecvAcceptV6 || fs[1].Permit {
		t.Fatalf("v6 block: %+v", fs[1])
	}
	p4 := fs[2]
	if !p4.Permit || p4.Layer != layerALEAuthRecvAcceptV4 || len(p4.Conds) != 4 || p4.Conds[3].FieldKey != conditionIPRemoteAddress ||
		p4.V4 == nil || p4.V4.Addr != 0x0a000000 || p4.V4.Mask != 0xff000000 {
		t.Fatalf("v4 permit: %+v", p4)
	}
	if p6 := fs[3]; !p6.Permit || p6.Layer != layerALEAuthRecvAcceptV6 || p6.V6 == nil || p6.V6.PrefixLength != 8 {
		t.Fatalf("v6 permit: %+v", p6)
	}
	if fs, _ := wfpLateralFilters(nil, []string{"10.0.0.0/8"}, nil); fs != nil {
		t.Fatal("no ports, no filters")
	}
}

func TestNetshLateralBlocksTheComplement(t *testing.T) {
	f := newFakeWindows()
	b := f.backend()
	if err := b.SetLateral([]uint16{22, 3389}, []string{"10.0.0.0/8", "127.0.0.0/8"}, []string{"::1/128"}); err != nil {
		t.Fatal(err)
	}
	var adds [][]string
	for _, c := range f.calls {
		if c[2] == "add" {
			adds = append(adds, c)
		}
	}
	if len(adds) != 1 || b.LateralVia() != "netsh" {
		t.Fatalf("rules: %v via %q", f.calls, b.LateralVia())
	}
	rule := strings.Join(adds[0], " ")
	for _, want := range []string{"name=SIEM-LAT-in", "dir=in", "action=block", "protocol=TCP", "localport=22,3389",
		"11.0.0.0/8", "0.0.0.0/5", "::/128"} {
		if !strings.Contains(rule, want) {
			t.Fatalf("rule lacks %q: %s", want, rule)
		}
	}
	if strings.Contains(rule, "10.0.0.0/8") || strings.Contains(rule, "127.") {
		t.Fatalf("an allowed network is blocked: %s", rule)
	}
	f.calls = nil
	if err := b.SetLateral(nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 || f.calls[0][2] != "delete" || b.LateralVia() != "" {
		t.Fatalf("clear: %v", f.calls)
	}
}
