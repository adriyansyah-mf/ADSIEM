package lateral

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/siem-platform/agent/internal/firewall"
	"github.com/siem-platform/agent/internal/tailer"
)

type fakeFW struct {
	calls [][]uint16
	allow [][]string
	err   error
}

func (f *fakeFW) SetLateral(ports []uint16, allow []string) (firewall.LateralResult, error) {
	f.calls = append(f.calls, ports)
	f.allow = append(f.allow, allow)
	if f.err != nil {
		return firewall.LateralResult{}, f.err
	}
	return firewall.LateralResult{Ports: ports, Allowed: append(append([]string{}, allow...), "127.0.0.0/8"),
		Backend: "nft"}, nil
}

type lines struct{ got []string }

func (l *lines) push(_, line string) { l.got = append(l.got, line) }

func TestNewPlan(t *testing.T) {
	p := NewPlan("", nil, nil)
	if p.Mode != ModeOff || ports(p.Ports) != "22,135,139,445,3389,5985,5986" {
		t.Fatalf("defaults: %+v", p)
	}
	p = NewPlan("block", []int{3389, 22, 70000, 0}, []string{" 10.0.0.0/8 ", ""})
	if p.Mode != ModeBlock || ports(p.Ports) != "22,3389" || len(p.Allow) != 1 || p.Allow[0] != "10.0.0.0/8" {
		t.Fatalf("plan: %+v", p)
	}
}

func TestGuardApply(t *testing.T) {
	fw := &fakeFW{}
	var out lines
	g := &Guard{FW: fw, Push: out.push}

	g.Apply(NewPlan("block", nil, nil))
	if len(fw.calls) != 0 || !strings.Contains(out.got[0], "action=failed mode=block") ||
		!strings.Contains(out.got[0], "lateral_allow is empty") {
		t.Fatalf("empty allow list: %v %v", fw.calls, out.got)
	}
	plan := NewPlan("block", []int{22, 445}, []string{"10.0.0.0/8"})
	g.Apply(plan)
	g.Apply(plan) // unchanged: nothing again
	if len(fw.calls) != 1 || !g.Enforced() || len(out.got) != 2 ||
		out.got[1] != `event=lateral_guard action=enforced mode=block ports=22,445 allow="10.0.0.0/8,127.0.0.0/8" backend=nft` {
		t.Fatalf("block: %v %v", fw.calls, out.got)
	}
	g.Apply(NewPlan("audit", []int{22, 445}, []string{"10.0.0.0/8"}))
	if len(fw.calls) != 2 || fw.calls[1] != nil || g.Enforced() || out.got[2] != "event=lateral_guard action=removed mode=audit" {
		t.Fatalf("audit after block: %v %v", fw.calls, out.got)
	}
	g.Apply(NewPlan("off", nil, nil))
	if len(fw.calls) != 2 || len(out.got) != 3 {
		t.Fatalf("off after audit touched the firewall: %v %v", fw.calls, out.got)
	}
	fw.err = errors.New("nft: permission denied")
	g.Apply(plan)
	if g.Enforced() || !strings.Contains(out.got[3], `action=failed mode=block ports=22,445 error="nft: permission denied"`) {
		t.Fatalf("failure: %v", out.got)
	}
	fw.err = nil
	g.Apply(plan) // a failed plan is tried again
	if !g.Enforced() {
		t.Fatal("not retried")
	}
}

func TestGuardObserveReportsOutsiders(t *testing.T) {
	var out lines
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	g := &Guard{FW: &fakeFW{}, Push: out.push, now: func() time.Time { return now },
		locals: func() map[netip.Addr]bool { return map[netip.Addr]bool{netip.MustParseAddr("10.0.0.5"): true} }}
	g.Observe(tailer.Encode("linux_network_accept", "x")) // no plan yet
	g.Apply(NewPlan("audit", nil, []string{"10.0.9.0/24"}))

	linux := func(src, dst string, lport int) string {
		return tailer.Encode("linux_network_accept", "ts=x pid=1 tgid=900 uid=0 gid=0 comm=sshd action=network_accept proto=tcp "+
			"direction=inbound src="+src+" dport=51000 dst="+dst+" lport="+itoa(lport)+" host= private_dst=true")
	}
	win := func(src string, port int, initiated string) string {
		return tailer.Encode("windows_etw_network", `EventID=3 Channel="ETW" ProcessId="4" Image="System" Protocol="tcp" `+
			`Initiated="`+initiated+`" SourceIp="`+src+`" SourcePort="50000" DestinationIp="10.0.0.5" DestinationPort="`+itoa(port)+`"`)
	}
	g.Observe(linux("10.0.7.7", "10.0.0.5", 22))   // reported
	g.Observe(linux("10.0.0.5", "10.0.7.7", 22))   // same peer, sides swapped: deduped
	g.Observe(linux("10.0.9.4", "10.0.0.5", 22))   // allowed
	g.Observe(linux("10.0.7.7", "10.0.0.5", 8080)) // not a watched port
	g.Observe(linux("127.0.0.1", "127.0.0.1", 22)) // loopback
	g.Observe(win("10.0.3.3", 445, "false"))       // reported
	g.Observe(win("10.0.3.3", 445, "true"))        // outbound: not this
	if len(out.got) != 2 ||
		out.got[0] != `event=lateral_guard action=inbound mode=audit src=10.0.7.7 port=22 service=ssh pid=900 image="sshd"` ||
		out.got[1] != `event=lateral_guard action=inbound mode=audit src=10.0.3.3 port=445 service=smb pid=4 image="System"` {
		t.Fatalf("lines: %q", out.got)
	}
	now = now.Add(2 * time.Hour)
	g.Observe(linux("10.0.7.7", "10.0.0.5", 22))
	if len(out.got) != 3 {
		t.Fatal("not reported again after the dedupe window")
	}
	g.Apply(NewPlan("off", nil, nil))
	g.Observe(win("10.0.4.4", 3389, "false"))
	if len(out.got) != 3 {
		t.Fatal("off still reports")
	}
}

func itoa(i int) string { return strconv.Itoa(i) }
