package heartbeat

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/siem-platform/agent/internal/update"
)

// The server's offer (services/agent_update.offer_for) and the agent's status
// (schemas.AgentUpdateStatus) are one contract across two languages.
func TestUpdateOfferAndStatusWireFormat(t *testing.T) {
	var resp HeartbeatResponse
	body := `{"config_hash":"h","update":{"version":"2.0.0","revision":3,
		"url":"/api/agent/update/package/siem-agent_2.0.0_amd64.deb",
		"signed":{"manifest":"bWFu","signature":"c2ln","key_id":"k1"}}}`
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatal(err)
	}
	o := resp.Update
	if o == nil || o.Version != "2.0.0" || o.Revision != 3 || o.Signed.Manifest != "bWFu" || o.Signed.KeyID != "k1" {
		t.Fatalf("offer %+v", o)
	}
	var none HeartbeatResponse
	_ = json.Unmarshal([]byte(`{"config_hash":"h","update":null}`), &none)
	if none.Update != nil {
		t.Fatal("null offer decoded as an offer")
	}

	b, _ := json.Marshal(HeartbeatRequest{AgentID: "a", Update: &update.Status{Kind: "deb", OS: "linux",
		Arch: "amd64", State: "failed", Target: "2.0.0", Revision: 3, Attempts: 1, Error: "x"}})
	for _, want := range []string{`"kind":"deb"`, `"state":"failed"`, `"target":"2.0.0"`, `"revision":3`, `"attempts":1`} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("status %s lacks %s", b, want)
		}
	}
	b, _ = json.Marshal(HeartbeatRequest{AgentID: "a"})
	if strings.Contains(string(b), `"update"`) {
		t.Fatalf("no updater, yet the heartbeat reports one: %s", b)
	}
}

func TestHeartbeatEvidenceProtocolFollowsTheLatestResponse(t *testing.T) {
	defer storeEvidenceProtocols(nil, 0)
	for _, c := range []struct {
		protocols []int
		batchMax  int
		want      bool
		wantBatch int
	}{
		{[]int{2}, 0, true, 0}, // a server without the batch endpoint
		{[]int{2}, 500, true, 500},
		{nil, 500, false, 0}, // the server disabled its inbox: stop sending v2
		{[]int{1, 2, 3}, -1, true, 0},
		{[]int{1, 3}, 0, false, 0},
	} {
		storeEvidenceProtocols(c.protocols, c.batchMax)
		if got := SupportsEvidenceV2(); got != c.want {
			t.Fatalf("protocols %v: supported=%v", c.protocols, got)
		}
		if got := EvidenceBatchMax(); got != c.wantBatch {
			t.Fatalf("protocols %v batch %d: batch max %d", c.protocols, c.batchMax, got)
		}
	}
}

func TestLegacyHeartbeatOmitsEvidenceHealth(t *testing.T) {
	b, err := json.Marshal(HeartbeatRequest{AgentID: "a", Status: "online"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "evidence_health") {
		t.Fatalf("legacy heartbeat carries evidence_health: %s", b)
	}
	b, _ = json.Marshal(HeartbeatRequest{AgentID: "a", EvidenceHealth: map[string]int{"version": 1}})
	if !strings.Contains(string(b), `"evidence_health":{"version":1}`) {
		t.Fatalf("durable heartbeat lost evidence_health: %s", b)
	}
}

func TestIntegrityHashesBinaryAndConfig(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfg, []byte("server: {url: x}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ConfigPath = cfg
	defer func() { ConfigPath = "" }()

	first := currentIntegrity()
	if first == nil || len(first.BinarySHA256) != 64 || len(first.ConfigSHA256) != 64 {
		t.Fatalf("integrity %+v", first)
	}
	if err := os.WriteFile(cfg, []byte("server: {url: y}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	second := currentIntegrity()
	if second.ConfigSHA256 == first.ConfigSHA256 || second.BinarySHA256 != first.BinarySHA256 {
		t.Fatalf("an edited config must change only the config hash: %+v → %+v", first, second)
	}

	// the uninstall token hash from the server: stored once, then enforced
	if err := VerifyUninstallToken(cfg, ""); err != nil {
		t.Fatalf("nothing provisioned yet must allow removal: %v", err)
	}
	sum := sha256.Sum256([]byte("tok-123"))
	storeUninstallHash(hex.EncodeToString(sum[:]))
	if err := VerifyUninstallToken(cfg, "wrong"); err != ErrUninstallRefused {
		t.Fatalf("wrong token: %v", err)
	}
	if err := VerifyUninstallToken(cfg, ""); err != ErrUninstallRefused {
		t.Fatalf("missing token: %v", err)
	}
	if err := VerifyUninstallToken(cfg, " tok-123\n"); err != nil {
		t.Fatalf("right token: %v", err)
	}

	// a missing config: empty once (an upgrade may be replacing it), then
	// Unreadable, which the server sees as a change; a good hash resets it
	ConfigPath = filepath.Join(t.TempDir(), "missing.yaml")
	if in := currentIntegrity(); in.ConfigSHA256 != "" || in.BinarySHA256 == "" {
		t.Fatalf("a missing config hashes as empty the first time: %+v", in)
	}
	if in := currentIntegrity(); in.ConfigSHA256 != Unreadable {
		t.Fatalf("a config missing twice in a row must be %q: %+v", Unreadable, in)
	}
	ConfigPath = cfg
	if in := currentIntegrity(); len(in.ConfigSHA256) != 64 {
		t.Fatalf("readable again: %+v", in)
	}
	ConfigPath = filepath.Join(t.TempDir(), "missing.yaml")
	if in := currentIntegrity(); in.ConfigSHA256 != "" {
		t.Fatalf("the failure count must reset after a good hash: %+v", in)
	}
}

// The loop always reports the config status, "" included: the server stores
// what it gets, so an empty version or error clears the one it had. Stopping
// and uninstall-check heartbeats have no status and must not clear it.
func TestConfigStatusIsSentEvenWhenEmpty(t *testing.T) {
	old := ConfigStatus
	t.Cleanup(func() { ConfigStatus = old })
	ConfigStatus = func() (string, string) { return "", "" }
	p := HeartbeatRequest{AgentID: "a"}
	addConfigStatus(&p)
	b, _ := json.Marshal(p)
	if !strings.Contains(string(b), `"config_version":""`) || !strings.Contains(string(b), `"config_error":""`) {
		t.Fatalf("empty config status not sent: %s", b)
	}
	ConfigStatus = func() (string, string) { return "0123456789abcdef", "boom" }
	p = HeartbeatRequest{AgentID: "a"}
	addConfigStatus(&p)
	b, _ = json.Marshal(p)
	if !strings.Contains(string(b), `"config_version":"0123456789abcdef"`) || !strings.Contains(string(b), `"config_error":"boom"`) {
		t.Fatalf("config status lost: %s", b)
	}
	b, _ = json.Marshal(HeartbeatRequest{AgentID: "a", Status: "stopping"})
	if strings.Contains(string(b), "config_") {
		t.Fatalf("stopping heartbeat carries a config status: %s", b)
	}
}

func TestHostAddressesSkipsLocalOnlyAddresses(t *testing.T) {
	orig := listAddrs
	defer func() { listAddrs = orig }()
	cidr := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	listAddrs = func() ([]net.Addr, error) {
		return []net.Addr{cidr("127.0.0.1/8"), cidr("::1/128"), cidr("fe80::1/64"), cidr("2001:db8::5/64"),
			cidr("192.168.1.20/24"), cidr("169.254.3.4/16"), cidr("192.168.1.20/24"), cidr("10.8.0.2/32")}, nil
	}
	got := hostAddresses()
	want := []string{"192.168.1.20", "10.8.0.2", "2001:db8::5"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("hostAddresses() = %v, want %v", got, want)
	}
}
