package scriptscan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"sync"
	"time"
)

// TestMarker makes the AMSI provider refuse a script in block mode, like the
// EICAR string for files: a harmless way to check the chain end to end
// (Write-Host '<marker>' in PowerShell fails with "This script contains
// malicious content").
const TestMarker = "SIEM-AMSI-TEST-6f1d2c7e-3b8a-4f5e-9c0d-1a2b3c4d5e6f"

const (
	verdictTTL = 10 * time.Minute
	maxCached  = 20000
)

// verdict is a scan result, kept per content hash (the decision depends on
// the mode at the time of asking, the result does not).
type verdict struct {
	severity string
	names    []string
	excerpt  string
	at       time.Time
}

type verdicts struct {
	mu sync.Mutex
	m  map[string]verdict
}

func (v *verdicts) get(sha string) (verdict, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	r, ok := v.m[sha]
	if !ok || time.Since(r.at) > verdictTTL {
		return verdict{}, false
	}
	return r, true
}

func (v *verdicts) put(sha string, r verdict) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.m == nil || len(v.m) >= maxCached {
		v.m = map[string]verdict{}
	}
	r.at = time.Now()
	v.m[sha] = r
}

// Judge scans a script synchronously, for the AMSI provider (internal/amsi),
// before it runs: it returns true when the script must not run, which is in
// script_scan block mode for a high or critical rule. The match is reported
// once per content (action blocked or detected), and the AMSI ETW copy of
// the same content is not reported again. Nothing is killed: the script
// simply does not run.
func (s *Scanner) Judge(ctx context.Context, sc Script) bool {
	s.init()
	mode := "detect"
	if s.Action != nil {
		mode = s.Action()
	}
	if mode == "off" || sc.PID == s.Self || len(sc.Content) == 0 {
		return false
	}
	if len(sc.Content) > maxScript {
		sc.Content = sc.Content[:maxScript]
	}
	sum := sha256.Sum256(sc.Content)
	sha := hex.EncodeToString(sum[:])
	if s.Excluded != nil && s.Excluded(sc.Image, sc.Name, sha) {
		return false
	}
	v, ok := s.judged.get(sha)
	if !ok {
		var err error
		if v, err = s.verdictOf(ctx, sc); err != nil {
			// no verdict: let this request run, keep nothing, scan the next
			slog.Warn("scriptscan: AMSI content not scanned", "app", sc.App, "pid", sc.PID, "err", err)
			return false
		}
		s.judged.put(sha, v)
	}
	if len(v.names) == 0 {
		return false
	}
	block := mode == "block" && (v.severity == "critical" || v.severity == "high")
	if s.first(sha) {
		action := "detected"
		if block {
			action = "blocked"
		}
		slog.Warn("scriptscan: malicious script (AMSI provider)", "app", sc.App, "pid", sc.PID, "rules", v.names, "action", action)
		s.Push(LogType, Line(sc, sha, action, v.severity, v.names, v.excerpt, ""))
	}
	return block
}

// verdictOf scans the content; an error means the scan did not finish.
func (s *Scanner) verdictOf(ctx context.Context, sc Script) (verdict, error) {
	if bytes.Contains(sc.Content, []byte(TestMarker)) {
		return verdict{severity: "high", names: []string{"siem/amsi_test"}, excerpt: TestMarker}, nil
	}
	if s.Yara == nil {
		return verdict{}, nil
	}
	matches, err := s.Yara.ScanBytes(ctx, sc.Content)
	if err != nil {
		return verdict{}, err
	}
	if len(matches) == 0 {
		return verdict{}, nil
	}
	names := make([]string, 0, len(matches))
	for _, m := range matches {
		names = append(names, s.Yara.RuleName(m.Namespace)+"/"+m.Rule)
	}
	return verdict{severity: worst(matches), names: names, excerpt: excerpt(sc.Content, matches)}, nil
}
