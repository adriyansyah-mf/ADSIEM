package samples

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/siem-platform/agent/internal/tailer"
)

type fakeServer struct {
	mu        sync.Mutex
	stored    map[string][]byte
	sightings []sightingReq
	down      bool
	approved  bool
}

func newFake() *fakeServer { return &fakeServer{stored: map[string][]byte{}, approved: true} }

func reply(code int, v any) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewReader(b))}
}

func (f *fakeServer) PostContext(_ context.Context, path string, payload any) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return reply(503, nil), nil
	}
	if path != SightingPath {
		return reply(404, nil), nil
	}
	req := payload.(sightingReq)
	f.sightings = append(f.sightings, req)
	if !f.approved {
		return reply(200, map[string]any{"upload": false, "status": "pending_approval"}), nil
	}
	_, have := f.stored[req.SHA256]
	return reply(200, map[string]any{"upload": !have}), nil
}

func (f *fakeServer) PutStream(_ context.Context, path string, body io.Reader, size int64) (*http.Response, error) {
	data, _ := io.ReadAll(body)
	sha := strings.TrimPrefix(path, UploadPath)
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != sha || int64(len(data)) != size {
		return reply(422, map[string]string{"detail": "mismatch"}), nil
	}
	f.mu.Lock()
	f.stored[sha] = data
	f.mu.Unlock()
	return reply(201, nil), nil
}

func writeSample(t *testing.T, dir, name, content string) (string, string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(content))
	return p, hex.EncodeToString(sum[:])
}

func yaraLine(path, sha, rule string) string {
	return tailer.Encode("yara_match", `event=yara_match rule="`+rule+`" namespace="community" severity=critical file="`+
		strings.ReplaceAll(path, `\`, `\\`)+`" sha256=`+sha+` size=10 tags="" strings="" trigger=create description="" action=quarantined`)
}

func TestParseDetectionLines(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	cases := []struct {
		entry string
		want  Detection
	}{
		{yaraLine(`C:\Users\x\evil.exe`, sha, "Win_Emotet"), Detection{Path: `C:\Users\x\evil.exe`, SHA256: sha, Source: "yara_match", Rule: "Win_Emotet", Action: "quarantined"}},
		{tailer.Encode("known_malware", `event=known_malware action=blocked trigger=exec label="AgentTesla" sha256=`+sha+` path="/tmp/a" engine=lsm`),
			Detection{Path: "/tmp/a", SHA256: sha, Source: "known_malware", Rule: "AgentTesla", Action: "blocked"}},
		{tailer.Encode("known_malware", `event=known_malware action=detected trigger=file label="unknown" sha256=`+sha+` path="/tmp/b" engine=fanotify`),
			Detection{Path: "/tmp/b", SHA256: sha, Source: "known_malware", Rule: "known malware", Action: "detected"}},
		{tailer.Encode("ml_detection", `event=ml_detection action=detected level=high kind=pe engine=static score=0.9900 threshold=0.8000 sha256=`+sha+` path="/tmp/c" size=3`),
			Detection{Path: "/tmp/c", SHA256: sha, Source: "ml_detection", Rule: "ML high", Action: "detected"}},
	}
	for _, c := range cases {
		got, ok := Parse(c.entry)
		if !ok || got != c.want {
			t.Errorf("Parse(%q) = %+v, %v; want %+v", c.entry, got, ok, c.want)
		}
	}
	for _, e := range []string{
		tailer.Encode("linux_process_exec", "event=exec sha256="+sha+" path=/bin/ls"),
		tailer.Encode("yara_match", `event=yara_match rule="x" file="/tmp/x" sha256=nothex`),
		tailer.Encode("ml_detection", `event=ml_detection sha256=`+sha),
	} {
		if d, ok := Parse(e); ok {
			t.Errorf("Parse(%q) = %+v, want no detection", e, d)
		}
	}
}

func TestUploadsOncePerHash(t *testing.T) {
	dir := t.TempDir()
	p1, sha := writeSample(t, dir, "a.exe", "MZ evil bytes")
	p2, _ := writeSample(t, dir, "copy.exe", "MZ evil bytes")
	srv := newFake()
	u := New(srv, filepath.Join(dir, FileName))
	u.Observe(yaraLine(p1, sha, "Rule_A"))
	u.Observe(yaraLine(p2, sha, "Rule_A"))
	u.Flush(context.Background())

	if string(srv.stored[sha]) != "MZ evil bytes" {
		t.Fatalf("stored = %q", srv.stored[sha])
	}
	if len(srv.sightings) != 2 {
		t.Fatalf("sightings = %d, want 2 (one per path)", len(srv.sightings))
	}
	if u.Pending() != 0 {
		t.Fatalf("pending = %d", u.Pending())
	}
}

func TestRepeatedDetectionIsReportedOnce(t *testing.T) {
	dir := t.TempDir()
	p, sha := writeSample(t, dir, "a.exe", "x")
	u := New(newFake(), "")
	clock := time.Unix(1000, 0)
	u.now = func() time.Time { return clock }
	u.Observe(yaraLine(p, sha, "R"))
	u.Observe(yaraLine(p, sha, "R"))
	if u.Pending() != 1 {
		t.Fatalf("pending = %d, want 1", u.Pending())
	}
	clock = clock.Add(repeatWindow)
	u.Observe(yaraLine(p, sha, "R"))
	if u.Pending() != 2 {
		t.Fatalf("pending = %d, want 2 after the window", u.Pending())
	}
}

func TestQueueSurvivesServerDownAndRestart(t *testing.T) {
	dir := t.TempDir()
	p, sha := writeSample(t, dir, "a.exe", "payload")
	state := filepath.Join(dir, FileName)
	srv := newFake()
	srv.down = true
	u := New(srv, state)
	u.Observe(yaraLine(p, sha, "R"))
	u.Flush(context.Background())
	if u.Pending() != 1 {
		t.Fatalf("pending = %d, want 1 while the server is down", u.Pending())
	}

	srv.down = false
	u2 := New(srv, state) // the agent restarted
	if u2.Pending() != 1 {
		t.Fatalf("reloaded pending = %d", u2.Pending())
	}
	u2.Flush(context.Background())
	if u2.Pending() != 0 || srv.stored[sha] == nil {
		t.Fatalf("pending = %d, stored = %v", u2.Pending(), srv.stored[sha] != nil)
	}
}

func TestArchiveMemberUploadsTheArchive(t *testing.T) {
	dir := t.TempDir()
	archive, archiveSHA := writeSample(t, dir, "bundle.zip", "PK archive bytes")
	inner := strings.Repeat("cd", 32)
	srv := newFake()
	u := New(srv, "")
	u.Observe(yaraLine(archive+"|payload.exe", inner, "R"))
	u.Flush(context.Background())
	if srv.stored[archiveSHA] == nil {
		t.Fatal("archive not uploaded")
	}
	if s := srv.sightings[0]; s.SHA256 != archiveSHA || s.DetectedSHA256 != inner {
		t.Fatalf("sighting = %+v", s)
	}
}

func TestMissingFileIsStillReported(t *testing.T) {
	sha := strings.Repeat("ef", 32)
	srv := newFake()
	u := New(srv, "")
	u.Observe(yaraLine(filepath.Join(t.TempDir(), "gone.exe"), sha, "R"))
	u.Flush(context.Background())
	if len(srv.sightings) != 1 || srv.sightings[0].SHA256 != sha || len(srv.stored) != 0 {
		t.Fatalf("sightings = %+v stored = %d", srv.sightings, len(srv.stored))
	}
	if u.Pending() != 0 {
		t.Fatalf("pending = %d", u.Pending())
	}
}

func TestPendingApprovalRetries(t *testing.T) {
	dir := t.TempDir()
	p, sha := writeSample(t, dir, "a.exe", "x")
	srv := newFake()
	srv.approved = false
	u := New(srv, "")
	u.Observe(yaraLine(p, sha, "R"))
	u.Flush(context.Background())
	if u.Pending() != 1 || len(srv.stored) != 0 {
		t.Fatalf("pending = %d stored = %d", u.Pending(), len(srv.stored))
	}
}
