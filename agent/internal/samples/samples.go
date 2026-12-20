// Package samples uploads the files the agent detected as malware to the
// server (server-api routes/malware_samples.py), so analysts can download
// them from the Malware Samples page.
//
// It watches the agent's own detection lines (yara_match, known_malware,
// ml_detection) on the log buffer, reports each one as a sighting, and
// uploads the file only when the server has no copy of that SHA-256 yet: a
// file seen on a hundred hosts is sent once. Detections wait in a small
// queue kept in the state directory, so they survive a restart or the
// server being away.
//
// A quarantined file is locked where it is (root or SYSTEM only); the agent
// runs as one of them and still reads it.
package samples

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/siem-platform/agent/internal/atomicfile"
	"github.com/siem-platform/agent/internal/notify"
	"github.com/siem-platform/agent/internal/tailer"
	"github.com/siem-platform/agent/internal/unpack"
)

const (
	SightingPath = "/api/ingest/samples/sightings"
	UploadPath   = "/api/ingest/samples/" // + sha256
	FileName     = "samples_pending.json"

	maxPending   = 2000             // queue cap; the oldest detection goes first
	maxAttempts  = 8                // per detection, then it is dropped
	repeatWindow = 10 * time.Minute // the same detection again within this is not re-reported
	retryEvery   = time.Minute
	uploadLimit  = 30 * time.Minute // one upload's deadline
)

// pathField is where each detection line names the file.
var pathField = map[string]string{
	"yara_match":    "file",
	"known_malware": "path",
	"ml_detection":  "path",
}

// Detection is one detection line, waiting to be reported.
type Detection struct {
	Path     string    `json:"path"`
	SHA256   string    `json:"sha256"`
	Source   string    `json:"source"`
	Rule     string    `json:"rule,omitempty"`
	Action   string    `json:"action,omitempty"`
	At       time.Time `json:"at"`
	Attempts int       `json:"attempts,omitempty"`
}

func (d Detection) key() string {
	return d.SHA256 + "\x00" + d.Path + "\x00" + d.Source + "\x00" + d.Rule
}

// Transport is the agent's server client (client.Client).
type Transport interface {
	PostContext(ctx context.Context, path string, payload any) (*http.Response, error)
	PutStream(ctx context.Context, path string, body io.Reader, size int64) (*http.Response, error)
}

// Uploader queues detections and sends them; Observe is safe to call from
// any goroutine, Run sends until ctx ends.
type Uploader struct {
	Client    Transport
	StatePath string

	mu      sync.Mutex
	pending []Detection
	recent  map[string]time.Time
	wake    chan struct{}
	now     func() time.Time
}

// New loads the queue left at statePath ("" keeps it in memory only).
func New(c Transport, statePath string) *Uploader {
	u := &Uploader{Client: c, StatePath: statePath, recent: map[string]time.Time{},
		wake: make(chan struct{}, 1), now: time.Now}
	if statePath != "" {
		if data, err := os.ReadFile(statePath); err == nil {
			if err := json.Unmarshal(data, &u.pending); err != nil {
				slog.Warn("samples: queue unreadable, starting empty", "path", statePath, "err", err)
				u.pending = nil
			}
		}
	}
	return u
}

// Parse turns a buffer entry into a detection; ok is false for any other line.
func Parse(entry string) (Detection, bool) {
	logType, _, line := tailer.Decode(entry)
	field, ok := pathField[logType]
	if !ok {
		return Detection{}, false
	}
	f := notify.Fields(line)
	d := Detection{Path: f[field], SHA256: strings.ToLower(f["sha256"]), Source: logType, Action: f["action"]}
	switch logType {
	case "yara_match":
		d.Rule = f["rule"]
	case "known_malware":
		if l := f["label"]; l != "unknown" {
			d.Rule = l
		}
		if d.Rule == "" {
			d.Rule = "known malware"
		}
	case "ml_detection":
		d.Rule = strings.TrimSpace("ML " + f["level"])
	}
	if d.Path == "" || !validSHA256(d.SHA256) {
		return Detection{}, false
	}
	return d, true
}

// Observe takes every buffer entry (buffer.SetObserver); detections are queued.
func (u *Uploader) Observe(entry string) {
	if d, ok := Parse(entry); ok {
		u.Add(d)
	}
}

// Add queues d unless the same detection was queued within repeatWindow.
func (u *Uploader) Add(d Detection) {
	now := u.now()
	if d.At.IsZero() {
		d.At = now
	}
	u.mu.Lock()
	k := d.key()
	if t, ok := u.recent[k]; ok && now.Sub(t) < repeatWindow {
		u.mu.Unlock()
		return
	}
	u.recent[k] = now
	for rk, t := range u.recent { // keep the map small
		if now.Sub(t) >= repeatWindow {
			delete(u.recent, rk)
		}
	}
	u.pending = append(u.pending, d)
	if over := len(u.pending) - maxPending; over > 0 {
		u.pending = append([]Detection(nil), u.pending[over:]...)
	}
	u.saveLocked()
	u.mu.Unlock()
	select {
	case u.wake <- struct{}{}:
	default:
	}
}

// Pending is how many detections wait (for tests and health).
func (u *Uploader) Pending() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.pending)
}

func (u *Uploader) saveLocked() {
	if u.StatePath == "" {
		return
	}
	data, err := json.Marshal(u.pending)
	if err == nil {
		err = atomicfile.Write(u.StatePath, data, 0o600)
	}
	if err != nil {
		slog.Warn("samples: queue not saved", "err", err)
	}
}

// Run sends queued detections, now and whenever one arrives, retrying every
// minute while the server is away.
func (u *Uploader) Run(ctx context.Context) {
	t := time.NewTicker(retryEvery)
	defer t.Stop()
	for {
		u.Flush(ctx)
		select {
		case <-ctx.Done():
			return
		case <-u.wake:
		case <-t.C:
		}
	}
}

// Flush sends what is queued, oldest first, and stops at the first failure
// that says the server cannot take it now (it is retried on the next round).
func (u *Uploader) Flush(ctx context.Context) {
	for ctx.Err() == nil {
		u.mu.Lock()
		if len(u.pending) == 0 {
			u.mu.Unlock()
			return
		}
		d := u.pending[0]
		u.mu.Unlock()

		err := u.send(ctx, d)
		var perm permanent
		u.mu.Lock()
		if len(u.pending) == 0 || u.pending[0].key() != d.key() || !u.pending[0].At.Equal(d.At) {
			u.mu.Unlock()
			continue // the queue moved under us (trimmed): look again
		}
		switch {
		case err == nil:
			u.pending = u.pending[1:]
		case errors.As(err, &perm):
			slog.Warn("samples: dropped", "path", d.Path, "sha256", d.SHA256, "err", err)
			u.pending = u.pending[1:]
		default:
			u.pending[0].Attempts++
			if u.pending[0].Attempts >= maxAttempts {
				slog.Warn("samples: dropped after retries", "path", d.Path, "sha256", d.SHA256, "err", err)
				u.pending = u.pending[1:]
			} else {
				u.saveLocked()
				u.mu.Unlock()
				slog.Debug("samples: will retry", "path", d.Path, "err", err)
				return
			}
		}
		u.saveLocked()
		u.mu.Unlock()
	}
}

// permanent: the server refused this detection for good (malformed).
type permanent struct{ error }

// onDisk is the file to read: a match inside an archive names
// "<archive>|<member>", and the archive is what is on disk.
func onDisk(path string) string {
	if st, err := os.Stat(path); err == nil && st.Mode().IsRegular() {
		return path
	}
	if i := strings.Index(path, unpack.Sep); i > 0 {
		return path[:i]
	}
	return path
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !st.Mode().IsRegular() {
		return "", 0, fmt.Errorf("not a regular file")
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

type sightingReq struct {
	SHA256         string `json:"sha256"`
	Path           string `json:"path"`
	Source         string `json:"source"`
	Rule           string `json:"rule"`
	Action         string `json:"action"`
	DetectedSHA256 string `json:"detected_sha256"`
	Size           int64  `json:"size"`
}

// send reports d and uploads the file when the server asks for it. A file
// that is gone is still reported, under the hash the detection named.
func (u *Uploader) send(ctx context.Context, d Detection) error {
	file := onDisk(d.Path)
	sha, size, herr := hashFile(file)
	req := sightingReq{SHA256: d.SHA256, Path: d.Path, Source: d.Source, Rule: clip(d.Rule, 255),
		Action: clip(d.Action, 32), DetectedSHA256: d.SHA256}
	if herr == nil {
		req.SHA256, req.Size = sha, size
	}
	var out struct {
		Upload bool   `json:"upload"`
		Status string `json:"status"`
	}
	if err := u.post(ctx, req, &out); err != nil {
		return err
	}
	if out.Status == "pending_approval" {
		return errors.New("agent pending approval")
	}
	if !out.Upload || herr != nil {
		if out.Upload {
			slog.Info("samples: server wants the file but it cannot be read", "path", file, "err", herr)
		}
		return nil
	}
	return u.upload(ctx, file, sha, size)
}

func (u *Uploader) post(ctx context.Context, req sightingReq, out any) error {
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := u.Client.PostContext(rctx, SightingPath, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == http.StatusOK:
		return json.Unmarshal(body, out)
	case resp.StatusCode == http.StatusNotFound:
		return permanent{fmt.Errorf("server has no malware sample endpoint (older server)")}
	case resp.StatusCode == http.StatusUnprocessableEntity || resp.StatusCode == http.StatusBadRequest:
		return permanent{fmt.Errorf("sighting refused: %d %s", resp.StatusCode, strings.TrimSpace(string(body)))}
	default:
		return fmt.Errorf("sighting: %d", resp.StatusCode)
	}
}

func (u *Uploader) upload(ctx context.Context, file, sha string, size int64) error {
	f, err := os.Open(file)
	if err != nil {
		return nil // gone since it was hashed: nothing to send
	}
	defer f.Close()
	uctx, cancel := context.WithTimeout(ctx, uploadLimit)
	defer cancel()
	resp, err := u.Client.PutStream(uctx, UploadPath+sha, io.LimitReader(f, size), size)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		slog.Info("samples: uploaded", "path", file, "sha256", sha, "size", size)
		return nil
	case resp.StatusCode == http.StatusUnprocessableEntity:
		// the bytes no longer match (the file changed after it was hashed):
		// the next round hashes it again
		return fmt.Errorf("upload refused: %s", strings.TrimSpace(string(body)))
	default:
		return fmt.Errorf("upload: %d", resp.StatusCode)
	}
}

func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
