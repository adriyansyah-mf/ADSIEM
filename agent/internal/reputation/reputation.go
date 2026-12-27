// Package reputation asks the server on how many hosts of the agent's group
// a program hash ran (server-api /api/ingest/prevalence, from the worker's
// behaviour baselines). Static ML uses it the way cloud protection blocks a
// file at first sight: an unsigned file that scores malicious, and that no
// other host of the fleet ever ran, is certain enough to quarantine
// (internal/mlscan Rare). Unknown (offline, error) never changes a verdict.
package reputation

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Path is the server endpoint.
const Path = "/api/ingest/prevalence"

const (
	ttl      = time.Hour
	backoff  = time.Minute
	timeout  = 3 * time.Second
	maxCache = 10000
)

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Client caches answers for an hour.
type Client struct {
	Post func(ctx context.Context, path string, payload any) (*http.Response, error)

	mu       sync.Mutex
	cache    map[string]entry
	failedAt time.Time
	now      func() time.Time
}

type entry struct {
	hosts int
	at    time.Time
}

func (c *Client) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// Hosts returns on how many hosts of the group the hash ran; ok is false
// when the server could not be asked.
func (c *Client) Hosts(ctx context.Context, sha string) (int, bool) {
	sha = strings.ToLower(strings.TrimSpace(sha))
	if !sha256Hex.MatchString(sha) || c.Post == nil {
		return 0, false
	}
	now := c.clock()
	c.mu.Lock()
	if e, ok := c.cache[sha]; ok && now.Sub(e.at) < ttl {
		c.mu.Unlock()
		return e.hosts, true
	}
	if !c.failedAt.IsZero() && now.Sub(c.failedAt) < backoff {
		c.mu.Unlock()
		return 0, false
	}
	c.mu.Unlock()
	n, err := c.ask(ctx, sha)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.failedAt = now
		return 0, false
	}
	c.failedAt = time.Time{}
	if c.cache == nil || len(c.cache) >= maxCache {
		c.cache = map[string]entry{}
	}
	c.cache[sha] = entry{hosts: n, at: now}
	return n, true
}

type errStatus int

func (e errStatus) Error() string { return "reputation: HTTP " + http.StatusText(int(e)) }

func (c *Client) ask(ctx context.Context, sha string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := c.Post(ctx, Path, map[string]any{"sha256": []string{sha}})
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, errStatus(resp.StatusCode)
	}
	var out struct {
		Hosts map[string]int `json:"hosts"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out); err != nil {
		return 0, err
	}
	return out.Hosts[sha], nil
}
