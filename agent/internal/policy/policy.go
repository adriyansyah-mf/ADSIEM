// Package policy is the group protection policy from the server
// (server-api services/agent_policy.py): which protections run, and the
// exclusions each one honours. Linux and Windows read the same policy.
package policy

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/siem-platform/agent/internal/config"
)

// Path is the agent endpoint that returns this agent's group policy.
const Path = "/api/ingest/policy"

// FileName is the saved policy in the state directory.
const FileName = "policy.json"

// Scopes an exclusion can apply to.
const (
	ScopePrevention = "prevention"
	ScopeMalware    = "malware"
	ScopeYara       = "yara"
	ScopeRansomware = "ransomware"
	ScopeScript     = "script"
	ScopeML         = "ml"
	// ScopeIOA: the behaviour chains of internal/ioa.
	ScopeIOA = "ioa"
	// ScopePersistence: the persistence guard (internal/persist); Image is
	// the program an entry starts, Path its location, CommandLine what it runs.
	ScopePersistence = "persistence"
)

// Exclusion: Kind path_prefix, image (full path, or a file name in any
// folder), sha256 or command_line (substring).
type Exclusion struct {
	Kind   string   `json:"kind"`
	Value  string   `json:"value"`
	Scopes []string `json:"scopes"`
}

// Settings are the policy's switches and exclusions.
type Settings struct {
	PreventionEnabled bool   `json:"prevention_enabled"`
	YaraOnAccess      bool   `json:"yara_on_access"`
	RansomwareMode    string `json:"ransomware_mode"` // off, report, stop
	RansomwareIsolate bool   `json:"ransomware_isolate"`
	// RansomwareRollback: "auto" keeps hourly snapshots of RollbackPaths
	// (empty: internal/rollback DefaultRoots) and restores what a process
	// changed once RansomGuard stopped it; "off" (default, and empty from an
	// older server) takes none.
	RansomwareRollback string   `json:"ransomware_rollback"`
	RollbackPaths      []string `json:"rollback_paths"`
	NotifyUser         bool     `json:"notify_user"`
	ScriptScan         string   `json:"script_scan"` // off, detect, block
	// AMSIProvider: "on" registers the agent's AMSI provider on Windows
	// (internal/amsi), so scripts are judged before they run and
	// script_scan block refuses them; "off" (default, and empty from an
	// older server) removes it.
	AMSIProvider string `json:"amsi_provider"`
	// MLAction: the static ML check of scanned files (internal/mlscan):
	// off, detect or block (quarantine malicious files); empty (a server
	// from before it) is detect.
	MLAction string `json:"ml_action"`
	// YaraAction: what a YARA match on a file does (internal/yarascan):
	// detect, or quarantine when the rule is at least YaraQuarantineLevel
	// (high or critical; empty is critical). Empty (a server from before it)
	// is detect.
	YaraAction          string `json:"yara_action"`
	YaraQuarantineLevel string `json:"yara_quarantine_level"`
	// ExecScan: on Linux, a program outside the OS's directories is held at
	// exec until the file engines scanned it (fanotify, fail open); on or
	// off. Empty (a server from before it) is on.
	ExecScan string `json:"exec_scan"`
	// IOA: behaviour chains (internal/ioa): off, detect or block (stop a
	// high or critical chain); empty (a server from before it) is detect.
	IOA string `json:"ioa"`
	// AppControl: Windows App Control (internal/appcontrol) built from the
	// prevention block rules: off, audit or enforce; empty (a server from
	// before it) is off.
	AppControl string `json:"app_control"`
	// ExploitProtection: the OS's own exploit mitigations
	// (internal/exploitguard): off, audit or enforce; empty (a server from
	// before it) is off. ExploitProtectionApps: more Windows programs (file
	// names) for the per-program mitigations.
	ExploitProtection     string   `json:"exploit_protection"`
	ExploitProtectionApps []string `json:"exploit_protection_apps"`
	// CredentialProtection: Windows' protection of LSASS credentials
	// (internal/credguard: LSA protection, Credential Guard, WDigest off):
	// off, audit or enforce; empty (a server from before it) is off.
	CredentialProtection string `json:"credential_protection"`
	// LateralMovement: the remote administration ports (internal/lateral):
	// off, audit (report inbound connections from outside LateralAllow) or
	// block (drop them; needs LateralAllow); empty (a server from before
	// it) is off. LateralPorts: TCP ports (empty: lateral.DefaultPorts).
	LateralMovement string   `json:"lateral_movement"`
	LateralAllow    []string `json:"lateral_allow"`
	LateralPorts    []int    `json:"lateral_ports"`
	// Persistence: the persistence guard (internal/persist): off, detect
	// or block (take suspicious Run keys, services, tasks, cron entries,
	// units ... out again); empty (a server from before it) is detect.
	Persistence string `json:"persistence"`
	// QuickScanTime "HH:MM" (every day) and FullScanSchedule "<day> HH:MM"
	// or "daily HH:MM": scheduled file scans (internal/fullscan); "" is off.
	// USBStorage: USB mass storage (internal/usbguard): off, audit (report
	// every device) or block (cut off what USBAllow does not name); empty
	// (a server from before it) is audit.
	// read_only (internal/devcontrol) reports like audit and lets every USB
	// disk be read but not written (Windows Removable Storage policy, Linux
	// udev blockdev --setro), for devices plugged in after it is set.
	USBStorage string `json:"usb_storage"`
	// PortableDevices: phones, cameras, players over MTP/PTP (Windows):
	// off, audit (report each) or block (no read or write); empty is off.
	PortableDevices string `json:"portable_devices"`
	// Bluetooth: off or audit (report each newly paired device, Windows);
	// never blocked (keyboards and mice). Empty is off.
	Bluetooth string `json:"bluetooth"`
	// BrowserPolicy: "on" puts managed browser policies in place
	// (internal/browserpolicy: DNS over HTTPS off, proxy extensions blocked)
	// so the web block cannot be bypassed from the browser; "off" (default,
	// and empty from a server before it) removes the agent's ones.
	BrowserPolicy string `json:"browser_policy"`
	// DNSSinkhole: "on" blocks every subdomain of the web block's manual and
	// alert domains with a resolver of the agent's own that the OS sends only
	// those names to (internal/dnssink: NRPT on Windows, systemd-resolved on
	// Linux); "off" (default, and empty from an older server) removes it.
	DNSSinkhole string `json:"dns_sinkhole"`
	// VulnerableDrivers: loaded Windows drivers checked against the
	// known-malware set (LOLDrivers): off, detect, or block (service
	// disabled, file quarantined, Microsoft Vulnerable Driver Blocklist on).
	// Empty (a server from before it) is detect.
	VulnerableDrivers string `json:"vulnerable_drivers"`
	// USBAllow: VID:PID (a model) or VID:PID:SERIAL (one unit), hex.
	USBAllow         []string    `json:"usb_allow"`
	QuickScanTime    string      `json:"quick_scan_time"`
	FullScanSchedule string      `json:"full_scan_schedule"`
	Exclusions       []Exclusion `json:"exclusions"`
	// AgentConfig is the config.yaml overlay the group sets from the dashboard;
	// nil keeps the local config.
	AgentConfig *config.Overlay `json:"agent_config,omitempty"`
}

// Policy is one version of the settings.
type Policy struct {
	Group   string `json:"group"`
	Version string `json:"version"`
	// ConfigVersion is the overlay version from the server; "" means no overlay.
	ConfigVersion string   `json:"config_version,omitempty"`
	Settings      Settings `json:"settings"`
}

// Default is what runs before the first policy arrives: everything on, as
// before policies existed.
func Default() *Policy {
	return &Policy{Group: "built-in", Settings: Settings{PreventionEnabled: true, YaraOnAccess: true,
		RansomwareMode: "stop", NotifyUser: true, ScriptScan: "detect", MLAction: "detect", IOA: "detect",
		YaraAction: "detect", YaraQuarantineLevel: "critical", ExecScan: "on"}}
}

// YaraOutcome is what a YARA match does: "quarantine" with the lowest
// severity quarantined ("high" or "critical"), or "detect".
func (s Settings) YaraOutcome() (action, minLevel string) {
	if s.YaraAction != "quarantine" {
		return "detect", ""
	}
	if s.YaraQuarantineLevel == "high" {
		return "quarantine", "high"
	}
	return "quarantine", "critical"
}

// PersistenceMode is the persistence guard's mode (empty: detect).
func (s Settings) PersistenceMode() string {
	switch s.Persistence {
	case "off", "block":
		return s.Persistence
	}
	return "detect"
}

// ExecScanOn reports whether programs are scanned before they run (Linux).
func (s Settings) ExecScanOn() bool { return s.ExecScan != "off" }

// fold: Windows paths compare case-insensitively.
var fold = runtime.GOOS == "windows"

func norm(s string) string {
	if fold {
		return strings.ToLower(s)
	}
	return s
}

func base(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// Match is what is checked against an exclusion; empty fields never match.
type Match struct {
	Image, Path, SHA256, CommandLine string
}

func (e Exclusion) has(scope string) bool {
	for _, s := range e.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

func (e Exclusion) matches(m Match) bool {
	v := e.Value
	switch e.Kind {
	case "image":
		if m.Image == "" {
			return false
		}
		if strings.ContainsAny(v, `/\`) {
			return norm(m.Image) == norm(v)
		}
		return strings.EqualFold(base(m.Image), v)
	case "path_prefix":
		for _, p := range []string{m.Path, m.Image} {
			if p != "" && strings.HasPrefix(norm(p), norm(v)) {
				return true
			}
		}
	case "sha256":
		return m.SHA256 != "" && strings.EqualFold(m.SHA256, v)
	case "command_line":
		return m.CommandLine != "" && strings.Contains(strings.ToLower(m.CommandLine), strings.ToLower(v))
	}
	return false
}

// Excluded reports whether an exclusion with scope matches.
func (s Settings) Excluded(scope string, m Match) bool {
	for _, e := range s.Exclusions {
		if e.has(scope) && e.matches(m) {
			return true
		}
	}
	return false
}

// ExcludedPath reports whether an exclusion with scope that names a
// location matches image: an image exclusion by full path or a path prefix.
// A bare program name (anyone can name a binary veeam.exe) never matches.
func (s Settings) ExcludedPath(scope, image string) bool {
	if image == "" {
		return false
	}
	for _, e := range s.Exclusions {
		if !e.has(scope) {
			continue
		}
		if (e.Kind == "image" && strings.ContainsAny(e.Value, `/\`) || e.Kind == "path_prefix") &&
			e.matches(Match{Image: image}) {
			return true
		}
	}
	return false
}

// For keeps the exclusions of one scope (what the fanotify helper needs).
func (s Settings) For(scope string) []Exclusion {
	var out []Exclusion
	for _, e := range s.Exclusions {
		if e.has(scope) {
			out = append(out, e)
		}
	}
	return out
}

// ─── store and sync ──────────────────────────────────────────────────

// Poster is the part of client.Client the sync needs.
type Poster interface {
	PostContext(ctx context.Context, path string, payload any) (*http.Response, error)
}

// Store holds the policy in force and follows the version heartbeats name.
type Store struct {
	path string
	cur  atomic.Pointer[Policy]

	mu       sync.Mutex
	want     string
	wantSet  bool
	wake     chan struct{}
	onChange []func(*Policy)
}

// Load reads the saved policy file without starting a store (used at boot). It
// returns nil when the file is missing or unreadable as JSON.
func Load(path string) *Policy {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var p Policy
	if json.Unmarshal(b, &p) != nil {
		return nil
	}
	return &p
}

// Open loads the saved policy (else Default).
func Open(path string) *Store {
	s := &Store{path: path, wake: make(chan struct{}, 1)}
	p := Default()
	if saved := Load(path); saved != nil && saved.Version != "" {
		p = saved
		slog.Info("policy: loaded", "group", p.Group, "version", p.Version)
	}
	s.cur.Store(p)
	return s
}

// Current is the policy in force.
func (s *Store) Current() *Policy { return s.cur.Load() }

// OnChange registers f, called with every new policy and once now.
func (s *Store) OnChange(f func(*Policy)) {
	s.mu.Lock()
	s.onChange = append(s.onChange, f)
	s.mu.Unlock()
	f(s.Current())
}

// Want records the version the heartbeat names ("" from an older server:
// the current policy stays).
func (s *Store) Want(version string) {
	if version == "" {
		return
	}
	s.mu.Lock()
	s.want, s.wantSet = version, true
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Store) needed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.wantSet && s.want != s.Current().Version
}

// SyncLoop fetches the policy whenever the wanted version differs, retrying
// every minute, until ctx ends.
func (s *Store) SyncLoop(ctx context.Context, c Poster) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if s.needed() {
			sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			if err := s.Sync(sctx, c); err != nil {
				slog.Warn("policy: could not fetch, will retry", "err", err)
			}
			cancel()
		}
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-t.C:
		}
	}
}

// Sync fetches and installs the policy.
func (s *Store) Sync(ctx context.Context, c Poster) error {
	resp, err := c.PostContext(ctx, Path, map[string]any{})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: status %d", Path, resp.StatusCode)
	}
	var p Policy
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&p); err != nil {
		return fmt.Errorf("%s: %w", Path, err)
	}
	s.install(&p)
	return nil
}

func (s *Store) install(p *Policy) {
	if b, err := json.Marshal(p); err == nil {
		tmp := s.path + ".tmp"
		if os.MkdirAll(filepath.Dir(s.path), 0o750) == nil && os.WriteFile(tmp, b, 0o640) == nil {
			os.Rename(tmp, s.path)
		}
	}
	s.cur.Store(p)
	slog.Info("policy: applied", "group", p.Group, "version", p.Version, "prevention", p.Settings.PreventionEnabled,
		"yara", p.Settings.YaraOnAccess, "ransomware", p.Settings.RansomwareMode, "exclusions", len(p.Settings.Exclusions))
	s.mu.Lock()
	fs := append([]func(*Policy){}, s.onChange...)
	s.mu.Unlock()
	for _, f := range fs {
		f(p)
	}
}
