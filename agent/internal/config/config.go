package config

import (
	"fmt"
	"github.com/siem-platform/agent/internal/atomicfile"
	"os"
	"runtime"

	"gopkg.in/yaml.v3"
)

type LogSource struct {
	Path    string `yaml:"path"`
	Type    string `yaml:"type"`
	Enabled bool   `yaml:"enabled"`
}

type AgentConfig struct {
	ID              string `yaml:"id"`
	Name            string `yaml:"name"`
	Group           string `yaml:"group"`
	Token           string `yaml:"token"`
	EnrollmentToken string `yaml:"enrollment_token"`
	BufferSize      int    `yaml:"buffer_size"`
	StateDir        string `yaml:"state_dir"`
	ConfigPath      string `yaml:"config_path"`
}

type ServerConfig struct {
	URL               string `yaml:"url"`
	HeartbeatInterval int    `yaml:"heartbeat_interval"`
}

type FimConfig struct {
	Enabled    bool     `yaml:"enabled"`
	WatchPaths []string `yaml:"watch_paths"`
}

type FirewallConfig struct {
	Enabled      bool     `yaml:"enabled"`
	Backend      string   `yaml:"backend"`
	DryRun       bool     `yaml:"dry_run"`
	ProtectedIPs []string `yaml:"protected_ips"`
	StatePath    string   `yaml:"state_path"`
	// An isolated host is released when the server has been unreachable this
	// long (0: 60 minutes; negative: never), so a broken isolation can't
	// strand it.
	IsolationReleaseAfterOfflineMinutes int `yaml:"isolation_release_after_offline_minutes"`
}

type NetwatchConfig struct {
	Enabled          bool `yaml:"enabled"`
	SnapshotFallback bool `yaml:"snapshot_fallback"`
}

// ETWConfig controls the Windows ETW sensor (process, network, DNS, file,
// image, access and registry telemetry; no Sysmon needed). Mode: "auto"
// (default) and "on" run it, Sysmon installed or not: execution prevention,
// the ransomware guard, AMSI script scanning, the driver check and the IOA
// rules depend on it. "off" stops it and all of those on Windows.
type ETWConfig struct {
	Mode string `yaml:"mode"`
	// DisabledEvents switches event groups off: "file" (Kernel-File creates,
	// renames, deletes), "image" (DLL and driver loads), "access" (process
	// access and remote threads), "thread" (remote threads only), "registry"
	// (persistence-key watcher).
	DisabledEvents []string `yaml:"disabled_events"`
}

type DetectConfig struct {
	Enabled         bool     `yaml:"enabled"`
	Rules           []string `yaml:"rules"`
	MaxBlocked      int      `yaml:"max_blocked"`
	MaxBlocksPerMin int      `yaml:"max_blocks_per_minute"`
}

// LinuxSensorConfig controls the eBPF file, kernel-module, ptrace,
// privilege, memfd and process-exit telemetry (internal/linsensor).
type LinuxSensorConfig struct {
	Disabled bool `yaml:"disabled"`
	// DisabledEvents switches off groups: file, module, ptrace,
	// privilege, memfd, exit. Fileless exec is always reported.
	DisabledEvents []string `yaml:"disabled_events"`
}

// RansomwareConfig controls canary files and the bulk-encryption
// heuristics (internal/ransomguard).
type RansomwareConfig struct {
	Disabled bool `yaml:"disabled"`
	// ReportOnly reports detections without stopping the process.
	ReportOnly bool `yaml:"report_only"`
	// Isolate also cuts the host off the network (firewall isolation) on
	// a canary hit or a confirmed detection.
	Isolate bool `yaml:"isolate"`
	// CanaryDirs (globs) and CanaryNames replace the defaults.
	CanaryDirs  []string `yaml:"canary_dirs"`
	CanaryNames []string `yaml:"canary_names"`
	// CanaryVisible plants the canaries in plain sight instead of hidden
	// (dot files, hidden attribute on Windows).
	CanaryVisible bool `yaml:"canary_visible"`
	// AllowImages are extra executable basenames the heuristics ignore.
	AllowImages []string `yaml:"allow_images"`
}

// YaraConfig controls on-access YARA scanning: new and changed files in
// risky directories are scanned with the rules the server distributes.
// With no rules on the server nothing is scanned.
type YaraConfig struct {
	// Disabled turns on-access scanning off; on-demand scans (tasks and
	// live response) still run.
	Disabled bool `yaml:"disabled"`
	// WatchPaths replaces the default directories; globs such as
	// C:\Users\*\Downloads are expanded every few minutes.
	WatchPaths []string `yaml:"watch_paths"`
	// MaxFileSizeMB skips larger files (default 32).
	MaxFileSizeMB int64 `yaml:"max_file_size_mb"`
}

// MemorySweepConfig controls the periodic search for writable and
// executable private memory in every process (internal/memscan).
type MemorySweepConfig struct {
	Disabled        bool `yaml:"disabled"`
	IntervalMinutes int  `yaml:"interval_minutes"` // default 5
}

type BufferConfig struct {
	SpillPath string `yaml:"spill_path"`
}

type LiveResponseConfig struct {
	// Refuse commands an operator approved on the server (the exec plugin);
	// artifacts still run.
	DisableCommands bool `yaml:"disable_commands"`
}

// PreventionConfig controls execution prevention (Linux): the server's
// execution rules, enforced by the BPF LSM or a fanotify helper.
type PreventionConfig struct {
	// Disabled stops enforcing and reporting execution rules on this host.
	Disabled bool `yaml:"disabled"`
}

// ProjectScanConfig: scanning a project when it is cloned or installed
// (internal/projscan).
type ProjectScanConfig struct {
	// Disabled turns it off.
	Disabled bool `yaml:"disabled"`
}

type NotifyConfig struct {
	// Disabled stops the pop-ups the agent shows signed-in users (Windows)
	// when it finds or stops malware.
	Disabled bool `yaml:"disabled"`
}

type AntiTamperConfig struct {
	// Windows: the agent service is locked so only SYSTEM (the MSI, an
	// upgrade) can stop, reconfigure or delete it. true restores the default
	// permissions on the next start, e.g. to manage the service by hand.
	UnlockService bool `yaml:"unlock_service"`
}

// UpdateConfig: self-update from the server's rollout. Packages must be
// signed by a key built into the agent or listed here (base64 ed25519).
type UpdateConfig struct {
	Disabled    bool     `yaml:"disabled"`
	TrustedKeys []string `yaml:"trusted_keys"`
}

// CurrentVersion is the config_version Migrate brings a config up to.
const CurrentVersion = 2

type Config struct {
	// Version records which one-time migrations (Migrate) the file has had.
	Version      int                `yaml:"config_version"`
	Agent        AgentConfig        `yaml:"agent"`
	Server       ServerConfig       `yaml:"server"`
	Logs         []LogSource        `yaml:"logs"`
	FIM          FimConfig          `yaml:"fim"`
	Firewall     FirewallConfig     `yaml:"firewall"`
	Netwatch     NetwatchConfig     `yaml:"netwatch"`
	ETW          ETWConfig          `yaml:"etw"`
	Detect       DetectConfig       `yaml:"detect"`
	LinuxSensor  LinuxSensorConfig  `yaml:"linux_sensor"`
	Ransomware   RansomwareConfig   `yaml:"ransomware"`
	Yara         YaraConfig         `yaml:"yara"`
	MemorySweep  MemorySweepConfig  `yaml:"memory_sweep"`
	Buffer       BufferConfig       `yaml:"buffer"`
	Evidence     EvidenceConfig     `yaml:"evidence"`
	LiveResponse LiveResponseConfig `yaml:"live_response"`
	AntiTamper   AntiTamperConfig   `yaml:"anti_tamper"`
	Prevention   PreventionConfig   `yaml:"prevention"`
	Notify       NotifyConfig       `yaml:"notify"`
	ProjectScan  ProjectScanConfig  `yaml:"project_scan"`
	Update       UpdateConfig       `yaml:"update"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.Agent.BufferSize == 0 {
		cfg.Agent.BufferSize = 10000
	}
	if cfg.Server.HeartbeatInterval == 0 {
		cfg.Server.HeartbeatInterval = 30
	}
	if cfg.Firewall.Backend == "" {
		cfg.Firewall.Backend = "auto"
	}
	switch cfg.ETW.Mode {
	case "":
		cfg.ETW.Mode = "auto"
	case "auto", "on", "off":
	default:
		return nil, fmt.Errorf("etw.mode %q: use auto, on or off", cfg.ETW.Mode)
	}
	for _, g := range cfg.ETW.DisabledEvents {
		if g != "file" && g != "image" {
			return nil, fmt.Errorf("etw.disabled_events: unknown group %q (file, image)", g)
		}
	}
	if err := cfg.defaultEvidence(); err != nil {
		return nil, err
	}
	if cfg.Agent.ConfigPath == "" {
		cfg.Agent.ConfigPath = path
	}
	return &cfg, nil
}

// Migrate applies the one-time fixes a config older than CurrentVersion
// needs and returns what it changed (nothing: the config is current). The
// caller saves the config when the list is not empty.
//
// Version 1: before 1.22.2 the installer wrote "firewall: enabled: false"
// (the packaged templates had no firewall section and the zero value was
// saved at enrollment), so every block_ip and isolate went to the no-op
// backend while reporting success. Turn the firewall on unless the operator
// chose dry-run.
//
// Version 2: before 1.27.0 the packaged templates had no netwatch section, so
// every Linux agent ran without network telemetry (connect/accept/DNS): no
// IP IoC matching, beaconing, UEBA network features or lateral paths from
// connections. Turn it on, with the ss snapshot fallback for hosts without
// eBPF. An operator who wants it off sets netwatch.enabled: false again; the
// config is then at version 2 and stays as written.
func Migrate(cfg *Config) []string { return migrate(cfg, runtime.GOOS) }

func migrate(cfg *Config, goos string) []string {
	var changed []string
	if cfg.Version < 1 {
		if !cfg.Firewall.Enabled && !cfg.Firewall.DryRun {
			cfg.Firewall.Enabled = true
			changed = append(changed, "firewall.enabled: false -> true")
		}
		if cfg.Firewall.Backend == "" {
			cfg.Firewall.Backend = "auto"
		}
	}
	if cfg.Version < 2 && !cfg.Netwatch.Enabled && goos == "linux" { // Windows has ETW network telemetry
		cfg.Netwatch.Enabled, cfg.Netwatch.SnapshotFallback = true, true
		changed = append(changed, "netwatch.enabled: false -> true (snapshot_fallback: true)")
	}
	if cfg.Version < CurrentVersion {
		cfg.Version = CurrentVersion
		changed = append(changed, fmt.Sprintf("config_version -> %d", CurrentVersion))
	}
	return changed
}

func Save(path string, cfg *Config) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return atomicfile.Write(path, data, 0o644)
}
