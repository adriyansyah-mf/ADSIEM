package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/siem-platform/agent/internal/agentcfg"
	"github.com/siem-platform/agent/internal/appcontrol"
	"github.com/siem-platform/agent/internal/browserpolicy"
	"github.com/siem-platform/agent/internal/bootguard"
	"github.com/siem-platform/agent/internal/buffer"
	"github.com/siem-platform/agent/internal/client"
	"github.com/siem-platform/agent/internal/config"
	"github.com/siem-platform/agent/internal/credwatch"
	"github.com/siem-platform/agent/internal/detect"
	"github.com/siem-platform/agent/internal/dnssink"
	"github.com/siem-platform/agent/internal/drivers"
	"github.com/siem-platform/agent/internal/enrollment"
	"github.com/siem-platform/agent/internal/filetrust"
	"github.com/siem-platform/agent/internal/fim"
	"github.com/siem-platform/agent/internal/firewall"
	"github.com/siem-platform/agent/internal/fullscan"
	"github.com/siem-platform/agent/internal/heartbeat"
	"github.com/siem-platform/agent/internal/hygiene"
	"github.com/siem-platform/agent/internal/ioa"
	"github.com/siem-platform/agent/internal/ipblock"
	"github.com/siem-platform/agent/internal/lateral"
	"github.com/siem-platform/agent/internal/linsensor"
	"github.com/siem-platform/agent/internal/malhash"
	"github.com/siem-platform/agent/internal/memscan"
	"github.com/siem-platform/agent/internal/mlscan"
	"github.com/siem-platform/agent/internal/mlscore"
	"github.com/siem-platform/agent/internal/netwatch"
	"github.com/siem-platform/agent/internal/notify"
	"github.com/siem-platform/agent/internal/persist"
	"github.com/siem-platform/agent/internal/policy"
	"github.com/siem-platform/agent/internal/prevent"
	"github.com/siem-platform/agent/internal/procexec"
	"github.com/siem-platform/agent/internal/projscan"
	"github.com/siem-platform/agent/internal/ransomguard"
	"github.com/siem-platform/agent/internal/reputation"
	"github.com/siem-platform/agent/internal/rollback"
	"github.com/siem-platform/agent/internal/rootkit"
	"github.com/siem-platform/agent/internal/samples"
	"github.com/siem-platform/agent/internal/scriptscan"
	"github.com/siem-platform/agent/internal/sensorstat"
	"github.com/siem-platform/agent/internal/tailer"
	"github.com/siem-platform/agent/internal/task"
	"github.com/siem-platform/agent/internal/unpack"
	"github.com/siem-platform/agent/internal/usbguard"
	"github.com/siem-platform/agent/internal/webblock"
	"github.com/siem-platform/agent/internal/winsensor"
	"github.com/siem-platform/agent/internal/yara"
	"github.com/siem-platform/agent/internal/yarascan"
)

// Version is set at build time via -ldflags "-X main.Version=x.y.z"
var Version = "dev"

func main() {
	// The execution-prevention fanotify helper is this binary started again
	// (see internal/prevent/fanhelper_linux.go); it does nothing else.
	if prevent.IsHelper() {
		os.Exit(prevent.RunHelper())
	}
	configPath := flag.String("config", defaultConfigPath(), "path to config file")
	install := flag.Bool("install", false, "install the agent as a Windows service (Windows only)")
	uninstall := flag.Bool("uninstall", false, "remove the Windows service (Windows only)")
	doConfigure := flag.Bool("configure", false, "write -server/-key/-name into the config file and exit (used by the MSI)")
	var opts configureOptions
	flag.StringVar(&opts.server, "server", "", "with -configure: SIEM server URL")
	flag.StringVar(&opts.key, "key", "", "with -configure: enrollment key (clears any previous enrollment)")
	flag.StringVar(&opts.name, "name", "", "with -configure: agent name (default: hostname)")
	flag.StringVar(&opts.auditing, "enable-auditing", "", "with -configure on Windows: 1 to turn on logon/process/account auditing and PowerShell script block logging")
	verifyUninstall := flag.Bool("verify-uninstall", false,
		"exit 0 only if -token (or $SIEM_UNINSTALL_TOKEN) is this agent's uninstall token; used by the MSI and .deb/.rpm removal")
	webblockCleanup := flag.Bool("webblock-cleanup", false,
		"remove web protection (hosts block, trust-store CA and its key, saved list) and exit; works with the agent stopped, needs no network (used by package removal)")
	uninstallToken := flag.String("token", "", "with -verify-uninstall: the uninstall token")
	var ev evidenceCommand
	flag.BoolVar(&ev.list, "evidence-list", false, "list held and quarantined durable evidence (agent stopped, as root/Administrator)")
	flag.StringVar(&ev.release, "evidence-release", "", "event ID: deliver held or quarantined evidence again (needs -reason)")
	flag.StringVar(&ev.discard, "evidence-discard", "", "event ID: drop held or quarantined evidence (needs -reason)")
	flag.BoolVar(&ev.salvage, "evidence-salvage", false, "replace a journal that no longer opens (corrupt) with its readable undelivered evidence and cursors; keeps the old one (needs -reason)")
	flag.StringVar(&ev.reason, "reason", "", "with -evidence-release/-evidence-discard: why, kept in the journal audit")
	flag.BoolVar(&ev.yes, "yes", false, "with -evidence-release: release held evidence despite the duplicate risk")
	flag.Parse()

	if ev.requested() {
		cfg, err := config.Load(*configPath)
		if err == nil {
			err = runEvidenceCommand(cfg, ev, os.Stdout)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "siem-agent:", err)
			os.Exit(2)
		}
		return
	}

	if *verifyUninstall {
		token := *uninstallToken
		if token == "" {
			token = os.Getenv("SIEM_UNINSTALL_TOKEN")
		}
		if err := heartbeat.VerifyUninstallToken(*configPath, token); err != nil {
			fmt.Fprintln(os.Stderr, "siem-agent:", err)
			os.Exit(3)
		}
		return
	}

	if *webblockCleanup {
		slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
		// The hosts block and the trust store entry are removed whatever
		// happens to the config; without one the default state dir is used.
		var stateDir string
		cfg, cfgErr := config.Load(*configPath)
		if cfgErr == nil {
			stateDir = task.StateDir(cfg)
		} else {
			slog.Error("webblock cleanup: could not load the config; using the default state directory", "err", cfgErr)
			d, err := config.DefaultStateDir()
			if err != nil {
				slog.Error("webblock cleanup: no default state directory; removing the hosts block and trust store entry only", "err", err)
			}
			stateDir = d
		}
		amsiCleanup() // the AMSI provider registration (MSI uninstall runs this)
		// USB read-only, phones blocked, credential settings: as found
		policyCleanup(stateDir)
		if err := webblock.Cleanup(stateDir); err != nil || cfgErr != nil {
			os.Exit(1)
		}
		return
	}

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if *doConfigure {
		if err := configure(*configPath, opts); err != nil {
			slog.Error("configure failed", "err", err)
			os.Exit(1)
		}
		slog.Info("configured", "config", *configPath)
		return
	}
	if *install || *uninstall {
		if err := manageService(*install, *configPath); err != nil {
			slog.Error("service command failed", "err", err)
			os.Exit(1)
		}
		return
	}
	// Started by the Windows Service Control Manager: it decides when to stop.
	if runAsService(func(stop <-chan struct{}) { run(*configPath, stop) }) {
		return
	}

	stop := make(chan struct{})
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
		<-sigCh
		setStopReason(signalStopReason())
		close(stop)
	}()
	run(*configPath, stop)
}

// stopReason says why run's stop channel was closed: "service_stop" (someone
// stopped the agent — alerted on) or "system_shutdown" (the host is going down).
var stopReason atomic.Value

func setStopReason(reason string) { stopReason.Store(reason) }

func getStopReason() string {
	if r, ok := stopReason.Load().(string); ok {
		return r
	}
	return "service_stop"
}

// run starts every agent subsystem and blocks until stop is closed.
func run(configPath string, stop <-chan struct{}) {
	heartbeat.AgentVersion = Version
	heartbeat.ConfigPath = configPath
	enrollment.AgentVersion = Version
	slog.Info("siem-agent starting", "version", Version)
	// A restart into a new dashboard config exits with restartExitCode once
	// the shutdown at the end of run is done (this defer runs last), so the
	// service manager starts the agent again; the SCM is told nothing.
	internalStop := make(chan struct{})
	restarting := false
	defer func() {
		if restarting && restartRequested.Load() && underServiceManager() {
			slog.Info("restarting into the new config", "exit_code", restartExitCode)
			os.Exit(restartExitCode)
		}
	}()

	cfg, err := config.Load(configPath)
	if err != nil {
		slog.Error("failed to load config", "err", err)
		os.Exit(1)
	}
	if changed := config.Migrate(cfg); len(changed) > 0 {
		if err := config.Save(configPath, cfg); err != nil {
			slog.Warn("config migrated in memory but not saved", "changes", changed, "err", err)
		} else {
			slog.Info("config migrated", "changes", changed)
		}
	}

	enrollToken := cfg.Agent.EnrollmentToken
	if enrollToken == "" {
		enrollToken = os.Getenv("AGENT_ENROLLMENT_TOKEN")
	}
	if enrollToken == "" {
		enrollToken = "bootstrap-token"
	}

	if cfg.Agent.Token == "" {
		if err := enrollment.Enroll(cfg, configPath, enrollToken); err != nil {
			slog.Error("enrollment failed", "err", err)
			os.Exit(1)
		}
		heartbeat.RemoveStoredToken(configPath) // a rotated token from before belongs to the old identity
	}
	heartbeat.TokenBasis = heartbeat.TokenBasisOf(cfg.Agent.Token)
	if rotated := heartbeat.LoadStoredToken(configPath, heartbeat.TokenBasis); rotated != "" {
		cfg.Agent.Token = rotated // the server rotated it; config.yaml keeps the enrollment token
	}

	// Windows: only SYSTEM may stop / reconfigure / delete the service (no-op elsewhere)
	if err := protectService(cfg.AntiTamper.UnlockService); err != nil {
		slog.Warn("could not set the service's tamper protection", "err", err)
	}
	// Windows: re-apply the data directory ACL (config with the token) at
	// every service start. Only under the SCM: a console run may point at a
	// config in a user's folder. Elsewhere configure's chmod 0600 holds
	// (protectDataDir is a no-op there).
	if underServiceManager() {
		if err := protectDataDir(configPath); err != nil {
			slog.Warn("could not restrict access to the config", "err", err)
		}
	}

	// The dashboard config overlay of the cached group policy, applied
	// before anything reads cfg.
	// Windows live-response collectors run their PowerShell from script files
	// here, which the worker recognises as the agent's own runs.
	task.ScriptDir = filepath.Join(task.StateDir(cfg), "collect")
	polPath := filepath.Join(task.StateDir(cfg), policy.FileName)
	rt := agentcfg.Boot(cfg, task.StateDir(cfg), policy.Load(polPath))
	heartbeat.ConfigStatus = rt.Status

	c := client.New(cfg.Server.URL, cfg.Agent.Token)
	heartbeat.Updater = newUpdater(cfg, c) // before the heartbeat loop starts
	// evidence.enabled: durable journal + receipt-aware sender. Otherwise the
	// legacy memory queue, sender and disk spill. The two never mix.
	var durable *durableRuntime
	var buf *buffer.Buffer
	var spill *buffer.Spill
	if cfg.Evidence.Enabled {
		durable = openDurable(cfg, mustHostname())
		buf = durable.buf
		heartbeat.EvidenceHealth = durable.report                                // before the heartbeat loop starts
		durable.importLegacy(cfg.Buffer.SpillPath, cfg.Agent.ID, mustHostname()) // before any producer starts
	} else {
		buf = buffer.New(cfg.Agent.BufferSize)
		buf.SetUrgent(isUrgentEntry)
		if spill, err = buffer.OpenSpill(cfg.Buffer.SpillPath); err != nil {
			slog.Warn("disk spill unavailable; undelivered events will be lost on restart", "err", err)
			spill = nil
		} else {
			defer spill.Close()
		}
	}
	// Windows: pop-ups for signed-in users when malware is found or stopped
	// (after the legacy import above, so old entries do not pop up again).
	// The group policy from the server (protections on/off, exclusions),
	// applied to each protection as it starts and on every change.
	polStore := policy.Open(polPath)
	// A new dashboard config takes effect by restarting (at most once).
	probe := probeServer(c)
	polStore.OnChange(func(p *policy.Policy) {
		if rt.Want(p, probe) {
			go restartAfter(internalStop, restartJitter(), rt.RestartRequired)
		}
	})
	go func() {
		started := time.Now()
		healthy := false
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for range t.C {
			// The overlay server.url lost the server: fall back once.
			if rt.CheckContact(heartbeat.LastContact()) {
				go restartAfter(internalStop, restartJitter(), rt.RestartRequired)
				return
			}
			if !healthy && time.Since(started) >= 10*time.Minute {
				rt.MarkHealthy()
				healthy = true
			}
		}
	}()
	// Script content (Windows: AMSI; Linux: interpreters' code) scanned with
	// the YARA rules; its rules are attached once the YARA scanner exists.
	scripts := &scriptscan.Scanner{
		Push: func(logType, line string) { buf.Push(tailer.Encode(logType, line)) },
		Action: func() string {
			if a := polStore.Current().Settings.ScriptScan; a != "" {
				return a
			}
			return "detect"
		},
		Excluded: func(image, name, sha string) bool {
			return polStore.Current().Settings.Excluded(policy.ScopeScript,
				policy.Match{Image: image, Path: name, SHA256: sha})
		},
		Kill: scriptscan.KillProcess,
		Self: uint32(os.Getpid()),
	}
	var notifier *notify.Notifier
	if n := notify.New(); n != nil && !cfg.Notify.Disabled {
		notifier = n
	}
	// Indicators of attack: behaviour chains over the sensors' lines
	// (Office → script host → internet, web server → shell → recon, ...).
	// Detect only; the group policy's ioa setting turns it off.
	ioaEngine := ioa.New(ioa.Options{
		Push: func(logType, line string) { buf.Push(tailer.Encode(logType, line)) },
		Mode: func() string { return polStore.Current().Settings.IOA },
		// block mode: stop the chain's processes, quarantine a dropped program
		Kill:       scriptscan.KillProcess,
		Quarantine: func(path string) error { return task.QuarantineFile(path) },
		Excluded: func(image, commandLine string) bool {
			return polStore.Current().Settings.Excluded(policy.ScopeIOA,
				policy.Match{Image: image, Path: image, CommandLine: commandLine})
		},
		Self: uint32(os.Getpid()),
	})
	ioaEngine.Start()
	slog.Info("ioa engine started", "rules", ioaEngine.RuleCount())
	// IP IoCs: connections to or from a listed address become ioc_match lines
	// (the list and its enforcement are wired after the firewall below).
	var ipEnforced atomic.Bool
	// Lateral movement: inbound connections to the remote administration
	// ports from outside the group's lateral_allow are reported (audit) or
	// dropped by the firewall (block); applied once the firewall is up.
	latGuard := &lateral.Guard{Push: func(logType, line string) { buf.Push(tailer.Encode(logType, line)) }}
	ipWatcher := ipblock.NewWatcher(func(logType, line string) { buf.Push(tailer.Encode(logType, line)) },
		ipEnforced.Load)
	// Files detected as malware go to the server once per SHA-256 (Malware Samples page).
	sampleUp := samples.New(c, filepath.Join(task.StateDir(cfg), samples.FileName))
	buf.SetObserver(func(entry string) {
		sampleUp.Observe(entry)
		ioaEngine.Observe(entry)
		ipWatcher.Observe(entry)
		latGuard.Observe(entry)
		sensorstat.Default.Observe(entry)
		if notifier != nil {
			logType, _, line := tailer.Decode(entry)
			notifier.Observe(logType, line)
		}
	})
	mgr := tailer.NewManager(buf)
	if durable != nil && durable.journal != nil {
		mgr = tailer.NewDurableManager(durable.journal, durable.publisher) // files resume from durable cursors
	}

	// seed initial sources from config
	initialSources := make([]heartbeat.LogSource, len(cfg.Logs))
	for i, l := range cfg.Logs {
		initialSources[i] = heartbeat.LogSource{Path: l.Path, LogType: l.Type, IsEnabled: true}
	}
	mgr.Update(initialSources)

	// fsnotify for bootstrap fields only (agent.name, agent.group, server.url)
	if err := config.Watch(configPath, func(newCfg *config.Config) {
		cfg.Agent.Name = newCfg.Agent.Name
		cfg.Agent.Group = newCfg.Agent.Group
		if !rt.OverlaySetsURL() { // the dashboard's server.url wins until it changes
			cfg.Server.URL = newCfg.Server.URL
			c.BaseURL = newCfg.Server.URL
		}
	}); err != nil {
		slog.Warn("config watcher failed to start", "err", err)
	}

	// IT hygiene collection loop
	hygiene.Start(cfg, c)

	// File Integrity Monitoring
	fimWatcher := fim.Start(cfg, c)

	// Task runner for live response / Velociraptor-style artifacts
	fwEngine := firewall.New(firewall.Options{
		Enabled:             cfg.Firewall.Enabled,
		Backend:             cfg.Firewall.Backend,
		DryRun:              cfg.Firewall.DryRun,
		ProtectedIPs:        cfg.Firewall.ProtectedIPs,
		StatePath:           cfg.Firewall.StatePath,
		ServerURL:           cfg.Server.URL,
		Buffer:              buf,
		LastContact:         heartbeat.LastContact,
		ReleaseAfterOffline: time.Duration(cfg.Firewall.IsolationReleaseAfterOfflineMinutes) * time.Minute,
	})
	// isolation closes DNS: the agent then reaches the server at the
	// addresses the firewall guard last resolved for it
	client.SetDialFallback(fwEngine.ServerAddrsFor)
	taskRunner := task.NewRunner(cfg, c, fwEngine)

	var detector *detect.Engine
	if cfg.Detect.Enabled {
		rules, err := detect.ApplyEnabled(detect.DefaultRules(), cfg.Detect.Rules)
		if err != nil {
			slog.Warn("local detection disabled: bad rule configuration", "err", err)
		} else {
			detector = detect.New(detect.Options{
				Rules:           rules,
				Buffer:          buf,
				Blocker:         detect.NewFirewallBlocker(fwEngine),
				MaxBlocked:      cfg.Detect.MaxBlocked,
				MaxBlocksPerMin: cfg.Detect.MaxBlocksPerMin,
			})
			slog.Info("local detection enabled", "rules", detector.EnabledRules())
		}
	}
	if durable != nil {
		durable.setDetector(detector) // observes admissions instead of sends
	}

	// Live-response flows: long-polls the server and runs artifact plugins
	flowCtx, stopFlows := context.WithCancel(context.Background())
	defer stopFlows()
	startExploitGuard(flowCtx, cfg, polStore, func(logType, line string) { buf.Push(tailer.Encode(logType, line)) })
	startCredGuard(flowCtx, cfg, polStore, func(logType, line string) { buf.Push(tailer.Encode(logType, line)) })
	startDeviceControl(flowCtx, cfg, polStore, func(logType, line string) { buf.Push(tailer.Encode(logType, line)) })

	// Persistence guard (internal/persist): new Run keys, services, tasks and
	// startup files on Windows, cron entries, units, init scripts, profiles,
	// ld.so.preload ... on Linux, judged by what they run. Group policy
	// persistence: detect reports suspicious ones, block takes them out
	// again (kept in the vault, undone by the persistence_restore task).
	// What is there at start is the baseline. The registry part is fed by
	// the registry watcher below.
	persistVault := &persist.Vault{Dir: filepath.Join(task.StateDir(cfg), persist.VaultDir)}
	persistGuard := &persist.Guard{
		Push: func(logType, line string) { buf.Push(tailer.Encode(logType, line)) },
		Mode: func() string { return polStore.Current().Settings.PersistenceMode() },
		Excluded: func(it persist.Item) bool {
			return polStore.Current().Settings.Excluded(policy.ScopePersistence,
				policy.Match{Image: it.Target, Path: it.Location, CommandLine: it.Command})
		},
	}
	taskRunner.PersistRestore = func(id string) (any, error) { return persistGuard.Restore(persistVault, id) }
	persistFiles := &persist.FileWatcher{Patterns: persist.Patterns(persistVault), Guard: persistGuard,
		Vault: persistVault, After: persist.AfterRevert}
	go persistFiles.Run(flowCtx, 10*time.Second)
	go sampleUp.Run(flowCtx)
	onRegistrySet := func(r winsensor.RegSet) {
		persist.Registry(persistGuard, persistVault, persist.RegChange(r))
	}
	var regWatcher *winsensor.RegistryWatcher
	flows := task.NewFlowRunner(c)
	if cfg.LiveResponse.DisableCommands {
		flows.Plugins = task.WithoutCommands(flows.Plugins)
		slog.Info("live response: operator-approved commands disabled by config")
	}
	go flows.Run(flowCtx)

	// The file scanner (created below) also takes every file the sensors see
	// written, every program that starts, and on Linux checks programs before
	// they run: scanFiles is set once it exists (nil until then: allowed).
	var scanFiles atomic.Pointer[yarascan.Scanner]
	// New processes from script hosts, LOLBins, Office or user-writable
	// folders get their private memory scanned with the same YARA rules a
	// little after they start (unpacked payloads exist only in memory).
	var memWatch *memscan.ProcWatcher
	if !cfg.MemorySweep.Disabled && (runtime.GOOS == "linux" || runtime.GOOS == "windows") {
		memWatch = &memscan.ProcWatcher{
			Rules: func() *yara.Rules {
				if sc := scanFiles.Load(); sc != nil {
					return sc.Rules()
				}
				return nil
			},
			Push:     func(logType, line string) { buf.Push(tailer.Encode(logType, line)) },
			Severity: yarascan.Severity,
			RuleName: func(ns string) string {
				if sc := scanFiles.Load(); sc != nil {
					return sc.RuleName(ns)
				}
				return ns
			},
			Self: os.Getpid(),
		}
		go memWatch.Run(flowCtx)
	}

	// Execution prevention: the server's rules, enforced on Linux by the BPF
	// LSM and/or a fanotify helper (before the program runs), on Windows by
	// terminating a matching process as soon as the ETW sensor reports its
	// start; rules default to detect-only.
	var preventer *prevent.Manager
	// Windows App Control (WDAC): the group policy's app_control turns the
	// block rules into a policy Windows enforces before a program runs; files
	// a hash rule stopped after they started are learned and denied too.
	appCtlDir := filepath.Join(task.StateDir(cfg), "appcontrol")
	appCtl := &appcontrol.Controller{
		Dir:       appCtlDir,
		Run:       appcontrol.ScriptFileRunner(appCtlDir),
		Supported: appcontrol.Supported,
		Push:      func(logType, line string) { buf.Push(tailer.Encode(logType, line)) },
		In:        appcontrol.Inputs{Mode: func() string { return polStore.Current().Settings.AppControl }},
	}
	if runtime.GOOS == "windows" {
		// every quarantined program (ML, YARA, known-malware set, an
		// analyst's task) is denied by its Authenticode hash, so the same
		// file cannot start again; a restore lifts it. Files Windows trusts
		// the signature of are never hash-denied (a copy of a system binary).
		ctlTrust := &filetrust.Checker{}
		appCtl.Trusted = func(p string) bool {
			st, _ := ctlTrust.PathSignature(p)
			return st == filetrust.StatusVerified || st == filetrust.StatusCatalog
		}
		task.OnQuarantine = func(p string) { appCtl.LearnFile(p, "quarantine") }
		task.OnRestored = appCtl.ForgetFile
	}
	if (runtime.GOOS == "linux" || runtime.GOOS == "windows") && !cfg.Prevention.Disabled {
		if pm, err := prevent.Start(prevent.Options{
			Push:         func(logType, line string) { buf.Push(tailer.Encode(logType, line)) },
			CacheFile:    filepath.Join(task.StateDir(cfg), "prevention_rules.json"),
			OnTerminated: appCtl.Learn,
			// Linux: a program outside the OS's directories is scanned by the
			// file engines before it may run (group policy exec_scan)
			ExecScan: func(path, via string) bool {
				sc := scanFiles.Load()
				if sc == nil || polStore.Current().Settings.Excluded(policy.ScopeYara,
					policy.Match{Path: path, Image: path}) {
					return false
				}
				ctx, cancel := context.WithTimeout(flowCtx, 30*time.Second)
				defer cancel()
				return sc.CheckExec(ctx, path, via)
			},
		}); err != nil {
			slog.Warn("execution prevention unavailable", "err", err)
		} else {
			defer pm.Close()
			go pm.Run(flowCtx, c)
			preventer = pm
		}
	}
	if runtime.GOOS == "windows" {
		// runs without a preventer too, so turning app_control off still
		// removes a policy an earlier run applied
		appCtl.In.Rules = func() [][2]string {
			var out [][2]string
			if preventer == nil {
				return nil
			}
			for _, r := range preventer.BlockRules() {
				out = append(out, [2]string{r.RuleType, r.Value})
			}
			return out
		}
		go appCtl.Loop(flowCtx)
	}

	// Ransomware protection: canary files everywhere, the bulk-encryption
	// heuristics fed by the file sensors below, and the precursors
	// (shadow copies deleted, boot recovery off, BYOVD, security products
	// stopped) fed by the process starts (procexec / ETW).
	var guard *ransomguard.Guard
	onFile := func(e linsensor.FileEvent) {
		if guard != nil {
			guard.Observe(e)
		}
		if sc := scanFiles.Load(); sc != nil {
			switch e.Action {
			case "create", "write", "rename":
				path := e.Path
				if e.HostPath != "" { // PrivateTmp, containers: the file as the host has it
					path = e.HostPath
				}
				sc.ObserveFile(path, yarascan.Writer{PID: e.PID, Image: e.Image})
			}
		}
	}
	if !cfg.Ransomware.Disabled {
		// the last confirmed ransomware detection: the boot record guard writes
		// over unknown boot code only around one
		var lastRansom atomic.Int64
		opts := ransomguard.Options{
			Push: func(logType, line string) {
				if strings.Contains(line, "confirmed=true") {
					lastRansom.Store(time.Now().UnixNano())
				}
				buf.Push(tailer.Encode(logType, line))
			},
			CanaryDirs:    cfg.Ransomware.CanaryDirs,
			CanaryNames:   cfg.Ransomware.CanaryNames,
			CanaryVisible: cfg.Ransomware.CanaryVisible,
			AllowImages:   cfg.Ransomware.AllowImages,
			Kill:          !cfg.Ransomware.ReportOnly,
		}
		isolate := func() error { return task.IsolateHost(fwEngine, cfg.Server.URL) }
		if cfg.Ransomware.Isolate {
			opts.Isolate = isolate
		}
		opts.IsolateFunc = isolate
		// Encryption of this host's shares from another computer (the writer
		// is System, the SMB server): its sessions are dropped and the
		// client's address blocked for an hour (Windows).
		opts.StopRemote = ransomguard.SMBStopper(func(ip string) error {
			cidr := ip + "/32"
			if strings.Contains(ip, ":") {
				cidr = ip + "/128"
			}
			return fwEngine.BlockFromDetection("ransomware-smb-client", cidr, 3600)
		})
		// Rollback (group policy ransomware_rollback): hourly snapshots of the
		// user data folders; a stopped process's changes are put back.
		rb := &rollback.Controller{
			Store: &rollback.Store{Dir: filepath.Join(task.StateDir(cfg), "rollback"), Skip: rollback.DefaultSkip},
			Push:  func(logType, line string) { buf.Push(tailer.Encode(logType, line)) },
			Mode:  func() string { return polStore.Current().Settings.RansomwareRollback },
			Paths: func() []string { return polStore.Current().Settings.RollbackPaths },
		}
		opts.OnStopped = func(s ransomguard.Stopped) { rb.Restore(s.PID, s.Image, s.Since, s.Dirs) }
		go rb.Run(flowCtx)
		guard = ransomguard.New(opts)
		go guard.Run(flowCtx)
		// Boot records (MBR, GPT) of the physical disks, every 10 s: a wiper's
		// or Petya's overwrite is reported, and put back in stop mode before
		// the forced reboot reads it.
		boot := &bootguard.Guard{Disks: bootguard.Physical{}, Dir: filepath.Join(task.StateDir(cfg), "bootguard"),
			Push: func(logType, line string) { buf.Push(tailer.Encode(logType, line)) },
			Mode: func() string { return polStore.Current().Settings.RansomwareMode },
			RecentAttack: func() bool {
				t := lastRansom.Load()
				return t != 0 && time.Since(time.Unix(0, t)) < 30*time.Minute
			}}
		go func() {
			t := time.NewTicker(10 * time.Second)
			defer t.Stop()
			for {
				boot.Check()
				select {
				case <-flowCtx.Done():
					return
				case <-t.C:
				}
			}
		}()
		checkSafeMode()
	}

	// Projects a developer clones or installs (git clone, npm install): scanned
	// before they run, for the fake-job-interview lures (package.json lifecycle
	// scripts, VS Code auto-run tasks, JS loaders). Started below, once the
	// file scanner exists; the exec and file feeds offer it projects.
	var projects *projscan.Scanner
	var projectFiles *yarascan.Scanner
	if !cfg.ProjectScan.Disabled {
		projects = projscan.New(projscan.Options{
			Emit: func(line string) { buf.Push(tailer.Encode(projscan.LogType, line)) },
			ScanFile: func(ctx context.Context, path string) {
				if projectFiles != nil {
					_, _ = projectFiles.Scan(ctx, path, "project_scan", false)
				}
			},
			Excluded: func(dir string) bool {
				return polStore.Current().Settings.Excluded(policy.ScopeYara, policy.Match{Path: dir, Image: dir})
			},
		})
	}

	// Process-exec telemetry via eBPF (best-effort: needs CAP_BPF/CAP_SYS_ADMIN
	// and a BTF-enabled kernel; logs a warning and continues without it otherwise)
	// Producers are stopped explicitly at shutdown, before the durable journal closes.
	var stopProducers []func()
	if procMon, err := procexec.StartWith(buf, linuxExecFeed(scripts, guard, projects, &scanFiles, memWatch)); err != nil {
		slog.Warn("procexec monitor unavailable, continuing without it", "err", err)
		if runtime.GOOS == "linux" {
			sensorstat.Default.SetRunning(sensorstat.ProcExec, false, err.Error())
		}
	} else {
		stopProducers = append(stopProducers, procMon.Stop)
		sensorstat.Default.SetRunning(sensorstat.ProcExec, true, "")
	}

	// File, kernel module, ptrace, privilege, memfd/fileless and exit
	// telemetry (Linux eBPF; best-effort like procexec)
	if runtime.GOOS == "linux" && !cfg.LinuxSensor.Disabled {
		if sensor, err := linsensor.Start(linsensor.Options{
			Push:     func(logType, line string) { buf.Push(tailer.Encode(logType, line)) },
			OnFile:   onFile,
			Disabled: cfg.LinuxSensor.DisabledEvents,
		}); err != nil {
			slog.Warn("linux sensor unavailable, continuing without it", "err", err)
			sensorstat.Default.SetRunning(sensorstat.LinSensor, false, err.Error())
		} else {
			stopProducers = append(stopProducers, sensor.Stop)
			sensorstat.Default.SetRunning(sensorstat.LinSensor, true, "")
		}
	}

	// Credential stores (browser passwords, cookies and key, wallets, SSH
	// keys, cloud tokens) opened by programs that do not own them: fanotify
	// marks on Linux (Windows reports them from its ETW file sensor).
	// linux_sensor.disabled_events: [credential] turns it off.
	if runtime.GOOS == "linux" && !cfg.LinuxSensor.Disabled && !hasString(cfg.LinuxSensor.DisabledEvents, "credential") {
		if cw, err := credwatch.Start(func(logType, line string) { buf.Push(tailer.Encode(logType, line)) }); err != nil {
			slog.Warn("credential store watch unavailable, continuing without it", "err", err)
		} else {
			stopProducers = append(stopProducers, cw.Stop)
		}
	}

	// Network syscall telemetry (connect/accept/bind/DNS) with an `ss` snapshot
	// fallback when eBPF is unavailable.
	if cfg.Netwatch.Enabled {
		if netMon, err := netwatch.Start(buf); err != nil {
			slog.Warn("netwatch eBPF unavailable, continuing", "err", err)
			if cfg.Netwatch.SnapshotFallback {
				snap := netwatch.StartSnapshotter(buf, cfg.Server.URL)
				stopProducers = append(stopProducers, snap.Stop)
				slog.Info("netwatch running in snapshot mode (new connections only)", "interval", "10s")
				sensorstat.Default.SetRunning(sensorstat.Netwatch, true, "snapshot fallback: "+err.Error())
			} else {
				sensorstat.Default.SetRunning(sensorstat.Netwatch, false, err.Error())
			}
		} else {
			stopProducers = append(stopProducers, netMon.Stop)
			sensorstat.Default.SetRunning(sensorstat.Netwatch, true, "")
		}
	}

	// The vulnerable driver check (set up with the known-malware hashes below);
	// the ETW sensor hands it every driver load.
	var driverGuard atomic.Pointer[drivers.Guard]

	// AMSI / ETW bypasses inside processes (patched functions, hardware
	// breakpoints on them): swept every minute, and a process that sets a
	// thread context (ETW) is checked at once. Windows only; nothing elsewhere.
	tamper := &memscan.TamperSweeper{Push: func(logType, line string) { buf.Push(tailer.Encode(logType, line)) }}
	// signature (verified on Windows) and Mark of the Web of files: weighs
	// the ML verdict, goes on the ML and YARA lines and on image loads from
	// outside the system folders (DLL sideloading)
	trust := &filetrust.Checker{}
	if runtime.GOOS == "windows" && !cfg.MemorySweep.Disabled {
		go tamper.Run(flowCtx)
	}

	// Windows process / network / DNS telemetry from ETW, without Sysmon
	// (etw.mode: auto and on run it, Sysmon installed or not; off stops it).
	if runtime.GOOS == "windows" && cfg.ETW.Mode != "off" {
		// The agent's own telemetry, whether or not Sysmon is installed:
		// execution prevention, the ransomware heuristics and precursors, AMSI
		// script scanning, the driver check and the IOA rules are all fed by
		// it. Turning it off with Sysmon present left them all off.
		if sensor, err := winsensor.StartWith(buf, winsensor.Options{
			Disabled: cfg.ETW.DisabledEvents, OnFile: windowsFileFeed(onFile, projects),
			OnProcess: windowsProcessFeed(preventer, &scanFiles, memWatch), OnCommandLine: windowsCommandFeed(guard),
			OnScript: func(a winsensor.AMSIScript) {
				scripts.Offer(scriptscan.Script{PID: a.PID, Image: a.Image, App: a.App, Name: a.Name, Content: a.Content})
				if guard != nil { // what the script really ran: the precursor PowerShell rules
					guard.ObserveScript(a.PID, a.Image, a.Content)
				}
			},
			OnDriver: func(path string) {
				if g := driverGuard.Load(); g != nil {
					go g.Check(drivers.Resolve(path), drivers.EngineLoad) // hashing must not hold the sensor
				}
			},
			Signer: trust.PathSignature,
			OnSetContext: func(pid uint32) {
				if !cfg.MemorySweep.Disabled {
					tamper.Check(int(pid)) // queued, never blocks the sensor
				}
			}}); err != nil {
			slog.Warn("ETW sensor unavailable, continuing without it", "err", err)
			sensorstat.Default.SetRunning(sensorstat.ETW, false, err.Error())
		} else {
			stopProducers = append(stopProducers, sensor.Stop)
			sensorstat.Default.SetRunning(sensorstat.ETW, true, "")
			sensorstat.Default.SetLost(sensorstat.ETW, sensor.Lost)
			slog.Info("ETW sensor running", "telemetry", "process, network, dns, file, image, access, thread",
				"disabled", cfg.ETW.DisabledEvents)
			if !slices.Contains(cfg.ETW.DisabledEvents, winsensor.GroupRegistry) {
				regWatcher = winsensor.StartRegistryWith(buf, winsensor.RegistryOptions{OnSet: onRegistrySet})
				stopProducers = append(stopProducers, regWatcher.Close)
				slog.Info("registry persistence watcher running")
			}
		}
	}
	// Without the ETW sensor (etw.mode: off, failed to start, or registry
	// disabled) the persistence guard still needs the persistence keys: a
	// watcher that sends no lines.
	if runtime.GOOS == "windows" && regWatcher == nil {
		regWatcher = winsensor.StartRegistryWith(buf, winsensor.RegistryOptions{OnSet: onRegistrySet, Quiet: true})
		stopProducers = append(stopProducers, regWatcher.Close)
	}

	// Processes hidden from /proc's listing (userland and getdents rootkits),
	// found by probing pids: Linux, every 15 minutes, with the memory sweep
	if runtime.GOOS == "linux" && !cfg.MemorySweep.Disabled {
		go (&rootkit.Checker{Push: func(logType, line string) { buf.Push(tailer.Encode(logType, line)) }}).Run(flowCtx)
	}

	// Writable+executable private memory (injected code) in every process
	if !cfg.MemorySweep.Disabled && (runtime.GOOS == "linux" || runtime.GOOS == "windows") {
		sweeper := &memscan.Sweeper{
			Push:     func(logType, line string) { buf.Push(tailer.Encode(logType, line)) },
			Interval: time.Duration(cfg.MemorySweep.IntervalMinutes) * time.Minute,
		}
		go sweeper.Run(flowCtx)
	}

	// Known-malware hashes (server: MalwareBazaar feed, analysts, critical
	// YARA matches): checked on every exec by the prevention engine and on
	// every file the on-access scanner reads; block mode kills / quarantines.
	push := func(logType, line string) { buf.Push(tailer.Encode(logType, line)) }
	malStore := malhash.Open(filepath.Join(task.StateDir(cfg), malhash.FileName))
	// a file found inside an archive ("outer|inner") quarantines the archive
	quarantine := func(path string) error { return task.QuarantineFile(unpack.Outer(path)) }
	malFiles := &malhash.FileChecker{Store: malStore, Push: push, Quarantine: quarantine}
	// BYOVD (group policy vulnerable_drivers, Windows): loaded drivers against
	// the same set, whose "loldrivers" source lists the vulnerable ones.
	driverSweep := make(chan bool, 1) // true: forget what was reported (policy changed)
	kickDriverSweep := func(forget bool) {
		select {
		case driverSweep <- forget:
		default:
			if forget { // a pending plain sweep must not swallow the forget
				select {
				case <-driverSweep:
				default:
				}
				driverSweep <- true
			}
		}
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "linux" { // BYOVD: Windows and Linux modules
		dg := &drivers.Guard{
			Mode: func() string {
				if m := polStore.Current().Settings.VulnerableDrivers; m != "" {
					return m
				}
				return drivers.ModeDetect
			},
			Set:        malStore.Current,
			Push:       push,
			Quarantine: task.QuarantineFile,
			Disable:    drivers.DisableService,
			Excluded: func(path, sha string) bool {
				return polStore.Current().Settings.Excluded(policy.ScopeMalware, policy.Match{Path: path, Image: path, SHA256: sha})
			},
		}
		driverGuard.Store(dg)
		blocklist := &drivers.Blocklist{Reg: drivers.NewRegistry(), Push: push,
			StatePath: filepath.Join(task.StateDir(cfg), drivers.BlocklistStateFile)}
		lastDriverMode := ""
		polStore.OnChange(func(*policy.Policy) { // also runs now, with the current policy
			mode := dg.Mode()
			if runtime.GOOS == "windows" { // the Microsoft blocklist is Windows only
				go blocklist.Apply(mode == drivers.ModeBlock)
			}
			if mode != lastDriverMode {
				lastDriverMode = mode
				kickDriverSweep(true)
			}
		})
		go func() {
			const minGap = 10 * time.Minute // a set change every feed sync: not a full re-hash each time
			var last time.Time
			for {
				select {
				case <-flowCtx.Done():
					return
				case forget := <-driverSweep:
					if forget {
						dg.Forget()
					} else if wait := minGap - time.Since(last); wait > 0 {
						select {
						case <-flowCtx.Done():
							return
						case <-time.After(wait):
						}
					}
					last = time.Now()
					dg.Sweep(drivers.LoadedDrivers)
				}
			}
		}()
	}
	malStore.OnChange = func(set *malhash.Set) {
		if preventer != nil {
			preventer.SetKnownMalware(set, malStore.File())
		}
		if sc := scanFiles.Load(); sc != nil {
			sc.Invalidate() // new hashes: recent files are checked again
		}
		kickDriverSweep(false) // drivers loaded earlier may be known now
	}
	if preventer != nil && malStore.Current().Active() {
		preventer.SetKnownMalware(malStore.Current(), malStore.File())
	}
	go malStore.SyncLoop(flowCtx, c)

	// Web protection: the server's blocklist becomes a hosts block pointing at
	// a local block page (see internal/webblock).
	webStateDir := task.StateDir(cfg)
	webStore := webblock.Open(webblock.ListPath(webStateDir))
	// a blocklist or policy change asks the DNS sinkhole (below) to follow
	sinkKick := make(chan struct{}, 1)
	kickSink := func() {
		select {
		case sinkKick <- struct{}{}:
		default:
		}
	}
	webHost := mustHostname()
	webCtl := &webblock.Controller{
		Hosts:     webblock.NewHostsFile(),
		Authority: &webblock.TrustStore{Dir: webStateDir},
		Server:    &webblock.Server{Push: push, Hostname: webHost},
		Hostname:  webHost,
		StateDir:  webStateDir,
	}
	heartbeat.WebBlockHealth = func() any { return webCtl.Health() }
	heartbeat.SensorHealth = func() any { return sensorstat.Default.Snapshot() }
	heartbeat.Isolation = func() *bool { return task.HostIsolated(fwEngine) }
	heartbeat.FirewallBlocks = func() any { return task.FirewallReport(fwEngine) }
	// OnChange applies the store's newest list, never an older one that lost
	// a race with it.
	webStore.OnChange = func(*webblock.List) { webCtl.ApplyCurrent(webStore.Current); kickSink() }
	// The first Apply may run trust tools for minutes: never hold up startup
	// (Health reports the last finished Apply meanwhile).
	go webCtl.ApplyCurrent(webStore.Current)
	go webStore.SyncLoop(flowCtx, c)
	go webCtl.Run(flowCtx, webStore)

	// IP IoC blocklist: mode block hands it to the firewall (nft siem_ioc
	// table, WFP or netsh on Windows); detect and block both report matches.
	ipStore := ipblock.Open(filepath.Join(task.StateDir(cfg), "ip_blocklist.json"))
	var ipApply sync.Mutex
	applyIP := func(l *ipblock.List) {
		ipApply.Lock()
		defer ipApply.Unlock()
		ipWatcher.Update(l)
		var cidrs []string
		if l.Mode == "block" {
			cidrs = l.CIDRs()
		}
		res, err := fwEngine.SetIOCs(cidrs)
		ipEnforced.Store(err == nil && len(cidrs) > 0)
		switch {
		case err != nil && len(cidrs) > 0:
			slog.Warn("ipblock: firewall did not take the IP blocklist; matches are only reported", "err", err)
		case len(res.Rejected) > 0:
			slog.Warn("ipblock: entries refused by the firewall guard", "rejected", len(res.Rejected),
				"first", res.Rejected[0])
		}
	}
	ipStore.OnChange = func(*ipblock.List) { applyIP(ipStore.Current()) }
	latGuard.FW = fwEngine
	polStore.OnChange(func(p *policy.Policy) { // also runs it now
		s := p.Settings
		latGuard.Apply(lateral.NewPlan(s.LateralMovement, s.LateralPorts, s.LateralAllow))
	})
	go applyIP(ipStore.Current())
	go ipStore.SyncLoop(flowCtx, c)
	malFiles.Excluded = func(path, sha string) bool {
		return polStore.Current().Settings.Excluded(policy.ScopeMalware, policy.Match{Path: path, Image: path, SHA256: sha})
	}
	// a signed file whose signature verifies is never a TLSH variant
	malFiles.Trusted = func(path, sha string, data []byte) bool { return trust.Lookup(path, sha, data).Trusted() }
	polStore.OnChange(func(p *policy.Policy) { applyPolicy(p.Settings, preventer, notifier, guard) })
	// USB mass storage: reported or blocked by the group policy (usb_storage, usb_allow)
	if usbGuard, err := usbguard.Start(flowCtx, usbguard.Options{
		Mode:  func() string { return polStore.Current().Settings.USBStorage },
		Allow: func() []string { return polStore.Current().Settings.USBAllow },
		Push:  func(logType, line string) { buf.Push(tailer.Encode(logType, line)) },
	}); err != nil {
		slog.Warn("usb storage control off", "err", err)
	} else {
		polStore.OnChange(func(*policy.Policy) { usbGuard.Reapply() })
	}
	// Managed browser policies (group policy browser_policy): DNS over HTTPS
	// off and proxy/VPN extensions blocked, so the web block holds in the
	// browser too. Applied off the policy store's goroutine.
	browsers := &browserpolicy.Controller{Impl: browserpolicy.New(task.StateDir(cfg)),
		Push: func(logType, line string) { buf.Push(tailer.Encode(logType, line)) }}
	applyBrowsers := func(p *policy.Policy) { go browsers.Apply(p.Settings.BrowserPolicy == "on") }
	polStore.OnChange(applyBrowsers) // also runs it now, with the current policy
	// DNS sinkhole (group policy dns_sinkhole): every subdomain of the web
	// block's manual and alert domains goes to the agent's resolver and on to
	// the block page. Follows both the policy and the blocklist.
	// Windows: the NRPT rule is applied from a script file (<state>\dnssink),
	// which the worker recognises as the agent's own run; -EncodedCommand as
	// SYSTEM fired the encoded-command and NRPT Sigma rules on every apply.
	sinkRun := appcontrol.ScriptFileRunner(filepath.Join(task.StateDir(cfg), "dnssink"))
	sinkCtl := &dnssink.Controller{Router: dnssink.NewRouter(dnssink.PSRunner(sinkRun)), Push: push}
	polStore.OnChange(func(*policy.Policy) { kickSink() })
	go func() {
		for {
			select {
			case <-flowCtx.Done():
				return
			case <-sinkKick:
			}
			on := polStore.Current().Settings.DNSSinkhole == "on"
			var domains []string
			if on {
				domains = webStore.Current().SubtreeDomains()
			}
			webCtl.SetSubdomains(domains)
			sinkCtl.Apply(on, domains)
		}
	}()
	go sinkCtl.Run(flowCtx)
	go polStore.SyncLoop(flowCtx, c)

	// Static ML on the files the on-access scanner reads: models trained on
	// EMBER2024 for PE and ELF files, plus ELF heuristics (group policy
	// ml_action).
	var mlFiles func(path, sha string, data []byte, trigger string) bool
	if model, err := mlscore.Default(); err != nil {
		slog.Warn("static ML model unavailable", "err", err)
	} else {
		elfModel, err := mlscore.DefaultELF()
		if err != nil {
			slog.Warn("static ML model for ELF unavailable: heuristics only", "err", err)
		}
		ml := &mlscan.Checker{Model: model, ELF: elfModel, Push: push, Quarantine: quarantine,
			Mode: func(path, sha string) string {
				s := polStore.Current().Settings
				if s.Excluded(policy.ScopeML, policy.Match{Path: path, Image: path, SHA256: sha}) {
					return mlscan.ModeOff
				}
				return s.MLAction
			},
			Known: func(sha string) bool {
				_, ok := malStore.Current().Lookup(sha)
				return ok
			},
			Trust: trust.Lookup,
		}
		// the fleet's say on unsigned files scoring malicious: run nowhere else
		// in the group, they are quarantined in ml_action block
		rep := &reputation.Client{Post: c.PostContext}
		ml.Prevalence = func(sha string) (int, bool) { return rep.Hosts(flowCtx, sha) }
		// starts there are not hashed, so there are no sightings to count
		ml.Sighted = func(path string) bool { return !yarascan.SystemProgram(path) }
		mlFiles = ml.Check
	}

	sightings := &filetrust.Sightings{Push: push, Signature: trust.PathSignature}

	// On-access YARA scanning of risky directories with the server's rules
	yaraScanner := yarascan.New(yarascan.Options{
		Roots:       cfg.Yara.WatchPaths,
		MaxFileSize: cfg.Yara.MaxFileSizeMB << 20,
		Push:        push,
		CacheFile:   filepath.Join(task.StateDir(cfg), "yara_rules.json"),
		// known-malware hashes; a program starting is also a sighting (fleet
		// prevalence by hash on the server)
		OnHash: func(path, sha string, size int64, trigger string) bool {
			if trigger == yarascan.TriggerExec || trigger == yarascan.TriggerExecCheck {
				sightings.Seen(path, sha, size)
			}
			return malFiles.Check(path, sha, size, trigger)
		},
		// variants of known malware (TLSH), then the static ML check
		OnData: func(path, sha string, data []byte, trigger string) bool {
			hit := malFiles.CheckData(path, sha, data, trigger)
			if mlFiles != nil && mlFiles(path, sha, data, trigger) {
				hit = true
			}
			return hit
		},
		Skip: func(path string) bool {
			s := polStore.Current().Settings
			return !s.YaraOnAccess || s.Excluded(policy.ScopeYara, policy.Match{Path: path, Image: path})
		},
		// group policy yara_action: quarantine at or above a severity
		Action:        func(string) (string, string) { return polStore.Current().Settings.YaraOutcome() },
		Quarantine:    quarantine,
		IsQuarantined: func(path string) bool { return task.IsQuarantined(unpack.Outer(path)) },
		OnQuarantined: stopDropper,
		Annotate: func(path, sha string, data []byte) string {
			return trust.Lookup(path, sha, data).Fields()
		},
		FromInternet: func(path string) bool { return filetrust.Zone(path) >= filetrust.ZoneInternet },
	})
	scanFiles.Store(yaraScanner)
	if preventer != nil {
		preventer.SetExecScan(polStore.Current().Settings.ExecScanOn())
	}
	go yaraScanner.SyncLoop(flowCtx, c)

	// Quick / full / custom scans of the disk: on request (task file_scan)
	// and on the group policy's schedule, through the same engines.
	stateDir := task.StateDir(cfg)
	scanOpts := func(kind string, paths []string, requested string) fullscan.Options {
		return fullscan.Options{Kind: kind, Paths: paths, MaxFileSize: cfg.Yara.MaxFileSizeMB << 20, Push: push,
			Requested: requested,
			Skip: func(path string) bool {
				if strings.HasPrefix(path, stateDir) || task.IsQuarantined(path) {
					return true
				}
				return polStore.Current().Settings.Excluded(policy.ScopeYara, policy.Match{Path: path, Image: path})
			}}
	}
	taskRunner.FileScan = func(kind string, paths []string, requested string) (any, error) {
		return fullscan.Run(flowCtx, yaraScanner, scanOpts(kind, paths, requested))
	}
	go fullscan.Schedule(flowCtx, filepath.Join(stateDir, "file_scan_schedule.json"),
		func() (string, string) {
			s := polStore.Current().Settings
			return s.QuickScanTime, s.FullScanSchedule
		},
		func(kind string) {
			if _, err := fullscan.Run(flowCtx, yaraScanner, scanOpts(kind, nil, "schedule")); err != nil {
				slog.Warn("scheduled file scan not run", "kind", kind, "err", err)
			}
		})
	scripts.Yara = yaraScanner
	go scripts.Run(flowCtx)
	startAMSIProvider(flowCtx, polStore, scripts, func(logType, line string) { buf.Push(tailer.Encode(logType, line)) })
	if projects != nil {
		projectFiles = yaraScanner // before Run: the worker reads it
		go projects.Run(flowCtx)
	}
	if !cfg.Yara.Disabled {
		// files left unscanned (a full queue) count as lost in sensor_health:
		// flooding a folder to hide a payload raises an alert
		sensorstat.Default.SetLost(sensorstat.FileScan, yaraScanner.Lost)
		sensorstat.Default.SetRunning(sensorstat.FileScan, true, "")
		go func() {
			if err := yaraScanner.Run(flowCtx); err != nil {
				slog.Warn("yara on-access scanning unavailable", "err", err)
				sensorstat.Default.SetRunning(sensorstat.FileScan, false, err.Error())
			}
		}()
	}

	// heartbeat loop — drives log source + FIM path updates + task dispatch
	go heartbeat.Loop(cfg, buf, c,
		func(resp heartbeat.HeartbeatResponse) {
			mgr.Update(resp.LogSources)
			fimWatcher.UpdatePaths(resp.FimPaths)
			yaraScanner.Want(resp.YaraRulesHash)
			malStore.Want(resp.MalwareHashesVersion)
			webStore.Want(resp.WebBlocklistVersion)
			ipStore.Want(resp.IPBlocklistVersion)
			polStore.Want(resp.PolicyVersion)
			fwEngine.RefreshGuard(cfg.Server.URL)
			// the IoC whitelist first: Sync and the IoC list must not block it
			if resp.TrustedIPs != nil && task.ApplyTrusted(fwEngine, *resp.TrustedIPs) {
				go applyIP(ipStore.Current()) // whitelisted entries leave the IoC set
			}

			if len(resp.Firewall) > 0 || fwEngine.BlockedEntries() > 0 {
				rules := make([]firewall.ServerRule, 0, len(resp.Firewall))
				for _, r := range resp.Firewall {
					rules = append(rules, firewall.ServerRule{
						ID:         r.ID,
						Action:     r.Action,
						CIDR:       r.CIDR,
						Proto:      r.Proto,
						Port:       r.Port,
						Direction:  r.Direction,
						TTLSeconds: r.TTLSeconds,
						Reason:     r.Reason,
					})
				}
				added, removed, rejected := fwEngine.Sync(rules)
				if len(rejected) > 0 {
					slog.Warn("firewall rules rejected by guard", "rejected", rejected, "added", added, "removed", removed)
				}
			}
		},
		func(tasks []heartbeat.AgentTask) {
			for _, t := range tasks {
				taskRunner.Dispatch(task.TaskDef{
					ID:       t.ID,
					TaskType: t.TaskType,
					Params:   t.Params,
				})
			}
		},
	)

	senderCtx, stopSender := context.WithCancel(context.Background())
	defer stopSender()
	senderDone := make(chan struct{})
	if durable != nil {
		durable.startSender(c, heartbeat.SupportsEvidenceV2, heartbeat.EvidenceBatchMax)
		close(senderDone)
	} else {
		go func() {
			defer close(senderDone)
			senderLoop(senderCtx, buf, c, cfg, spill, detector)
		}()
	}

	// periodic buffer diagnostics
	go func() {
		for {
			time.Sleep(10 * time.Second)
			length, pushed, popped := buf.Stats()
			slog.Info("buffer stats", "len", length, "pushed", pushed, "popped", popped)
		}
	}()

	select {
	case <-stop:
	case <-internalStop:
		restarting = true
	}
	slog.Info("shutting down", "reason", getStopReason())
	heartbeat.SendStopping(cfg, c, getStopReason())
	stopFlows()
	webCtl.Stop() // removes the block page redirect; the hosts block keeps names refused
	mgr.StopAll()
	for i := len(stopProducers) - 1; i >= 0; i-- {
		stopProducers[i]()
	}
	if durable != nil {
		durable.shutdown() // the journal keeps what was not acknowledged
	} else {
		// The sender stops first (an in-flight entry goes back to the
		// buffer), then one bounded flush: systemd kills the agent after
		// TimeoutStopSec (30 s), and what is left goes to the disk spill
		// for the next start instead of being lost.
		stopSender()
		<-senderDone
		ctx, cancel := context.WithTimeout(context.Background(), shutdownFlush)
		flushBuffer(ctx, buf, c, cfg, spill)
		cancel()
	}
}

// shutdownFlush bounds the last flush, inside systemd's 30 s stop timeout.
const shutdownFlush = 15 * time.Second

// sendEntry posts one buffered entry. ok is false when it should be retried
// (network error, 5xx, or ctx ended mid-request); a 4xx rejection is
// dropped and logged, which counts as sent.
func sendEntry(ctx context.Context, entry string, c *client.Client, cfg *config.Config) (ok bool, err error) {
	logType, location, rawMessage := tailer.Decode(entry)
	payload := map[string]interface{}{
		"agent_id":    cfg.Agent.ID,
		"log_type":    logType,
		"raw_message": rawMessage,
		"location":    location,
		"received_at": time.Now().UTC().Format(time.RFC3339Nano),
		"hostname":    mustHostname(),
	}
	resp, err := c.PostContextWith(ctx, "/api/ingest/log", payload, ingestHeaders)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	return deliveryResult(resp, logType)
}

// ingestHeaders tells the server this agent retries a 429 (honouring
// Retry-After) instead of dropping it, so the server may push back when its
// queue is backed up. Agents without the header never get a 429 on these paths.
var ingestHeaders = map[string]string{"X-Ingest-Backpressure": "1"}

// retryAfterError is a 429: the server's queue is backed up. The entries are
// kept and resent after the delay the server asked for.
type retryAfterError struct{ delay time.Duration }

func (e *retryAfterError) Error() string {
	return fmt.Sprintf("server busy (429), retrying in %s", e.delay)
}

// ingestRetryAfter turns a Retry-After header into a delay within [1s, 5m].
func ingestRetryAfter(v string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	switch {
	case err != nil || n < 1:
		return 5 * time.Second
	case n > 300:
		return 5 * time.Minute
	}
	return time.Duration(n) * time.Second
}

// deliveryResult: 5xx, 429 (the server's queue is backed up) and 401/403 (this
// agent's token is refused: dropping would throw away everything, and retrying
// at once floods the server) are retried with a backoff; other refusals drop
// the entry.
func deliveryResult(resp *http.Response, what string) (bool, error) {
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		return false, &retryAfterError{delay: ingestRetryAfter(resp.Header.Get("Retry-After"))}
	case resp.StatusCode >= 500:
		return false, fmt.Errorf("server status %d", resp.StatusCode)
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return false, fmt.Errorf("server refused this agent's token (status %d); re-enroll the agent", resp.StatusCode)
	case resp.StatusCode >= 300:
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		slog.Error("log rejected by server, dropping", "status", resp.StatusCode, "body", string(body), "log_type", what)
	}
	return true, nil
}

// sendBatch sends entries in one POST /api/ingest/logs.
func sendBatch(ctx context.Context, entries []string, c *client.Client, cfg *config.Config) (bool, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	host := mustHostname()
	batch := make([]map[string]any, 0, len(entries))
	for _, entry := range entries {
		logType, location, rawMessage := tailer.Decode(entry)
		batch = append(batch, map[string]any{
			"agent_id": cfg.Agent.ID, "log_type": logType, "raw_message": rawMessage, "location": location,
			"received_at": now, "hostname": host,
		})
	}
	resp, err := c.PostContextWith(ctx, "/api/ingest/logs", map[string]any{"entries": batch}, ingestHeaders)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	return deliveryResult(resp, fmt.Sprintf("batch of %d", len(entries)))
}

// wait sleeps d or until ctx ends; false when ctx ended.
func wait(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// urgentLogTypes jump the legacy queue: a detection must reach the server
// before the telemetry backlog ahead of it.
var urgentLogTypes = map[string]bool{
	malhash.LogType: true, webblock.LogType: true, yarascan.LogType: true, prevent.LogType: true, prevent.WindowsLogType: true,
	ransomguard.LogType: true, mlscan.LogType: true, "local_detection": true, "linux_sensor_health": true,
	scriptscan.LogType: true, ioa.LogType: true, projscan.LogType: true, ipblock.LogType: true,
	memscan.LogTypeEvasion: true,
}

func isUrgentEntry(entry string) bool {
	logType, _, _ := tailer.Decode(entry)
	return urgentLogTypes[logType]
}

// maxBatchBytes bounds one POST /api/ingest/logs (nginx takes 10 MB).
const maxBatchBytes = 2 << 20

// logBatchMax is what the server's heartbeat advertised (tests replace it).
var logBatchMax = heartbeat.LogBatchMax

func senderLoop(ctx context.Context, buf *buffer.Buffer, c *client.Client, cfg *config.Config, spill *buffer.Spill, detector *detect.Engine) {
	backoff := time.Second
	wasOffline := false
	replaySpill(buf, spill)

	// held is a batch the server answered 429 for: it is resent as is, without
	// popping it again, so local detection doesn't observe it a second time.
	var held []string
	for ctx.Err() == nil {
		batchMax := logBatchMax()
		n := batchMax
		if n <= 0 {
			n = 1 // older server: one line per POST /api/ingest/log
		}
		retrying := held != nil
		var entries []string
		if retrying {
			entries, held = held, nil
		} else {
			entries = buf.PopN(n, maxBatchBytes)
		}
		if len(entries) == 0 {
			backoff = time.Second
			wait(ctx, 100*time.Millisecond)
			continue
		}

		// Local detection observes every event exactly once, before delivery:
		// it must keep working while the server is unreachable.
		if detector != nil && !retrying {
			for _, entry := range entries {
				logType, _, rawMessage := tailer.Decode(entry)
				detector.Emit(detector.Observe(logType, rawMessage))
			}
		}

		var sent bool
		var err error
		if batchMax <= 0 {
			sent, err = sendEntry(ctx, entries[0], c, cfg)
		} else {
			sent, err = sendBatch(ctx, entries, c, cfg)
		}
		if !sent {
			var busy *retryAfterError
			if errors.As(err, &busy) && ctx.Err() == nil {
				// the server is up but backed up: hold this batch, wait as
				// asked, and don't grow the outage backoff
				slog.Warn("server busy, holding logs", "retry_in", busy.delay, "entries", len(entries))
				if !wait(ctx, busy.delay) {
					for _, entry := range entries {
						buf.Requeue(entry) // shutdown: the final flush (and its spill) takes them
					}
					return
				}
				held = entries
				continue
			}
			for _, entry := range entries {
				buf.Requeue(entry) // also when shutdown cancelled the request
			}
			if ctx.Err() != nil {
				return
			}
			for _, entry := range entries {
				spill.Append(entry)
			}
			wasOffline = true
			slog.Warn("send failed, backing off", "backoff", backoff, "entries", len(entries), "err", err)
			if !wait(ctx, backoff) {
				return
			}
			if backoff < 60*time.Second {
				backoff *= 2
			}
			continue
		}

		// A successful delivery after a failure means connectivity is back:
		// drain the disk spill so offline events are not stranded until the
		// next restart.
		if wasOffline {
			wasOffline = false
			replaySpill(buf, spill)
		}
		backoff = time.Second
	}
}

func replaySpill(buf *buffer.Buffer, spill *buffer.Spill) {
	if spill == nil {
		return
	}
	undelivered := spill.Drain()
	for _, entry := range undelivered {
		buf.Requeue(entry) // seen (and notified) before the restart
	}
	if n := len(undelivered); n > 0 {
		slog.Info("replayed undelivered entries", "count", n)
	}
}

// flushBuffer sends what is buffered until ctx ends, retrying failures with
// a backoff; whatever is left then goes to the spill (when there is one), so
// the next start sends it.
func flushBuffer(ctx context.Context, buf *buffer.Buffer, c *client.Client, cfg *config.Config, spill *buffer.Spill) {
	slog.Info("flushing buffer", "len", buf.Len())
	backoff := 200 * time.Millisecond
	for ctx.Err() == nil {
		entry, ok := buf.Pop()
		if !ok {
			return
		}
		if sent, _ := sendEntry(ctx, entry, c, cfg); sent {
			backoff = 200 * time.Millisecond
			continue
		}
		buf.Requeue(entry)
		if !wait(ctx, backoff) {
			break
		}
		if backoff < 2*time.Second {
			backoff *= 2
		}
	}
	kept := 0
	for {
		entry, ok := buf.Pop()
		if !ok {
			break
		}
		spill.Append(entry)
		kept++
	}
	if kept > 0 {
		if spill == nil {
			slog.Warn("shutdown flush ran out of time; no spill configured, buffered entries are lost", "lost", kept)
		} else {
			slog.Warn("shutdown flush ran out of time; buffered entries kept in the spill for the next start", "kept", kept)
		}
	}
}

func mustHostname() string {
	h, _ := os.Hostname()
	return h
}

// applyPolicy hands the group policy to the protections running here (nil
// ones did not start: their local config turned them off, which stays).
func applyPolicy(s policy.Settings, pm *prevent.Manager, n *notify.Notifier, g *ransomguard.Guard) {
	if pm != nil {
		pm.SetGate(!s.PreventionEnabled, append(s.For(policy.ScopePrevention), s.For(policy.ScopeMalware)...))
		pm.SetExecScan(s.ExecScanOn())
	}
	n.SetEnabled(s.NotifyUser)
	if g != nil {
		g.SetRuntime(ransomguard.Runtime{
			Off: s.RansomwareMode == "off", Kill: s.RansomwareMode != "report", Isolate: s.RansomwareIsolate,
			Excluded: func(image string) bool {
				return s.Excluded(policy.ScopeRansomware, policy.Match{Image: image})
			},
			ExcludedImage: func(image string) bool {
				return s.ExcludedPath(policy.ScopeRansomware, image)
			},
			ExcludedCommandLine: func(commandLine string) bool {
				return s.Excluded(policy.ScopeRansomware, policy.Match{CommandLine: commandLine})
			},
		})
	}
}

// windowsProcessFeed hands the ETW sensor's process starts to execution
// prevention (nil: off) and to the file scanner, which scans each new
// program ahead of every other file: Windows has no veto before a program
// runs, so a program the scan quarantines is stopped right after it starts.
func windowsProcessFeed(pm *prevent.Manager, scan *atomic.Pointer[yarascan.Scanner],
	mem *memscan.ProcWatcher) func(winsensor.ProcessStart) {
	return func(p winsensor.ProcessStart) {
		if pm != nil {
			pm.ObserveExec(prevent.ProcessStart{PID: p.PID, PPID: p.PPID, Image: p.Image, ParentImage: p.ParentImage})
		}
		if sc := scan.Load(); sc != nil {
			sc.ScanExec(p.Image, "")
		}
		mem.Offer(int(p.PID), p.Image) // memory YARA of a risky new process, later
	}
}

// windowsCommandFeed hands the ETW sensor's process starts, with their
// command lines, to the anti-ransomware precursor checks; nil when the
// guard is off.
func windowsCommandFeed(g *ransomguard.Guard) func(winsensor.ProcessStart) {
	if g == nil {
		return nil
	}
	return func(p winsensor.ProcessStart) {
		g.ObserveProcess(ransomguard.ProcessStart{PID: p.PID, PPID: p.PPID, Image: p.Image,
			CommandLine: p.CommandLine, Time: time.Now(), CreatorPID: p.CreatorPID})
	}
}

// linuxExecFeed hands the eBPF exec events to the script scanner, the
// anti-ransomware precursor checks (nil guard: off), the project scanner
// (nil: off) and the file scanner: a program the pre-exec check did not see
// (fanotify unavailable, or it answered too late) is scanned right after it
// starts, read through /proc/<pid>/exe; one it checked is not read again. A
// script and its interpreter are each scanned under their own name
// (yarascan.ExecFiles).
func linuxExecFeed(scripts *scriptscan.Scanner, g *ransomguard.Guard, projects *projscan.Scanner,
	scan *atomic.Pointer[yarascan.Scanner], mem *memscan.ProcWatcher) func(procexec.Exec) {
	return func(ex procexec.Exec) {
		scripts.OfferExec(ex.PID, ex.Image, ex.Args)
		mem.Offer(int(ex.PID), ex.Image) // memory YARA of a risky new process, later
		if sc := scan.Load(); sc != nil {
			for _, f := range yarascan.ExecFiles(ex.PID, ex.Image) {
				sc.ScanExec(f.Path, f.Via)
			}
		}
		if projects != nil && projscan.Interesting(ex.Image) {
			// git clone without a target and npm install act on the working directory
			cwd, _ := os.Readlink(fmt.Sprintf("/proc/%d/cwd", ex.PID))
			if t, ok := projscan.FromExec(ex.Image, ex.Args, cwd); ok {
				projects.Offer(t)
			}
		}
		if g != nil {
			g.ObserveProcess(ransomguard.ProcessStart{PID: ex.PID, PPID: ex.PPID, Image: ex.Image,
				CommandLine: strings.Join(ex.Args, " "), Time: time.Now()})
		}
	}
}

// windowsFileFeed adapts the ETW sensor's file events to the anti-ransomware
// guard's (linsensor.FileEvent) and hands them to the project scanner (a
// Windows process start has no working directory, so a clone is seen as git
// creating .git\HEAD); nil when both are off.
func windowsFileFeed(onFile func(linsensor.FileEvent), projects *projscan.Scanner) func(winsensor.FileEvent) {
	if onFile == nil && projects == nil {
		return nil
	}
	return func(e winsensor.FileEvent) {
		if onFile != nil {
			onFile(linsensor.FileEvent{Time: e.Time, PID: e.PID, PPID: e.PPID, Image: e.Image,
				Comm: filepath.Base(e.Image), Action: e.Action, Path: e.Path, From: e.From})
		}
		if projects != nil {
			if t, ok := projscan.FromFileEvent(e.Image, e.Action, e.Path); ok {
				projects.Offer(t)
			}
		}
	}
}

// stopDropper stops the program that wrote a file the scanner quarantined,
// when that program itself runs from where dropped payloads land (temp,
// downloads, shared memory): a stage-one dropper. A browser, archiver or
// other program installed elsewhere is left running; the yara_match line
// names it as the writer either way. kill_process's guards apply.
func stopDropper(path string, w yarascan.Writer) bool {
	if w.PID == 0 || !yarascan.DropperLocation(w.Image) {
		return false
	}
	if runtime.GOOS == "linux" { // the pid still runs that program (no reuse)
		if exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", w.PID)); err != nil ||
			strings.TrimSuffix(exe, " (deleted)") != w.Image {
			return false
		}
	}
	if err := task.StopProcess(int(w.PID)); err != nil {
		slog.Warn("yara: dropper not stopped", "file", path, "writer_pid", w.PID, "writer", w.Image, "err", err)
		return false
	}
	slog.Warn("yara: stopped the program that dropped a quarantined file", "file", path, "writer_pid", w.PID,
		"writer", w.Image)
	return true
}

func hasString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
