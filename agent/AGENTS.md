# AGENT (Go endpoint agent)

**Linux and Windows** (no macOS). Cross-compiled as a static binary (`CGO_ENABLED=0`, so no C libraries such as libyara); `.deb`/`.rpm` packaging + systemd unit live in `agent/packaging/`, the MSI in `agent/packaging/windows/`.

## STRUCTURE

```
agent/
├── cmd/agent/main.go        # entry — wires every subsystem in sequence
├── internal/
│   ├── config/              # YAML load/save + fsnotify watcher (bootstrap fields only)
│   ├── enrollment/          # first-run enroll → writes agent_id/token back to config.yaml
│   ├── tailer/              # log tailing (fixed + glob), rotation detect, tailer manager
│   ├── buffer/              # in-memory queue + disk spill of undelivered entries
│   ├── client/              # HTTP client (PostWithRetry / Post)
│   ├── heartbeat/           # 30s loop: log sources + FIM paths + task dispatch
│   ├── fim/                 # fsnotify watcher, SHA256, 2s debounce, 50-event batch
│   ├── hygiene/             # OS/patch/ports/disk snapshots
│   ├── procexec/            # eBPF execve monitor (bpf/ has .c + vendored headers)
│   ├── netwatch/            # eBPF connect/accept/bind/DNS + `ss` snapshot fallback
│   ├── linsensor/           # eBPF file write/rename/delete, kernel modules, ptrace, privilege gain, memfd/fileless exec, exit
│   ├── prevent/             # execution prevention: BPF LSM (path/dir/parent) + fanotify helper process (hash, fallback)
│   ├── ransomguard/         # canary files + bulk-encryption heuristics (fed by linsensor) → kill tree / isolate
│   ├── detect/              # local threshold engine: keeps blocking when the server is down
│   ├── firewall/            # nftables gate: rule model, anti-lockout guard, engine
│   ├── yara/                # pure-Go YARA engine (language, pe/elf/math/hash/time modules)
│   ├── yarascan/            # on-access YARA scan of temp/download/web dirs with the server's rules
│   ├── memscan/             # process memory: YARA per region (chunked), RWX private memory sweep (Linux + Windows)
│   └── task/                # live response: collectors, yara, firewall tasks
└── packaging/               # build-deb.sh, build-rpm.sh, siem-agent.service, .spec
```

## WHERE TO LOOK

| Task | Location | Notes |
|------|----------|-------|
| Startup order / what runs | `cmd/agent/main.go` | enroll (if no token) → tailer mgr → config watch → hygiene → FIM → firewall engine → task runner → procexec → netwatch → heartbeat → sender |
| Sender backoff semantics | `cmd/agent/main.go` `senderLoop` | `>=500` re-queues entry; `>=300` logs + drops |
| Log-line codec | `internal/tailer/tailer.go` `encode`/`Decode` | `logType + "\x00" + rawMessage` |
| Glob rotation logic | `internal/tailer/tailer.go` `tailGlob` | first sight → seek EOF; new rotated file → read from start |
| Rebuild BPF object | `internal/procexec/bpf/execve.bpf.c`, `internal/netwatch/bpf/netwatch.bpf.c` | clang target bpf; objects are `go:embed`'d, **build fails without them** |
| Network telemetry | `internal/netwatch/netwatch.go` | connect/accept/bind/DNS → `linux_network_*`; needs tracefs + CAP_SYS_ADMIN |
| Anti-ransomware | `internal/ransomguard/` | canaries planted and re-checked every 30 s; heuristics only kill when entropy confirms encryption; never kills PID 1/self/systemd/sshd — see `docs/operations/anti-ransomware.md` |
| Windows sensor | `internal/winsensor/`, `internal/etw/` | ETW, no driver: process, network, DNS, and file create/rename/delete + DLL/driver loads (`file.go`, Sysmon 11/23/7/6 lookalikes, `windows_etw_file` / `windows_etw_image`); `etw.mode: auto` = off when Sysmon is installed; `etw.disabled_events: [file, image]`; native tests run in the `native-evidence` Windows job — see `docs/operations/windows-sensor.md` |
| Linux sensor | `internal/linsensor/` | one object; all syscall entries stash from one `raw_tracepoint/sys_enter` (per-syscall sys_enter_* tracepoints lost events on kernel 7.0), sys_exit_* tracepoints report successes; relative paths and the exe path are resolved in the kernel (`build_path`); `make bpf` builds it; e2e needs root (`LINSENSOR_E2E=1`, CI runs it under sudo) — see `docs/operations/linux-sensor.md` |
| Execution prevention | `internal/prevent/` | rules from `/api/ingest/prevention-rules`; **fanotify must stay in the helper process** (`IsHelper`/`RunHelper` at the top of `main`): in-process it deadlocks exec against the agent's own vfork + GC; guard never blocks protected binaries — see `docs/operations/exec-prevention.md` |
| Netwatch fallback | `internal/netwatch/fallback.go` | `ss -tunapH` every 10s when eBPF cannot attach |
| Local detection engine | `internal/detect/detect.go` | sliding window + cooldown + block caps; emits `local_detection` |
| Local rule set | `internal/detect/defaults.go` | ssh_bruteforce, port_scan, windows_logon_bruteforce (4625 LogonType 3/10), webshell_upload — all disabled by default |
| Offline spill | `internal/buffer/spill.go` | undelivered entries to disk; replayed on boot **and** on reconnect |
| Firewall rule engine | `internal/firewall/engine.go` | nft backend + guard + JSON state; degrades to noop |
| Anti-lockout rules | `internal/firewall/guard.go` | refuses blocks covering SIEM IP / gateway / loopback |
| Firewall task handlers | `internal/task/firewall.go` | block_ip, unblock_ip, isolate_host, firewall_list, firewall_flush |
| Live-response collectors | `internal/task/collectors.go` | process_list, netstat, persistence_check, users_list, dmesg_tail, open_files, file_list, file_get |
| Live-response flows (Velociraptor-style) | `internal/task/flow.go` | long-polls `/api/agent/flows/poll`, runs sources sequentially, 500-row batches to `/update`, enforces timeout/max_rows, honours server cancel; a plugin ignoring ctx is abandoned after 5s |
| Flow plugins | `internal/task/plugins.go` | registry must match `PLUGINS` in `server-api/app/services/flow_artifacts.py`; plugins emit rows and must check ctx; glob/hash/yara never enter `/proc` `/sys` `/dev` unless the root is inside them (`/proc/kmsg` reads block forever) |
| IP IoC blocklist | `internal/ipblock/`, `internal/firewall/ioc.go`, `wfp_*.go` | heartbeat `ip_blocklist_version` → delta sync from `/api/ingest/ip-blocklist`; `Watcher` turns buffered network lines into `ioc_match`; `Engine.SetIOCs` replaces the whole set (nft `inet siem_ioc` table; Windows WFP dynamic session, netsh `SIEM-IOC-*` fallback), guard-filtered — see docs/operations/ip-ioc-blocking.md. WFP structs are untagged so their layout is tested on Linux |
| Sensor health | `internal/sensorstat/` | counts each sensor's buffered lines (observer) + lost events (ETW `KernelLost`); heartbeat `sensor_health`; server alerts on stopped/silent/lossy sensors — docs/operations/agent-tamper.md |
| Exploit protection | `internal/exploitguard/`, `cmd/agent/exploitguard_*.go` | group policy `exploit_protection` (off/audit/enforce) + `exploit_protection_apps`: Windows = `Set-ProcessMitigation` per program via `appcontrol.ScriptFileRunner(<state>/exploitguard)`, IFEO values diffed before/after and put back exactly (`Windows`, `RegStore`), Security-Mitigations channels read while on (`windows_mitigation`); Linux = sysctl `Knobs` raised (never lowered), `/etc/sysctl.d/90-siem-exploit-protection.conf`, previous values restored; E2E `EXPLOITGUARD_E2E=1` (windows-agent workflow) — docs/operations/exploit-protection.md |
| AMSI provider | `internal/amsi/` (+ `provider/siem_amsi.c`), `cmd/agent/amsi_*.go` | group policy `amsi_provider` (off/on): C COM DLL (MinGW `build.sh` or MSVC `build.bat`, embedded with `-tags amsidll`, `ProviderDLL` empty otherwise) forwards AMSI content to `\.pipesiem-agent-amsi` (first-instance, no remote clients, nobody but SY/BA/owner may create instances), 2 s timeout, fail open; `Server` → `scriptscan.Judge` (verdict cache per sha, block only with script_scan block + high/critical; `TestMarker`); `Registrar` writes `siem_amsi-<sha>.dll` beside the exe + HKLM CLSID/AMSI Providers keys, `Guard` re-registers (reports `reregistered`); uninstall via `-webblock-cleanup` path and uninstall.ps1; E2E `AMSI_E2E=1` — docs/operations/amsi-provider.md |
| Credential protection | `internal/credguard/`, `cmd/agent/credguard_*.go` | group policy `credential_protection` (off/audit/enforce), Windows: `Settings` table of HKLM DWORDs (RunAsPPL=2 on build >= 22621, LsaCfgFlags=2 only while VBS runs, WDigest UseLogonCredential=0; audit sets LSASS IFEO AuditLevel=8), previous values in `<state>/credguard.json` and put back only while they hold what the agent wrote; `Held` settings weakened later are `reapplied`; `Probe` reads build + Secure System / LsaIso / lsass protection from processes — docs/operations/credential-protection.md |
| Vulnerable drivers (BYOVD) | `internal/drivers/` | group policy `vulnerable_drivers`. Linux (`linux.go`): `/proc/modules` matched to `.ko` files, hashed against the set; block writes a modprobe blacklist (`/etc/modprobe.d/90-siem-vulnerable-drivers.conf`) and `rmmod`s, boot-listed modules are reported only. Windows: winsensor `OnDriver` + sweeps of running driver services (SCM, not EnumDeviceDrivers: 24H2 hides its addresses) hashed against the known-malware set (`loldrivers` source); block disables the service (never `Start=0`), quarantines, and sets the Microsoft Vulnerable Driver Blocklist (`Blocklist` remembers and restores the host's value) — docs/operations/vulnerable-drivers.md |
| Lateral movement block | `internal/lateral/`, `internal/firewall/lateral.go` | group policy `lateral_movement` (off/audit/block), `lateral_allow`, `lateral_ports`: block = `Engine.SetLateral` (nft `inet siem_lateral` drops ct state new from outside the allow set; Windows WFP block + heavier permit filters on ALE recv-accept, netsh `SIEM-LAT-in` with the complement as fallback), protected networks + loopback always allowed; audit = `Guard.Observe` on accept lines — docs/operations/lateral-movement-blocking.md |
| Persistence guard | `internal/persist/` | group policy `persistence` (off/detect/block): registry values from the registry watcher's `OnSet` (a `Quiet` watcher of its own when the ETW sensor is off), files polled every 10 s (`FileWatcher`, baseline at start never judged); judged by what they run (`Assess*`); block deletes/puts back values, disables services and tasks, moves or restores files into `persistence_vault/`; task `persistence_restore` — docs/operations/persistence-guard.md |
| Windows App Control | `internal/appcontrol/` | group policy `app_control` → WDAC policy from AllowAll + path/dir deny + learned Authenticode hashes (prevent `OnTerminated`); scripts are pure functions (parsed by pwsh in tests), `Controller` reruns only on plan change — docs/operations/app-control.md |
| Legacy task collectors | `internal/task/collectors.go`, `runner.go` | fixed task types via heartbeat (isolate/block-IP still use this path) |
| Windows firewall | `internal/firewall/netsh.go`, `internal/task/isolation_windows.go` | engine backend `netsh` (auto on Windows; `SIEM-FW-<id>-in/-out` rules, swept on expiry since Windows rules never time out) carries local detection blocks, server-synced rules, `block_ip` and isolation when `firewall.enabled` (isolation: profile policy block both ways + `SIEM-Isolate-Allow-In/Out`, `internal/firewall/netsh_isolate.go`); without it isolation is direct `netsh` (same rule names). Linux isolation is the `inet siem_isolate` nft table (`nft_isolate.go`); see docs/operations/host-isolation.md |
| YARA scans (on demand) | `internal/task/yara.go` | `yara_scan` task + `yara` flow plugin; each rule source compiles in its own namespace, a broken one is reported in `rule_errors`, the rest still scan |
| YARA engine | `internal/yara/` | checked against libyara 4.5 by `testdata/differential` (`gen_expected.py` regenerates `expected.json`); unsupported features are compile errors |
| On-access YARA | `internal/yarascan/` | heartbeat `yara_rules_hash` → `POST /api/ingest/yara-rules`; matches are `yara_match` lines (`decoders/yara_match.yaml`, `rules/yara_match_*.yaml`) |
| Process memory | `internal/memscan/`, `internal/task/memory.go` | plugins `memyara`/`memrwx` (keep `PLUGINS` in flow_artifacts.py in sync), task `memory_scan`, periodic `process_memory_rwx` sweep; `inject*.go` (PE/ELF headers in private memory, unbacked thread starts), `tamper*.go` (AMSI/ETW patches, hardware breakpoints; ETW event 4 asks for a check), `watch.go` (YARA over new risky processes) → `evasion_detection` / `memory_yara`. `MEMSCAN_SURVEY=1` measures false positives on a host — see `docs/operations/memory-scan.md` |
| File trust | `internal/filetrust/` | WinVerifyTrust (embedded + catalog) and Mark of the Web; `mlscan.Weigh` moves PE verdicts one level, YARA/ML lines carry `file.code_signature.*`/`file.origin_url`, image loads get Sysmon `Signed` fields, `program_seen` sightings feed hash prevalence (worker `behavior_rare_program_hash`) |
| Rootkit cross-view | `internal/rootkit/` | Linux: pids alive by `kill(0)` but missing from `/proc` → `hidden_process` |
| Containers | `internal/unpack/` | zip (ZipCrypto and WinZip AES, common passwords), 7z/RAR (bodgit/sevenzip, nwaples/rardecode), CAB (stored/MSZIP), OLE (VBA source, Ole10Native, MSI streams), OneNote, ISO, VHD/VHDX/UDF/IMG carving, gzip/tar, LNK, HTML smuggling |
| Self-update | `internal/update`, `cmd/agent/update.go`, `cmd/siem-update-sign` | installs the heartbeat's offer only if a trusted ed25519 key (`-X main.UpdateKeys` + `update.trusted_keys`) signed its manifest and the download matches it; deb/rpm in a `systemd-run` transient unit, MSI detached; outcome in `update/state.json` across the restart. Operator guide: `docs/operations/agent-self-update.md` |

## CONVENTIONS

- **`log/slog` only** (JSON handler) — no `fmt.Println`, no `log` stdlib package.
- **Everything degrades gracefully**: procexec, FIM, firewall, netwatch all `slog.Warn` and continue when unavailable — never `os.Exit` on those paths.
- **eBPF needs tracefs mounted**: containers do not mount it, and without it both procexec and netwatch fail with "neither debugfs nor tracefs are mounted". `demo/entrypoint.sh` mounts it; production hosts normally already have it.
- **netwatch drops its own process** (`comm=agent`). The agent's ingest traffic is one connect per shipped event; emitting it created a ~97k event/min feedback loop that buried real activity and built a 270k-deep Redis backlog.
- **BPF include root is `internal/`**: `netwatch.bpf.c` includes `"procexec/bpf/include/bpf/..."`, so its clang `-I` is `internal`, not `internal/procexec/bpf/include`.
- **Firewall fails open, not dead**: without `nft` or `CAP_NET_ADMIN` the engine swaps to a noop backend, reports `degraded` in `firewall_list`, and the agent keeps collecting. `SIEM_FW_DRY_RUN=1` forces that path and lists the commands it would have run.
- **Every firewall mutation is an event**: apply/remove/isolate/reject are pushed into the log buffer as `firewall_gate`, so they land in Elasticsearch like any other telemetry.
- **nft element syntax needs braces**: `add element ... set { <key> timeout 30s }`. Without the braces nft parses `timeout` as the next element and fails — `nftApplyArgv` owns that formatting.
- **Local rules must group by a regex, not a kv field, for syslog sources.** `auth.log` and Apache `access.log` are free text — `GroupBy: "host"` silently never matches and the rule looks installed but dead. `GroupExpr` exists for exactly this; `internal/detect/defaults_test.go` pins the patterns against real lab lines.
- **Local detection observes before delivery**, in `senderLoop`, so it keeps working while the server is unreachable. Moving that call onto the success path silently disables offline detection.
- **Local blocks reuse the firewall guard**: a rule that would block the SIEM IP, gateway or loopback is refused and the detection records `block_error` instead of blocking.
- **An installer must never be the agent's child on Linux**: the package's prerm stops `siem-agent.service`, which kills its whole cgroup, a `systemd-run --wait` client included. The transient unit is only started; its wrapper writes `install.result` and restarts the service after a failure. Never delete the downloaded package after a failed wait: dpkg may still be reading it.
- **Self-update keeps the package manager's view right**: the deb keeps the token-bearing `config.yaml` with `--force-confold`; the MSI allows downgrades (`AllowDowngrades`) because a rollback is a downgrade.
- **Expired rules are swept by the engine** (`Engine.Sweep`, every 15 s on a real backend). Windows rules never time out, and even nft's self-expiring elements stayed in the engine's applied set, where they counted against the detection cap (`BlockedEntries`) until local blocking silently stopped.
- **Windows local blocking needs both** `firewall.enabled: true` (the MSI's default config leaves it off: the engine is then noop and `block_ip` falls back to direct netsh) and `detect.enabled: true` with `windows_logon_bruteforce` in `detect.rules`.
- **Undelivered entries are spilled to disk** and replayed both at boot and when a send succeeds after a failure; without the reconnect replay they stay stranded until restart.
- **Config mutation is write-back**: after successful enrollment the agent rewrites `config.yaml`; log sources/FIM paths are then server-driven, not config-driven.
- **Buffer contract**: `Pop()` returns `(entry, ok)`; sender must re-`Push` on 5xx.
- **YARA behaviour follows libyara 4.5, quirks included**: regex matches stop at 1024 bytes, an undefined operand makes `and`/`or` false, a string only used as `$a at <literal>` is only recorded at that offset. Change semantics only with a differential case that shows libyara agrees.
- Module path is `github.com/siem-platform/agent`; deps are deliberately minimal (`cilium/ebpf`, `fsnotify`, `yaml.v3`). Firewall shells out to `nft`, no netlink library.
- **Do not trust an update key from the server**: keys come only from the build (`UPDATE_KEYS`) or the local config, never from enrollment or a heartbeat — otherwise the server could sign its own binaries.

## ANTI-PATTERNS

- **Do not hardcode `http://`** for `server.url` — Go downgrades POST→GET across nginx's 301→405. See root AGENTS.md.
- **Do not add a `User=` hardening to the shipped systemd unit** without accepting that firewall and eBPF fail closed — the platform expects root.
- **Do not import `slices`/`maps` into `internal/firewall`** — it compiles under the module's Go directive and needs no generics.
- **Do not read guarded state with `RLock` and then call `Guard.Gateway()` inside it** — `Gateway()` takes the write lock to cache, and re-entering deadlocks (regression-tested in `engine_test.go`).
- **Do not commit new large binaries/bootstrap headers**; `bin/agent` and `include/bpf/vmlinux.h` are already committed artifacts and inflate the repo.
- **`make build` now compiles the eBPF object first** (target `bpf`, requires `clang`; fails with a clear message if absent). `make package-deb`/`package-rpm` depend on it too. The `.bpf.o` is gitignored — never commit it.
- **Windows/macOS hosts can still `go build ./...`** for editing; `hygiene/collector*.go` and `procexec/*.go` use `//go:build linux` with a no-op stub elsewhere.

## WINDOWS

- Same binary, `GOOS=windows` (`packaging/build-windows.sh` → zip with `install.ps1`/`uninstall.ps1`/`config.yaml`). Runs as the `SIEMAgent` service (`cmd/agent/service_windows.go`; `-install`/`-uninstall`), config and `agent.log` in `%ProgramData%\SIEMAgent`.
- Event logs: a log source path `eventlog:<channel>` (e.g. `eventlog:Security`) is read via `EvtSubscribe` (`internal/winevent`), future events only. Each event becomes one `EventID=<id> Channel="..." Key="value" ...` line — the contract for the `decoders/win_*.yaml` kv decoders; change `winevent.FormatXML` and those decoders together (`tests/agent/winevent_format_test.go`, `tests/worker/test_windows_decoding.py`).
- Live response: `plugins_windows.go` replaces pslist/netstat/users/persistence with PowerShell (`Get-CimInstance`, `Get-NetTCPConnection`, ...); `plugins_windows_extra.go` adds info (registry), eventlog (`winevent.Query`: channel + event_ids + hours, XPath built from validated args in `plugins_eventlog.go`), services and programs — used by the `Windows.*` artifacts in `server-api/app/artifacts/`. dmesg/open_files are unsupported. `tests/windows/smoke-msi.ps1` runs a flow with every Windows plugin on a real runner. Isolation/block-IP use `netsh advfirewall` rules named `SIEM-*`.
- Response on Windows (`internal/task/response_windows.go`, `quarantine_windows.go`): `kill_process` is `TerminateProcess` (no polite stop exists for arbitrary processes) and refuses PID 4, the agent and its parents, and critical images (lsass, csrss, wininit, services, svchost, ...) *only when they run from the system directory*, so a masquerading `lsass.exe` elsewhere can be killed. `quarantine_file` locks the file in place: a protected DACL granting only SYSTEM, owner moved to SYSTEM, original DACL/owner kept in `quarantine.json` for `restore_file`; it refuses `%SystemRoot%`, the agent's own directories and drive roots. `agent_integrity` is shared with Linux (`integrity.go`). Native tests: `response_windows_test.go`; `smoke-msi.ps1` runs kill/quarantine/restore through the installed service.
- No eBPF/process-exec stream and no package hygiene on Windows — use Sysmon (`eventlog:Microsoft-Windows-Sysmon/Operational`) or 4688 for process creation.
