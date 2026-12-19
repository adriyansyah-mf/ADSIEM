# Execution prevention (Linux, and Windows after the fact)

Windows: see [Windows](#windows) below: the same rules, but a block rule terminates the program right after it starts.

Roadmap item 3.3. Linux agents check every program before it starts against the rules on the dashboard's **Prevention** page (`/api/prevention-rules`) and either report the match (**detect**) or refuse to run it (**block**, the exec fails with `EPERM`). New rules default to detect. Review the alerts first, then switch the rule to block; per-group policy (roadmap 2.4) will make that per group.

## Rules

| Type | Value | Matches |
|---|---|---|
| Directory | `/dev/shm` | any program or script below that directory (sub-directories too, across mounts) |
| Executable path | `/opt/x/bin/tool` | exactly that file |
| Parent → child | parent `nginx, apache2, php-fpm8.2`, child `sh, dash, bash` | a process whose executable is one of the parents starting one of the children (web shell, document → shell) |
| SHA-256 | 64 hex characters | a file with that content, wherever it is |
| Signer (Windows) | `Psiphon Inc.` | any program whose embedded Authenticode signature names that publisher (the signing certificate's common name, any case): every version, any folder, renamed or not |

Names in parent rules are executable basenames as the kernel sees them, after symlinks are resolved: list `dash` next to `sh` on Debian and Ubuntu. Scripts are checked as themselves and then as their interpreter.

The agent **never blocks** itself, init, systemd, `sh`/`bash`/`dash`, `sshd`, `sudo`, `login`, `nft` or `iptables`. A block rule that would cover one of them (a path or hash rule, or a directory such as `/usr` or `/`) is kept as detect and the agent logs why.

## Engines

- **BPF LSM** (`lsm/bprm_check_security`, `agent/internal/prevent/bpf/prevent.bpf.c`) decides directory, path and parent rules in the kernel. It needs `bpf` in `/sys/kernel/security/lsm`. Many distributions build it but leave it out of the boot list; add it with `lsm=...,bpf` (keep the existing entries, see `cat /sys/kernel/security/lsm`).
- **fanotify** (`FAN_OPEN_EXEC_PERM`) decides hash rules, and all rules on kernels without BPF LSM. It runs in a **separate helper process** (the agent binary started with `SIEM_AGENT_FANOTIFY_HELPER=1`), never inside the agent. The agent forks commands with vfork, and a responder in the same process can deadlock every exec on the host behind its own garbage collector. The helper fails open: a full queue is answered "allow", files over 64 MB are not hashed, and when the agent stops the helper exits and the kernel allows whatever is pending. It only runs while a rule needs it.

The agent fetches rules every minute (`POST /api/ingest/prevention-rules`, answered "unchanged" while the set is the same) and re-resolves directory rules, so a directory created later is covered within a minute.

## Alerts

Every match is a `linux_exec_prevention` line (`decoders/linux_exec_prevention.yaml`): `action=blocked|detected`, `rule`, `rule_type`, `engine`, `Image`, `ParentImage` (a basename from the LSM engine), `SHA256` (fanotify). The same rule, program and parent are reported at most once a minute. Rules `linux_exec_blocked.yaml` (high) and `linux_exec_detected.yaml` (medium) raise the alerts.

Agent config: `prevention.disabled: true` stops enforcing and reporting on that host.

## Windows

Windows agents enforce the same rules (`engines_windows.go`, `engine=etw`), with one difference that matters: there is no kernel driver, so nothing can refuse a start. The ETW sensor (`internal/winsensor`) hands every process start to the engine once both halves are joined (full image path, parent image); a match on a **block** rule is terminated with `TerminateProcess` right away and reported `action=terminated`. **The program ran for a moment** (the time ETW takes to deliver the start, typically well under a second), so a block rule on Windows limits damage rather than preventing it. Detect rules report `action=detected`.

- Paths and names compare case-insensitively; `dir` rules split on `\`. Path rules use Windows paths (`C:\Tools\nc.exe`; the server accepts drive-letter paths); a Linux agent skips them and a Windows agent skips `/...` paths, each with a log line.
- Never terminated: critical processes from System32 (smss, csrss, wininit, winlogon, services, lsass, svchost, dwm, ...), `cmd.exe`, `powershell.exe`, `explorer.exe` and the agent. A block rule on one of them stays detect-only; a hash or parent rule that matches one reports `action=detected` with `Error`.
- Hash rules read the executable once per path, size and modification time (cached), off the sensor's goroutine.
- Signer rules read the publisher from the signature embedded in the program (`agent/internal/authenticode`, pure Go, same cache). The signature is not verified: a signer rule only ever blocks, so a file that merely claims a blocked publisher is blocked too, and one with its signature stripped is unsigned (left to path and hash rules). Catalog-signed files (Windows' own) carry no embedded signature and never match. A block rule naming Microsoft is refused by the server and kept detect-only by the agent: it would stop Windows itself. The line carries `Signer` (`code_signature.subject_name`). With App Control on, the first stopped program teaches App Control the publisher: from then on WDAC refuses every program it signed before it runs ([app-control](app-control.md)). Linux agents skip signer rules (ELF programs carry no Authenticode).
- Find a publisher's exact name with `go run ./cmd/authsig program.exe` (from `agent/`), on any OS.
- **Built-in VPN pack**: Prevention lists `VPN pack: NordVPN`, `Surfshark`, `ProtonVPN`, `Mullvad VPN`, `WireGuard`, `Psiphon` and `Tor Browser` as signer block rules, **off**. Each publisher was read from the vendor's official Windows installer (`server-api/app/services/prevention_pack.py` says which). Turn on the ones the organisation does not allow; leave the company VPN off. `Proton AG` also signs Proton Mail, Drive and Pass. The server adds missing pack rules at start and never changes or re-enables existing ones.
- Needs the ETW sensor, which runs whether or not Sysmon is installed. Only `etw.mode: off` turns prevention off on Windows.
- Lines: `windows_exec_prevention` (`decoders/windows_exec_prevention.yaml`); rule *Execution Terminated By Prevention Rule On Windows* (high).
- Test: `TestWindowsKillOnExecEndToEnd` (native-evidence job): a copy of `ping.exe` under a block rule is terminated within seconds, a copy under a detect rule runs to the end.

## Testing

`internal/prevent/rules_test.go` covers validation, the guard and matching. The end-to-end tests load both engines into the running kernel, block and allow real executions, and use only files they create (both engines act host-wide). CI runs them under `sudo`; the LSM half skips on a runner kernel without BPF LSM. Locally:

```sh
cd agent && make bpf
CGO_ENABLED=0 go test -c -o /tmp/prevent.test ./internal/prevent/
docker run --rm --privileged --pid=host -e PREVENT_E2E=1 -v /tmp/prevent.test:/t:ro debian:bookworm-slim \
  sh -c 'mount -t tracefs nodev /sys/kernel/tracing; mount -t securityfs none /sys/kernel/security; /t -test.v'
```

## Offline start

After each successful rule sync the agent writes the rule set to `<state_dir>/prevention_rules.json` (0600, with a SHA-256 checksum over the rules). At start it enforces that set before the server answers, so a host that boots offline, or while the server is down, is not left without prevention. The cached hash is sent as `loaded_hash`, so the server answers `unchanged` when nothing moved. A file that fails its checksum is ignored and logged (`prevent: cached rules not used`). The checksum makes the cache tamper-evident, not signed: anyone who can write the state directory can already stop the agent. Tests: `internal/prevent/cache_test.go`, `internal/rulecache`.
