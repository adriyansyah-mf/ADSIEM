# Indicators of attack (IOA): behaviour chains

The agent's IOA engine (`agent/internal/ioa`, agent 1.23.0+) follows process
trees for ordered chains of behaviour and reports a chain once every step was
seen. It reads the telemetry the sensors already produce (Windows ETW, Linux
eBPF), so it needs no driver and runs the same on both OSes.

A match raises an alert (`ioa_detection` → `rules/ioa_*.yaml`). In **block**
mode (group policy `ioa: block`) a **high or critical** chain is also stopped
right after its last step is seen:

- the process that did the last step and every process the engine knows
  under it, children first;
- the chain's first process too when it is a shell, script host, LOLBin,
  downloader or a program from a user folder;
- never an Office app, a web server, `explorer.exe`, a system process
  (`svchost`, `lsass`, `csrss`, `winlogon`, `systemd`, `init`, `sshd`...) or the
  agent itself;
- a program from a user folder (Temp, Downloads, AppData, ProgramData,
  `/tmp`, `/dev/shm`) that did the last step is quarantined.

The line then says `ioa.action: blocked` with `ioa.stopped_pids`,
`ioa.quarantined` and `error.message` for what could not be done. Medium
chains (encoded PowerShell, a project on an odd port, injection from a user
folder) are reported only, in block mode too.

## Rules

| ID | Chain | OS | Level |
|---|---|---|---|
| `ioa_office_child_internet` | Office app → script host / LOLBin → public connection from that child's tree | Windows | high |
| `ioa_office_drop_exec` | Office app writes an executable or script → that file is started (by anyone) | Windows | high |
| `ioa_script_host_download_exec` | wscript/cscript/mshta on a user-folder or URL script → internet → starts a program | Windows | high |
| `ioa_powershell_download_child` | encoded / hidden / download-cradle PowerShell → internet → starts or writes a program | Windows | medium |
| `ioa_lsass_access_from_shell` | program started from a shell, script host or user folder → opens LSASS with VM_READ | Windows | critical |
| `ioa_userdir_exe_injection` | program from a user folder → remote thread / write+thread access into another program | Windows | medium |
| `ioa_download_then_exec` | certutil, bitsadmin, curl, wget, … → writes into a temp / user folder → that file runs | both | high |
| `ioa_webserver_shell` | web server → shell → recon tool, public connection or dropped program | both | high |
| `ioa_reverse_shell` | shell / interpreter with socket arguments (`/dev/tcp`, `nc -e`, `pty.spawn`, `TCPClient`) → connects out | both | critical |
| `ioa_tmp_exec_injection` | program from /tmp, /dev/shm, /var/tmp → ptrace or writes another process's memory | Linux | high |
| `ioa_tmp_exec_root` | non-root user runs a program from a temp folder → it sets its uid/gid to 0 | Linux | high |
| `ioa_dev_project_dropper` | node / npm / python / bun / deno runs a project → writes a script or program into a hidden home folder (`~/.n2/`) or temp → it runs (as a program or the interpreter's argument) | both | high |
| `ioa_dev_odd_port` | project interpreter → public address on a port projects rarely use (not web, git, DNS, common databases) | both | medium |
| `ioa_dev_credential_read` | project interpreter or user-folder program → opens a credential store it does not own | both | high |
| `ioa_reader_child` | PDF reader (Acrobat, Foxit, SumatraPDF) → its own child is a script host / LOLBin | Windows | high |
| `ioa_office_child_launcher` | Office app → its own child is mshta, wscript, regsvr32, rundll32, certutil, msbuild, … (not cmd, PowerShell, msiexec: other chains judge those) | Windows | high |
| `ioa_office_writes_program` | Office app writes an executable or script into a user-writable folder | Windows | medium |
| `ioa_office_injection` | Office app → write+thread access or a remote thread into another program | Windows | high |
| `ioa_wmi_child` | WmiPrvSE.exe → its own child is a shell / LOLBin (wmiexec, Impacket) | Windows | medium |
| `ioa_psexec_child` | PSEXESVC / PAExec / RemCom / CSExec → starts a program | Windows | medium |
| `ioa_copied_system_tool` | a program named like a Windows tool runs from a user folder → starts a program, connects out or writes a program | Windows | high |
| `ioa_webserver_writes_script` | web server → writes .aspx / .php / .jsp / … outside update and cache folders | both | medium |

Each rule has a time window from its first step (2–30 minutes). One alert per
rule and program pair every 15 minutes per agent. The alert's `ioa.chain`
lists each step with the process, pid and what it did.

## ASR coverage

Microsoft Defender's attack surface reduction (ASR) rules and what covers each one in ADSIEM without Defender:

| ASR rule | ADSIEM |
|---|---|
| Block abuse of exploited vulnerable signed drivers | [vulnerable drivers](vulnerable-drivers.md) (`block`) |
| Block Adobe Reader from creating child processes | `ioa_reader_child` |
| Block all Office applications from creating child processes | `ioa_office_child_launcher`, `ioa_office_child_internet` |
| Block credential stealing from LSASS | [credential protection](credential-protection.md) (LSA protection), `ioa_lsass_access_from_shell` |
| Block executable content from email client and webmail | `ioa_office_writes_program` and `ioa_office_drop_exec` (Outlook is an Office app); attachments are scanned on access |
| Block executable files unless they meet a prevalence, age, or trusted list criterion | static ML's [fleet prevalence](static-ml.md#the-fleets-say-first-sight): unsigned, malicious, run nowhere else → quarantined in `ml_action: block` |
| Block execution of potentially obfuscated scripts | script scanning's obfuscation heuristic (reported, medium) |
| Block JavaScript or VBScript from launching downloaded executable content | `ioa_script_host_download_exec` |
| Block Office applications from creating executable content | `ioa_office_writes_program` |
| Block Office applications from injecting code into other processes | `ioa_office_injection` |
| Block Office communication application from creating child processes | `ioa_office_child_launcher` (Outlook included) |
| Block persistence through WMI event subscription | rule **WMI Permanent Event Subscription Registered** (WMI-Activity 5861, collected by default) |
| Block process creations originating from PSExec and WMI commands | `ioa_wmi_child`, `ioa_psexec_child` |
| Block rebooting machine in Safe Mode | rule **Boot Into Safe Mode Was Set** (bcdedit safeboot) |
| Block untrusted and unsigned processes that run from USB | not covered by a program check: USB storage control (`usb_storage`, [device control](device-control.md)) blocks or write-protects the device instead |
| Block use of copied or impersonated system tools | `ioa_copied_system_tool` |
| Block Webshell creation for Servers | `ioa_webserver_writes_script`, `ioa_webserver_shell` |
| Block Win32 API calls from Office macros | YARA `ADSIEM_VBA_Win32_Shellcode_Loader` on macro source (documents are unpacked), and through the [AMSI provider](amsi-provider.md) before it runs |
| Use advanced protection against ransomware | RansomGuard and rollback |

The difference that remains: ASR rules refuse before the action, and Windows enforces them in the kernel. An IOA chain sees the action after it happened. In `ioa: block` mode it stops the chain's processes, for high and critical chains only. The medium chains (`ioa_wmi_child`, `ioa_psexec_child`, `ioa_office_writes_program`, `ioa_webserver_writes_script`) report only, because administrators and content management systems do the same things.

## Developer compromise (fake job interviews)

North Korean groups (TraderTraitor / Lazarus: the Bybit and the October 2026
Binance thefts) get in through a developer: a fake recruiter has them run a
"coding test" project, whose code drops a hidden stage, steals browser,
wallet, SSH and cloud credentials and calls home. The three `ioa_dev_*`
rules follow that chain, fed by a sensor of its own:

**Credential store access** (`agent/internal/credwatch`, log type
`credential_access`): a program opening a credential store it does not own.

| Store | What |
|---|---|
| `browser_passwords`, `browser_cookies`, `browser_master_key` | Chromium (Chrome, Edge, Brave, Vivaldi, Opera) Login Data / Web Data, Cookies, Local State; Firefox logins.json, key4.db, cookies.sqlite |
| `wallet_extension`, `wallet_file` | MetaMask, Phantom, Coinbase, Binance, Trust, OKX, Rabby, Keplr, Ronin… extension storage; Exodus, Electrum, Ethereum keystore, Solana id.json, Bitcoin wallets |
| `ssh_key`, `cloud_credentials`, `token_file`, `gpg_key` | `~/.ssh/id_*`, AWS/Azure/gcloud/kubeconfig/Docker, .git-credentials / .npmrc / .netrc / .pypirc, GPG private keys |

The owner (the browser for its profile, ssh/git for keys, the cloud CLI)
and indexers, backup and antivirus are never reported; one line per process
and store every 10 minutes. Windows reads the Kernel-File opens the ETW
sensor already receives; Linux puts fanotify marks on the stores of every
login user (rescanned every 10 minutes; `linux_sensor.disabled_events:
[credential]` turns it off). Alerts: browser/wallet stores at medium,
keys/tokens at low (`rules/credential_store_*.yaml`).

To check an endpoint end to end, run `tests/simulations/dev_compromise_sim.sh`
there as a normal user: it reproduces the chain harmlessly (a node project
writes `~/.adsiem-sim/stage.py`, runs it with python, the stage opens one
byte of an SSH key or browser file and connects to portquiz.net:1224). Expect
`IOA:` alerts for the three `ioa_dev_*` rules within a minute.

### Project scan: before the lure runs

The chains above fire once the payload runs. The project scan
(`agent/internal/projscan`, log type `project_scan`, agent 1.25.0+) looks at
the project when it arrives, so the developer can be warned before they run
anything.

**Trigger:**
- Linux: the exec sensor sees `git clone` (the target directory comes from
  the argument or the process's working directory), `gh repo clone`,
  `npm|yarn|pnpm|bun install|ci`, and `pip install -r|-e|.`.
- Windows: the ETW file sensor sees git creating a repository's `.git\HEAD`,
  or npm writing `node_modules\.package-lock.json`. A Windows process start
  carries no working directory. Hosts with `etw.mode: off` aren't covered.

A clone is scanned once its checked-out files stop changing (three polls,
two seconds apart). A clone whose directory never appears is dropped after
30 seconds, and one that never checks out a file (`git init`, a failed
clone) after a minute. An install is scanned only when its directory is a
project (`package.json`, `requirements.txt`, `setup.py` or
`pyproject.toml`). Global installs (`-g`) and installs inside
`node_modules` are ignored. The same directory is scanned at most once
every 10 minutes, and each scan is capped at 10 minutes.

On Windows the npm trigger is npm's own `node_modules\.package-lock.json`,
which may be written after the lifecycle scripts ran. There the scan still
alerts and warns, but may come after the install script instead of before
it. The clone trigger has no such delay.

**Scan:** every file goes through the agent's file scanner (YARA, known
malware, archives; hits alert as `yara_match`), and these checks look for
the lures' shapes:

| Check | Flags | Severity |
|---|---|---|
| `npm_lifecycle` | `preinstall`/`install`/`postinstall`/`prepare` scripts that download (`curl`, `wget`, `iwr`, URLs) or decode and run (`base64`, `eval`, `\| sh`, PowerShell) | high |
| | ... that run inline code (`node -e`), or start a hidden or out-of-project file (`node .vscode/x.js`) | medium |
| `vscode_autorun` | a `.vscode/tasks.json` task with `runOptions.runOn: folderOpen` that downloads or runs code, or hides its output | high |
| | ... any other auto-run task | medium |
| `js_loader` | JS that is obfuscated (`_0x` names, `eval(atob(...))`) and runs programs or uses the network, or that runs programs, uses the network and reads credentials or wallets (BeaverTail / InvisibleFerret) | high |
| | ... obfuscated only | medium |
| `python_setup` | `setup.py` running decoded code, or a custom install command doing network or process work | high |

`.git`, `node_modules`, virtualenvs and caches aren't walked.
- The checks read every file they know, wherever it sits, so filler files
  can't hide the lure.
- Only the first 5000 files go to the YARA scan.
- A `package.json`, `tasks.json` or `setup.py` padded past 2 MiB is reported
  (`oversized_manifest`, medium) rather than skipped.
- Files with a byte order mark, and `tasks.json` with comments or trailing
  commas, are read the way npm and VS Code read them.

**Result:**
- One summary line per scan (`verdict=clean|suspicious`).
- A high one shows the user a desktop pop-up: "A project you just
  downloaded looks malicious ... Do not install or run it" (group policy
  *notify user*). Medium findings stay with the analysts.
- Control characters in file names are blanked, so a crafted name can't
  write its own lines into the pop-up.
- One line per finding, which alerts as *Malicious-Looking Project
  Downloaded* (high/medium) through `rules/project_scan_*.yaml`.
- Nothing is blocked: on a developer's machine a false alarm that stops
  their work costs more than an alert.
- `project_scan: {disabled: true}` in the agent config turns it off. YARA
  exclusions in the group policy also exclude project directories.

To check an endpoint, run `tests/simulations/project_scan_sim.sh` there. It
clones a harmless lure (commands point at `example.invalid`) and expects the
pop-up and both alerts within a minute.

## Turning it off, excluding programs

Policies → group → **Behaviour chains (IOA)**: Detect (default), Block or Off.

False positives (deployment tools, admin scripts, a web app that legitimately
shells out): add an exclusion with the **Behaviour (IOA)** scope. It is
checked against both the process that started the chain and the one that
completed it: program (image), path prefix or command-line substring.

## Rollout

1. Deploy agent 1.23.0+; IOA runs in detect mode by default.
2. Watch `IOA:` alerts for one to two weeks. Note which programs trigger
   which rules on legitimate activity and exclude them per group.
3. When the high and critical rules show no legitimate hits in a group (or
   their false positives are excluded), switch that group to Block.

## Limits

- Windows has no pre-execution veto without a kernel driver: block mode stops
  the chain right after the step is seen (ETW latency: milliseconds to a
  second), not before. What the last step did (a connection, a file read)
  has happened.
- Linux network lines name the process by pid only; a connection from a
  forked child that never exec'd is not tied to its tree.
- Linux exec paths are what was passed to execve; a relative path (`./x`) is
  matched against the dropped file by its tail.
