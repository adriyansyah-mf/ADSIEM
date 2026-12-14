# Persistence guard

Malware that wants to survive a restart writes itself into a place the OS starts things from: a Run key, a service, a scheduled task, a cron entry, a systemd unit, a shell profile. The agent watches those places and judges every new or changed entry by what it runs. In block mode it takes a suspicious entry out again before it gets its chance to run. No kernel driver, EV certificate or Defender is needed: registry change notifications on Windows, and a look at the files every 10 seconds on both OSes.

Code: `agent/internal/persist`.

## What is watched

| OS | Mechanism (`persistence.mechanism`) | Where |
|---|---|---|
| Windows | `run_key` | `Run`, `RunOnce`, `Policies\Explorer\Run` (HKLM, WOW6432Node, every signed-in user), `Windows NT\CurrentVersion\Windows` `Load`/`Run` |
| | `winlogon` | `Winlogon` `Shell`, `Userinit`, `Taskman`, `AppSetup` (only the entries added to the list are judged) |
| | `appinit_dlls` | `AppInit_DLLs` |
| | `ifeo_debugger` | `Image File Execution Options\<program>` `Debugger` |
| | `silent_process_exit` | `SilentProcessExit\<program>` `MonitorProcess` |
| | `active_setup` | `Active Setup\Installed Components\<id>` `StubPath` |
| | `service` | `Services\<name>` `ImagePath`, `Services\<name>\Parameters` `ServiceDll` |
| | `logon_script` | `Environment` `UserInitMprLogonScript` |
| | `scheduled_task` | every task file under `System32\Tasks` |
| | `startup_folder` | the all-users and every user's Startup folder |
| Linux | `cron` | `/etc/crontab`, `/etc/anacrontab`, `/etc/cron.d`, `/etc/cron.{hourly,daily,weekly,monthly}`, `/var/spool/cron` |
| | `systemd` | `.service`, `.timer`, `.socket`, `.path` and drop-ins in `/etc`, `/run`, `/lib`, `/usr/lib` `systemd/system`, and users' `~/.config/systemd/user` |
| | `init_script` | `/etc/rc.local`, `/etc/rc.d/rc.local`, `/etc/init.d` |
| | `shell_profile` | `/etc/profile`, `/etc/profile.d`, `/etc/bash.bashrc`, `/etc/bashrc`, zsh's, `/etc/environment`, and root's and users' `.bashrc`, `.bash_profile`, `.profile`, `.zshrc`, ... |
| | `ld_preload` | `/etc/ld.so.preload` |
| | `udev` | `/etc/udev/rules.d` |
| | `autostart` | `/etc/xdg/autostart`, `~/.config/autostart` |
| | `motd` | `/etc/update-motd.d` |

Windows uses the same registry watcher as the ETW sensor (`windows_etw_registry` lines). When the ETW sensor is off (Sysmon installed, `etw.mode: off`, or `registry` in `etw.disabled_events`), a watcher of its own runs that sends no lines.

## What counts as suspicious (`persistence.reasons`)

An entry is judged by what it runs, not by who wrote it:

| Reason | Meaning |
|---|---|
| `script_host` | PowerShell, wscript, cscript, mshta |
| `shell` | `cmd /c`, `cmd /k` |
| `lolbin` | certutil, bitsadmin, curl, wmic; rundll32, regsvr32, msiexec, msbuild, ... loading from a user folder, a URL or `javascript:` |
| `encoded` | `-EncodedCommand`, `FromBase64String`, `base64 -d`, `xxd -r` |
| `remote` | a URL or a network share |
| `script_in_user_folder` | a `.vbs`, `.js`, `.hta`, `.ps1`, `.bat`, ... in a user-writable folder (`\Users\`, `\ProgramData\`, `\Windows\Temp\`, ...), or dropped in a Startup folder |
| `unsigned_in_user_folder` | a program in a user-writable folder (or a Startup folder) with no valid Authenticode signature. Signed apps that install per user (Teams, Discord, Spotify, OneDrive) are not flagged. |
| `accessibility_hijack` | a debugger set on `sethc`, `utilman`, `osk`, `narrator`, `magnify`, `displayswitch` or `atbroker` (the sticky keys backdoor) |
| `download_exec` | `curl ... \| sh`, `wget -O- ... \| bash`, `bash <(curl ...)` |
| `reverse_shell` | `/dev/tcp/`, `nc -e`, `bash -i`, `socat ... exec:`, `mkfifo`, an interpreter with sockets |
| `temp_dir` | runs a program from `/tmp`, `/var/tmp` or `/dev/shm`. Only running one counts: `find /tmp -delete` or `PIDFile=/tmp/x.pid` do not. |
| `miner` | xmrig, `stratum+tcp://`, kinsing, ... |
| `preload_outside_libdirs` | `/etc/ld.so.preload` names a library outside `/lib`, `/usr/lib`, `/usr/local/lib` |

**Which lines are judged:** in a changed Linux file, only the lines that were not there before. A scheduled task is judged when it appears, when what it runs changes, or when it is switched back on. A disabled task is not judged.

## Group policy `persistence`

| Mode | What happens |
|---|---|
| `off` | Nothing is judged. |
| `detect` (default) | A suspicious entry raises **Suspicious Persistence Entry On Endpoint** (medium, `persistence.action: detected`), once per entry. It stays in place. |
| `block` | The entry is taken out, then **Agent Took Out A Suspicious Persistence Entry** (high, `reverted`) is raised. If that fails, **Agent Could Not Take Out A Suspicious Persistence Entry** (high, `failed`, `error.message`) is raised instead. |

**How block takes an entry out:**

| Entry | Revert |
|---|---|
| Registry value, new | deleted |
| Registry value, changed (a Run value pointed elsewhere, `Userinit` extended, an `ImagePath` hijacked) | the previous value is written back |
| New service | `Start` set to 4 (disabled), and a stop is tried |
| Scheduled task | disabled (`schtasks /Change /Disable`) |
| New file (cron file, unit, Startup folder file, init script) | moved to the vault, then deleted |
| Changed file (a line added to `.bashrc`, `/etc/crontab`, a unit) | its previous content is written back (same inode, owner, mode) |
| systemd unit (system) | also `systemctl daemon-reload`. A new unit is also `systemctl stop`ped. |

What a revert removed is kept in the agent's state directory (`persistence_vault/`, `<id>.json` and `<id>.bin`). The alert's `persistence.backup` is that id.

### Undo a revert

Run the agent task **`persistence_restore`** with `{"id": "<persistence.backup>"}`. It needs the `agents:manage` permission:

```
POST /api/tasks
{"agent_id": "<agent id>", "task_type": "persistence_restore", "params": {"id": "20261214T080000-aabbccdd"}}
```

Effect by entry type:
- **Registry value:** comes back.
- **Service:** gets its previous `Start`.
- **Task:** enabled again.
- **Moved file:** written back with its mode.
- **Changed file:** gets the content the agent had replaced.

The restored entry is not reverted again. To keep a legitimate entry from being reverted next time, add an exclusion with the **Persistence** scope:
- `command_line`: a part of what it runs
- `image`: the program it starts (`persistence.target`)
- `path_prefix`: the file (Linux, Startup folder, task file)

## Limits

- **Only changes:** what is there when the agent starts is the baseline and is never judged or reverted. A change made while the agent was stopped becomes part of the next baseline. To review existing persistence, run the live response `persistence` collector or the hygiene scan.
- **What already runs keeps running:** taking a Run key or a cron entry out stops the next start. A program already running, or one a unit started that `systemctl stop` could not stop, keeps running. Kill or quarantine it (the alert's `process.command_line` names it).
- **Files are polled:** a file is looked at every 10 seconds. A cron entry written right before the minute turns may run once.
- **Symlinks:** they are not followed (a unit linked from elsewhere). Neither are files over 256 KB, nor WMI event subscriptions, COM hijacks or browser extensions. The detection rules (`rules/win_*persistence*`, `rules/linux_persistence_*`) still see most of these through the sensors.
- **The `.lnk` files in the Startup folder:** not judged (installers put shortcuts there).
- **Windows signatures:** only an embedded Authenticode signature counts. A catalog-signed program in a user folder counts as unsigned.

## Rolling it out

1. **A week in `detect`:** review **Suspicious Persistence Entry On Endpoint**. Expect admin scripts started with PowerShell from a Run key or task, vendor updaters run through `cmd /c`, and cron jobs piping `curl` into `sh` (installers of monitoring agents).
2. **Each one:** exclude it with the Persistence scope, or fix it, for example a task that starts a `.ps1` from `C:\Program Files\` rather than `C:\ProgramData\`.
3. **Switch the group to `block`.**

Tests: `agent/internal/persist` (assessment, guard modes, file watcher revert and restore; on Windows: a real Run value reverted and restored, signature check), `agent/internal/winsensor` `TestRegSetsNewAndChangedValues`, `TestRegistryOnSetQuiet`, `tests/worker/test_persistence_guard.py`, `tests/server-api/test_agent_policy.int.py`.
