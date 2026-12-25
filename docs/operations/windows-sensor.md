# Windows sensor (ETW)

`agent/internal/winsensor` turns Event Tracing for Windows into Sysmon-like lines, without Sysmon and without a driver. `agent/internal/etw` is the pure-Go consumer: one real-time session per source, events decoded through TDH. Lines use Sysmon's event IDs and field names, so the SigmaHQ windows rules apply; their log types (`windows_etw_*`) keep the source visible. `worker/worker/sigma_logsource.py` maps each log type and EventID to its Sigma category.

| Log type | EventID | Sigma category | Source |
|---|---|---|---|
| `windows_etw_process` | 1 | process_creation | kernel logger (command line, user) joined with Microsoft-Windows-Kernel-Process (full image, integrity level) |
| `windows_etw_network` | 3 | network_connection | Microsoft-Windows-Kernel-Network TCP connect/accept |
| `windows_etw_dns` | 22 | dns_query | Microsoft-Windows-DNS-Client 3008 |
| `windows_etw_file` | 11 | file_event | Microsoft-Windows-Kernel-File 30 (new file) and 27 (rename, as the new name with `SourceFilename`) |
| `windows_etw_file` | 23 | file_delete | Kernel-File 26 |
| `windows_etw_file` | 1100 | none (search only) | per-process summary over the budget |
| `windows_etw_image` | 7 | image_load | Kernel-Process 5 ImageLoad in a process |
| `windows_etw_image` | 6 | driver_load | Kernel-Process 5 ImageLoad into PID 0/4 |

## File events

Measured on the Windows runner (`etw.TestFileAndImageSources`): the event header's PID is the process that acted. CreateNewFile (30) and DeletePath (26) carry the long path. RenamePath (27) carries only the new path; the old one is the Create (12) of the same `FileObject`, kept in a bounded map, whose `FileName` may be in 8.3 form (`RUNNER~1`), so its directory is expanded with `GetLongPathName`. Reads, writes and closes are not subscribed: writes carry no name, and in-place overwrites are left to the anti-ransomware work.

A Create (12) with `FILE_DELETE_ON_CLOSE` in `CreateOptions` is reported as a delete: the file goes when its last handle closes, without a DeletePath event.

`Image` and `User` come from the process-start session. A short-lived child's file or image event often arrives before its start, so a line for a process not seen yet (or seen only with a bare name) waits up to 3 s and is sent as soon as the full image path arrives, or with what is known after that. 1.5 s was measured too short on a busy CI runner.

Not reported: directories (`FILE_DIRECTORY_FILE`), paths without a drive letter (named pipes, mailslots, the network redirector), `\Windows\Prefetch\`, `\System Volume Information\`, `\$Extend\`, and the agent's own process (its journal and spill files would feed back).

Like the Linux sensor, one process ships at most 30 file lines a minute; the rest are counted into one `FileAction="summary"` line (EventID 1100, `Creates`/`Renames`/`Deletes` and a sample path) when its minute ends.

## Image and driver loads

Every DLL load would bury everything else, so a (process image, DLL) pair is reported once a day: after warm-up only loads not seen before arrive (a new tool, or a known process loading something it never did). Driver loads are reported once a day per path. ETW carries no signature or hashes. For a DLL loaded from outside `%SystemRoot%` (Temp excepted) and Program Files the agent verifies the signature itself (`WinVerifyTrust`, embedded or catalog, cached per path, size and modification time) and adds Sysmon's `Signed`, `Signature` and `SignatureStatus` (`Valid`, `Invalid`, `Untrusted`, `Unavailable`), plus `ImageSignatureStatus` for the loading program when it also runs from outside those folders and `SameDirectory="true"` when both sit in one folder. SigmaHQ image_load rules that test `Signed` therefore work for such DLLs; system DLLs carry no signature fields (they are not verified, to keep the cost off every load), and `Hashes` stays empty. Rule *Signed Program In A Download Or Temp Folder Loads An Unsigned DLL Beside It* (high) is DLL sideloading as lures deliver it. Driver classification (PID 0/4) follows the provider's documentation; the runner loaded no driver during the tests, so it is not measured.

## Process access, remote threads and registry persistence (agent 1.13)

| Log type | Sysmon lookalike | Source | Sent when |
|---|---|---|---|
| `windows_etw_access` EventID 10 (process_access) | Sysmon 10 | Microsoft-Windows-Kernel-Audit-API-Calls, OpenProcess (caller = source) | a program reads lsass's memory (`VM_READ`), or opens another process with `VM_WRITE` or `CREATE_THREAD` (what injection needs); successful opens only |
| `windows_etw_access` EventID 8 (create_remote_thread) | Sysmon 8 | Kernel-Process ThreadStart, in the process session | the creating process is not the one the thread runs in; a new process's first thread (created by its parent) is left out, as Sysmon does |
| `windows_etw_registry` EventID 12 / 13 (registry_add / _delete / _set) | Sysmon 12 / 13 | the agent watches persistence keys (`RegNotifyChangeKeyValue`) and compares their values | a value is added, changed or removed, or a subkey (a service, an IFEO entry) appears or goes |

Watched keys: HKLM and each signed-in user's Run, RunOnce, Policies\Explorer\Run (and WOW6432Node); Winlogon Shell / Userinit / Taskman; AppInit_DLLs; Image File Execution Options `Debugger` / `GlobalFlag`; SilentProcessExit `MonitorProcess`; Active Setup `StubPath`; every service's `ImagePath` and `Parameters\ServiceDll`; Session Manager `BootExecute`; user `Environment\UserInitMprLogonScript`, `Windows\Load` / `Run`. What is there when the agent starts is the baseline (no lines); new users' hives are added within 2 minutes; everything is rescanned every 10 minutes in case a notification was missed. The registry lines carry no `Image`: the agent sees the change, not the writer.

The same source, target and access (or source and target for threads) is sent once per 10 minutes. Process access and remote threads also appear in the alert's Process tree.

Rules (`rules/win_proc_access_*`, `win_remote_thread_untrusted`, `win_registry_*`, `win_proc_office_child_shell`, `win_proc_lolbin_download`): LSASS memory read by an untrusted program or LOLBin (critical), injection rights into a system process from a user folder, remote thread from outside Windows / Program Files, Run key to a script or user folder (high) and any Run key set (low), IFEO debugger / silent exit monitor, Winlogon shell, service from a user folder or script, AppInit DLLs, logon script, Office starting a shell, built-in tools downloading. SigmaHQ rules for these categories apply too once imported.

The same session also takes Kernel-Audit-API-Calls event 4 (`NtSetContextThread`, logged in the caller, no other property): it sends no line, it asks the memory checks to look at that process at once for a hardware-breakpoint AMSI/ETW bypass (see [memory scan](memory-scan.md#amsi-and-etw-bypasses-windows)).

### .NET assemblies loaded from memory

`windows_etw_dotnet` (`decoders/win_etw_dotnet_assembly.yaml`): Microsoft-Windows-DotNETRuntime, Loader keyword, event 152 *ModuleLoad*. A module whose `ModuleILPath` is a bare name with no directory is an assembly loaded from bytes (`Assembly.Load(byte[])`, execute-assembly, an in-memory loader); one line per program and assembly a day, `dotnet.assembly` is the name. Dynamic (Reflection.Emit) modules are left out. Rules: from memory in a script host, LOLBin or Office app (high), in PowerShell (medium), with the name of a well-known offensive tool such as Seatbelt, Rubeus or SharpHound (critical). Field semantics come from the provider manifest and published execute-assembly research; .NET 5+ hosts may report an empty path for such modules, which is not counted.

`etw.disabled_events`: `access` turns off process access and remote threads, `thread` only remote threads, `registry` the watcher. Not measured yet: ThreadStart volume on a busy desktop (it is filtered in the agent, not the kernel); the sensor reports drops as `windows_etw_status`.

## Shipped rules on this telemetry

Written against the Sigma categories, so they also fire on Sysmon's events (`tests/worker/test_windows_rules.py` runs each on both):

| Category | Rule | Level |
|---|---|---|
| file_event | Ransom Note Dropped | high |
| file_event | Executable Or Script Dropped In Startup Folder (`.lnk` left out) | high |
| file_event | Office Application Drops Executable Or Script | high |
| file_event | LSASS Memory Dump File Created | critical |
| file_delete | Windows Event Log File Deleted | high |
| image_load | System Binary Loads DLL From User-Writable Folder (ProgramData and Roaming left out) | medium |
| image_load | .NET Runtime Loaded Into Office Application | medium |
| driver_load | Kernel Driver Loaded From User-Writable Folder | high |
| driver_load | Known Vulnerable Driver Loaded (BYOVD) | high |
| process_creation | Shadow Copies Or Backups Deleted | critical |
| process_creation | Defender Protection Disabled Via PowerShell | high |
| process_creation | Event Log Cleared With Wevtutil | high |

## Configuration

```yaml
etw:
  mode: auto               # auto / on: runs, Sysmon installed or not; off: stops it (and with it
                           # prevention, ransomware heuristics, AMSI script scan, driver check, IOA)
  disabled_events: []      # file, image, access, thread, registry
```

## Testing

- `go test ./internal/winsensor` (any OS): mapping from recorded events, skips, budget and summary, image dedupe, driver loads.
- Native, elevated Windows (the `native-evidence` job of `.github/workflows/windows-agent.yml` runs `tests/windows/evidence-resume.ps1`): `etw.TestFileAndImageSources` logs the provider schemas; `winsensor.TestSensorReportsFilesAndImageLoads` runs the sensor and requires create, rename (with source), delete and a DLL load by `rundll32` as lines.
- `tests/worker/test_windows_etw_file.py`: decoders and Sigma categories.
- Not measured yet: CPU and line volume on a busy desktop. Kernel-File 12 (every open) is subscribed for rename sources and is the expensive part; `disabled_events: [file]` turns it off.
