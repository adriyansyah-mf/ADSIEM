# Process memory scanning

Roadmap item 3.5. `agent/internal/memscan` reads process memory on Linux (`/proc/<pid>/maps` + `/proc/<pid>/mem`) and Windows (`VirtualQueryEx` + `ReadProcessMemory`).

## YARA over memory (on demand)

- **YARA page → Run Scan → Target: Process memory**, with a PID (0 is every process). This creates a `memory_scan` task (`POST /api/yara-rules/scan-memory`) carrying the enabled rules.
- **Live response**: the artifacts `Linux.Memory.Yara` / `Windows.Memory.Yara` (plugin `memyara`, parameters `Pid`, `AnonOnly`).

Every readable region is scanned on its own, so `filesize` is the region size and the `pe`/`elf` modules see a mapped image when a region starts one. Regions larger than 16 MiB (heaps, arenas) are read in 16 MiB chunks that overlap by 64 KiB. At most 1 GiB is read per process. Match addresses are virtual (`$a@0x7f…`). `AnonOnly` skips libraries and mapped files. A scan of every process skips the agent, which holds the rules in memory itself. Processes the agent cannot open (Windows protected processes, or a process that exits mid-scan) are counted as skipped.

## YARA over new risky processes (automatic)

Most family rules (stealers, loaders, RATs, C2 implants) match the unpacked payload, which only exists in memory. A process that starts from a script host or LOLBin (PowerShell, wscript, cscript, mshta, rundll32, regsvr32, MSBuild, InstallUtil, RegAsm/RegSvcs, WMIC, msiexec), an Office application, or a user-writable folder (Downloads, Temp, Desktop, `C:\Users\Public`, `Windows\Temp`, `/tmp`, `/var/tmp`, `/dev/shm`, a memfd or deleted file) has its **private** memory scanned with the on-access YARA rules 20 seconds and 2 minutes after it starts (`agent/internal/memscan/watch.go`). At most 30 new processes a minute are taken (a build that spawns hundreds is sampled), one scan runs at a time, 256 MB per process. A match is a `memory_yara` line (`decoders/memory_yara_match.yaml`: rule, severity, address, region protection, `memory.pass`); rules *YARA Rule Matched In A New Process's Memory* (critical, for high/critical rules) and the low/medium one. `memory_sweep.disabled: true` turns it off.

## Writable and executable memory

Memory that is writable **and** executable and not backed by a file is where shellcode, reflective DLLs and unpacked payloads live:

- Linux: anonymous, heap or stack mappings with `rwx`; also `memfd:` and deleted-file mappings.
- Windows: `MEM_PRIVATE` with `PAGE_EXECUTE_READWRITE` or `PAGE_EXECUTE_WRITECOPY`.

The agent sweeps every process every 5 minutes and reports each such region once while it exists, as a `process_memory_rwx` line (`decoders/process_memory_rwx.yaml`). The rule *Writable And Executable Memory In Process* (medium) leaves out JIT runtimes (JVM, node, browsers, Electron, .NET, Teams, Slack). For a region it flags, run `*.Memory.Yara` on that PID. `Linux.Memory.RWX` / `Windows.Memory.RWX` list the regions on demand.

```yaml
memory_sweep:
  disabled: false
  interval_minutes: 5
```

## Injected code that is never writable and executable at once

Loaders now write a payload into read-write memory and then make it read-execute, so the check above never sees it. The same sweep looks for two traces it leaves (`agent/internal/memscan/inject*.go`), reported as `evasion_detection` lines:

- **Program image in private memory** (`injected_pe`, `injected_elf`): a PE or ELF header at the start of private memory that is executable or directly followed by private executable memory (headers read-only, code read-execute), as a reflectively loaded DLL or a manually mapped payload leaves it. Linux: nameless anonymous memory and `memfd:` files only; a library deleted on disk after it was loaded (a package upgrade) keeps its path and is not reported. Rule *Program Image In Private Memory* (high).
- **Thread started in private executable memory** (`unbacked_thread`, Windows): the thread's start address (`NtQueryInformationThread`, Win32 start address) lies in private executable memory: shellcode started with `CreateRemoteThread`, an injected payload's thread. Rule *Thread Started In Private Executable Memory* (high).

Each finding is reported once while it exists. On a Windows 11 workstation (374 processes the test user could open) and a WSL Ubuntu host (39 processes, as root) the checks reported nothing; before the deleted-library exception, the Linux host reported 53 mappings of upgraded `libc`/`libm`. `MEMSCAN_SURVEY=1 go test -run Survey ./internal/memscan` repeats that survey on any host.

## Hidden processes (Linux)

A rootkit hides a process by dropping its pid from `/proc`'s directory listing: an `LD_PRELOAD` library hooking `readdir` (installed through `/etc/ld.so.preload`) or a kernel module hooking `getdents` (Diamorphine, Reptile). The process still answers `kill(pid, 0)`. Every 15 minutes (with the memory sweep, same `memory_sweep.disabled` switch) the agent probes every pid up to the last one handed out (`ns_last_pid`, plus 4096) and reports a pid that is alive but missing from two listings in a row and is not a thread of a listed process (`agent/internal/rootkit`): `evasion_detection`, `hidden_process`, rule *Process Hidden From The Process List* (critical). Name and executable come from `/proc/<pid>/comm` and `exe` when the rootkit leaves those readable. A WSL Ubuntu host reported nothing. A kernel rootkit that also hooks `kill` is not found this way.

## AMSI and ETW bypasses (Windows)

The script scanner reads what AMSI sees, and much of the Windows telemetry is user-mode ETW. Both can be switched off from inside a process without stopping anything, so the agent checks for the two ways it is done (`agent/internal/memscan/tamper*.go`):

- **Patch**: the first bytes of `AmsiScanBuffer`, `AmsiOpenSession`, `AmsiScanString`, `EtwEventWrite`, `EtwEventWriteFull` or `NtTraceEvent` overwritten so the function returns at once (`mov eax, 0x80070057; ret`, `xor eax, eax; ret`, `ret`): `amsi_patch` / `etw_patch`, `evasion.shape: early_return`. A few bytes changed inside an otherwise identical function (a check flipped): `evasion.shape: modified`.
- **Hardware breakpoint** (the "patchless" bypass): a thread's debug register (Dr0-Dr3, enabled in Dr7) on one of those functions, which an exception handler then skips: `hw_breakpoint`.

The reference is the agent's own copy of `amsi.dll` / `ntdll.dll` (same boot, same build). A jump written at the start of a function, which is how other security products hook, is not reported, and neither is a different build of the DLL (many bytes differ: updated on disk after the process started).

Every 64-bit process is checked for patches every minute; the debug registers of script hosts and Office applications (PowerShell, wscript, cscript, mshta, rundll32, regsvr32, MSBuild, InstallUtil, Word, Excel...) too. When the ETW sensor sees any process call `NtSetContextThread` (Kernel-Audit-API-Calls event 4, which a breakpoint bypass needs), that process is checked at once (`evasion.trigger: set_thread_context`). 32-bit (WOW64) processes are not covered. Lines: `evasion_detection` (`decoders/evasion_detection.yaml`); rules *AMSI Function Patched In Process* and *User-Mode ETW Function Patched In Process* (high), *... Modified In Process* (medium), *Hardware Breakpoint On AMSI Or ETW Function* (high). `memory_sweep.disabled: true` turns these checks off too.

## Testing

`memscan_test.go` reads the test's own memory: a YARA marker on the heap is found at a virtual address, a `PAGE_EXECUTE_READWRITE` / `PROT_EXEC` allocation is flagged, and limits are applied. It runs on Linux and on the Windows runner (`windows-agent.yml`, step *Process memory scan*). `TestScanOtherProcess` (root, CI under sudo) scans a separate process that holds a marker on its heap and in an RWX mapping, and checks that the sweep reports it.
