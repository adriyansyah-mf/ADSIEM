# AMSI provider

Windows hands every PowerShell, VBScript and JScript block, Office VBA macro and in-memory .NET assembly (`Assembly.Load`) to the registered AMSI providers **before it runs**, already deobfuscated. A provider that answers "malware" stops it: PowerShell fails with *"This script contains malicious content and has been blocked by your antivirus software"*.

Group policy `amsi_provider` makes the agent one of those providers. It needs no kernel driver, EV certificate or Defender: an AMSI provider is an in-process COM DLL.

Code: `agent/internal/amsi` (Go: pipe server, registration, policy) and `agent/internal/amsi/provider/siem_amsi.c` (the DLL). Verdicts come from the script scanner (`internal/scriptscan`, `Judge`).

## Settings

| Setting | Meaning |
|---|---|
| `amsi_provider: off` (default) | Not registered. Scripts are still scanned through the AMSI ETW provider, but after they ran; `script_scan: block` then stops the process. |
| `amsi_provider: on` | The DLL is registered; scripts are judged before they run. |

What happens to a match depends on `script_scan`:

| `script_scan` | High or critical YARA match | Medium or low match |
|---|---|---|
| `block` | refused: the script never runs (`action=blocked`) | runs, reported |
| `detect` | runs, reported (`action=detected`) | runs, reported |
| `off` | nothing is judged | |

**Why `off` by default:** the DLL is loaded into every process that uses AMSI. Turn it on per group.

## How it works

1. The agent carries the DLL inside its executable (built with `-tags amsidll`). With the policy on, it writes `siem_amsi-<hash>.dll` next to `siem-agent.exe`, a folder only administrators can write. It registers the COM class `{7D3A5E2C-4B19-4C8E-9F6A-1E2D3C4B5A69}` and `HKLM\SOFTWARE\Microsoft\AMSI\Providers\{...}`. An update writes a new file name, so a DLL still loaded by running processes is never overwritten. Old versions are deleted when free, or at the next restart.
2. In each process, the DLL sends the content (up to 4 MB), the AMSI app name and content name to `\\.\pipe\siem-agent-amsi`. It waits up to **2 seconds** for the answer.
3. The agent scans the content with the YARA rules (the same rules as script scanning). It caches the result per content hash, because PowerShell asks again for the same block, and answers. Each content is reported once, and the AMSI ETW copy of the same script is not reported again.

**Fail open:** no agent, a stopped service, a full pipe, a timeout or any error means "not detected". A script is never refused because the agent is unavailable.

**The pipe:**
- It is created first by the agent (`FILE_FLAG_FIRST_PIPE_INSTANCE`) and rejects remote clients.
- Users may connect, but nobody except SYSTEM, Administrators and the agent may create another instance. Another process therefore cannot take the pipe over while the agent runs.
- If another process already holds the name, the agent reports it (**Agent Could Not Run Its AMSI Provider**), removes the provider registration, and retries every 5 minutes. The registration comes back on the first check that finds the new pipe server still running.
- The DLL connects at identification level only, and sends nothing to a pipe whose owner is not SYSTEM, Administrators or the user of the scanning process itself (that user can already patch AMSI in their own process). A standard user who takes the name during an agent restart therefore receives no other user's scripts and cannot refuse them.

**Tamper:** every 5 minutes the agent checks the registration. If it was deleted, or the class points at another DLL, the agent puts it back and raises **Agent AMSI Provider Registration Was Removed** (high, T1562.001).

**Uninstall:** the MSI's cleanup action and `uninstall.ps1` remove the registration.

## Testing it

On a host in a group with `amsi_provider: on` and `script_scan: block`, run in PowerShell:

```powershell
Write-Output 'SIEM-AMSI-TEST-6f1d2c7e-3b8a-4f5e-9c0d-1a2b3c4d5e6f'
```

It must fail with "malicious content", and the alert **Malicious Script Blocked Before It Ran** (rule `siem/amsi_test`) appears. The marker is harmless, like EICAR.

## Alerts

| Alert | Level | When |
|---|---|---|
| **Malicious Script Blocked Before It Ran** | high | `script.action: blocked` |
| **Malicious Script Content** (existing script scan rule) | critical | a high or critical match in detect mode |
| **Agent AMSI Provider Registration Was Removed** | high | registration put back |
| **Agent Could Not Run Its AMSI Provider** | medium | pipe name taken, registry error, or a build without the DLL |

## Limits

- AMSI only sees what hosts send it. A process that patches `AmsiScanBuffer` in its own memory blinds every provider. The agent's memory tamper sweep (`internal/memscan`) reports such patches.
- Content over 4 MB is judged on its first 4 MB.
- Processes that only load Microsoft-signed DLLs (protected processes) do not load an unsigned provider. Sign the release (`WINDOWS_SIGNING_CERT`).

## Building

`agent/internal/amsi/provider/build.sh` (MinGW-w64; the release installs `gcc-mingw-w64-x86-64`) or `build.bat` (MSVC). `packaging/build-windows.sh` and `build-msi.ps1` build and sign it before `go build -tags amsidll`. A build without the tag carries no DLL, and the policy then reports `unavailable`.

## Tests

- `internal/amsi`: protocol, guard, registration (scratch HKCU keys), and the real DLL loaded in-process through `DllGetClassObject` with a fake `IAmsiStream`. These cover verdicts, the read path, `DisplayName`, refused pipe takeover, fail open with no agent and after 2 s with a slow one. Both MSVC and MinGW builds pass.
- `TestAMSIProviderEndToEnd` (`AMSI_E2E=1`, windows-agent workflow): registered in HKLM, a real `powershell.exe` refuses the marker and runs it again once the provider is removed.
- `internal/scriptscan` `TestJudgeBlocksBeforeTheScriptRuns`.
- `tests/worker/test_amsi_provider.py`.
