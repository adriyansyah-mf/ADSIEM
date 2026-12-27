# Credential protection

Most intrusions on Windows end with a credential dumper reading LSASS: Mimikatz, a `MiniDumpWriteDump` of `lsass.exe`, a malicious security package. Windows has its own defences against that, but they are off on most hosts:

- **LSA protection**: LSASS runs as a protected process, so a program without a Microsoft signature cannot open its memory or load a plug-in into it.
- **Credential Guard**: NTLM hashes and Kerberos tickets live in `LsaIso.exe`, inside virtualization-based security (VBS), out of reach even of SYSTEM.
- **WDigest off**: LSASS keeps no cleartext password. Attackers turn it back on (`UseLogonCredential=1`) and wait for the next logon.

Group policy `credential_protection` turns them on and puts back what it changed when it is turned off. It needs no kernel driver, EV certificate or Defender: these are registry settings the OS reads at start.

Code: `agent/internal/credguard`. Windows only (on Linux, `ptrace_scope` is part of [exploit protection](exploit-protection.md)).

## Settings

| Mode | What the agent does |
|---|---|
| `off` (default) | Nothing; what the agent set is put back |
| `audit` | Reports weak settings once (WDigest on; LSA protection or Credential Guard off where the host could run them). Turns on LSASS audit mode (`AuditLevel=8` under `Image File Execution Options\LSASS.exe`), so CodeIntegrity 3065/3066 name every plug-in and driver LSA protection would refuse. |
| `enforce` | Sets the values below. A value someone turns back while in enforce is set again and reported. |

| Setting | Registry value (HKLM) | Set when |
|---|---|---|
| `lsa_protection` | `SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL = 2` | build 22621 (Windows 11 22H2) or later. 2 is "on without the UEFI lock", so off can take it back. On older builds the agent reports `unsupported`: set 1 by group policy if you accept the UEFI lock. |
| `credential_guard` | `SYSTEM\CurrentControlSet\Control\Lsa\LsaCfgFlags = 2` | VBS already runs (the `Secure System` process exists). The agent never turns VBS itself on. Credential Guard runs only on Enterprise and Education editions. |
| `wdigest` | `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential = 0` | always |

**Restart:** LSA protection, Credential Guard and LSASS audit mode take effect after the next restart. The `action=state` line (`credential_protection.lsa_protection_running`, `.credential_guard_running`, `.vbs_running`) shows what actually runs. The agent reads it every ten minutes from the processes, and sends it again when it changes.

**Values it leaves alone:** a value already at least as strong, such as an administrator's `RunAsPPL=1` (UEFI-locked), is not touched and never put back.

**Putting back:** leaving a mode restores only what the agent changed, and only while the value still holds what the agent wrote. If someone weakened a setting that was strong before the agent came, off does not bring back their value.

## Before enforcing

LSA protection refuses plug-ins without a Microsoft signature: some smart card middleware, password filters, single sign-on and password-sync agents. Run `audit` for a while and look for **LSA Protection Would Refuse A Plug-in (Audit)** alerts. Each one names a DLL that needs a signed update from its vendor before you enforce.

## Alerts

| Alert | Level | When |
|---|---|---|
| **Credential Protection Setting Was Weakened** | high | In enforce, a setting was turned back (`credential_protection.setting`, `.previous`) and the agent set it again |
| **WDigest Cleartext Password Caching Is On** | medium | Audit found `UseLogonCredential` set |
| **LSA Protection Would Refuse A Plug-in (Audit)** | low | CodeIntegrity 3065/3066 |
| **LSA Protection Refused A Plug-in** | medium | CodeIntegrity 3033/3063 for `lsass.exe` |
| **Agent Could Not Apply Credential Protection** | low | A setting could not be read or written (`error.message`); retried every ten minutes |

The CodeIntegrity events arrive through the `Microsoft-Windows-CodeIntegrity/Operational` channel the Windows agent already reads (log type `windows_codeintegrity`). The agent's own lines are log type `credential_protection`.

## Limits

- LSA protection stops user-mode dumpers. A kernel driver can still remove the protection; [vulnerable drivers](vulnerable-drivers.md) blocks the known ones.
- Credential Guard does not protect cleartext passwords typed into a fake prompt, or tickets after they leave LsaIso.
- The IOA rule for LSASS reads (`internal/ioa`) and `credwatch` still report attempts, whether or not they succeed.
- Uninstalling the agent (MSI, `uninstall.ps1`, deb or rpm) restores the values it found, as `off` does. LSA protection and Credential Guard changes take effect at the next restart.
