# Vulnerable drivers (BYOVD)

Ransomware and "EDR killers" load a legitimately signed driver with a known flaw (MSI Afterburner `RTCore64.sys`, Dell `dbutil_2_3.sys`, Gigabyte `gdrv.sys`, ...) to reach the kernel. From there they kill security products, the agent included. Windows agents check every loaded driver against a list of these drivers and can take them out of service. Linux agents do the same for loaded kernel modules. No kernel driver, EV certificate or Defender is needed.

## Where the list comes from

The worker downloads [LOLDrivers](https://www.loldrivers.io/) (`https://www.loldrivers.io/api/drivers.json`) once a day into the known-malware hashes with source `loldrivers`:

- Only verified entries are taken, in the categories *vulnerable driver* and *malicious*. That was about 2,200 SHA-256 hashes in December 2026.
- The label reads `LOLDrivers vulnerable: <file>` or `LOLDrivers malicious: <file>`.
- A hash LOLDrivers drops expires after 14 days.

Setting `loldrivers_feed_enabled` (default `true`) controls the download, which needs no key. The status is in Redis (`siem:loldrivers_feed:state`). A failed download is retried after an hour.

The hashes are part of the known-malware set ([malware hashes](malware-hashes.md)), with two consequences:

- **The global action:** `malware_hash_action: off` (or a group's `malware_action: off`) sends agents no set, so it also turns this check off.
- **Files on disk:** a driver file written in a watched directory (downloads, temp) is also handled like any known-malware file: reported, or quarantined in block mode.
- **Not malware:** marking a hash *not malware* on the Malware hashes page stops agents checking it. Use this for a vulnerable driver a host really needs.

## What the agent does

Group policy **Vulnerable drivers** (`vulnerable_drivers`) applies to Windows drivers and Linux kernel modules. The Windows rows below are the full story there; the Linux part follows the table.

| Mode | What happens |
|---|---|
| `off` | Nothing is checked. |
| `detect` (default) | Every driver load the ETW sensor sees is hashed and looked up. So are the drivers already running when the agent starts, the policy changes or the set changes (at most every 10 minutes). A match raises **Known Malware On Endpoint** (critical) with `malware.trigger: driver_load`. |
| `block` | Everything `detect` does. On a match, the driver's service is also set to disabled (`Start=4`) and a stop is tried, and the file is quarantined, both restorable. This raises **Known Malware Stopped On Endpoint** (high), with `service.name` and action `quarantined`, or `disabled` when only the service could be disabled. The agent also turns on Windows' own **Microsoft Vulnerable Driver Blocklist**, which refuses the drivers Microsoft lists before they load, from the next restart. |

**Limits:**
- **Drivers already in memory:** unloading a driver is not safe from user mode, so a loaded one stays in memory until the host restarts. Disabling and quarantining stop it from loading again, and the stop works for drivers that allow it. A driver that is already loaded has done its damage if it was used. Isolate the host and investigate.
- **Boot-start drivers** (`Start=0`): these are reported, never disabled or quarantined, because the host might not boot without them. The line carries `error="boot-start driver: ..."`.
- **Exclusions:** the group's exclusions with the malware scope apply (path or SHA-256).
- **Sysmon:** when the ETW sensor is off because Sysmon is installed, new loads are not checked as they happen. The sweeps still run.
## Linux kernel modules

The same policy and the same hash set apply. The agent reads the modules loaded now from `/proc/modules` and finds each module's `.ko` file under `/lib/modules/<running kernel>`. A module's hash is taken from that file (`.ko`, `.ko.xz`, `.ko.zst`, `.ko.gz`).

| Mode | What happens |
|---|---|
| `off` | Nothing is checked. |
| `detect` | Every loaded module is hashed at start, on each policy or set change, and on each sweep. A match raises **Known Malware On Endpoint** (critical) with `malware.trigger: driver_load`. |
| `block` | Everything `detect` does. On a match the module gets a blacklist in `/etc/modprobe.d/90-siem-vulnerable-drivers.conf` (`blacklist <name>` and `install <name> /bin/false`), so it cannot load again, and `rmmod` is tried. This raises **Known Malware Stopped On Endpoint** (high) with action `disabled`. |

**Limits:**
- **A matching hash is needed.** The check compares a module's file hash with the set. Linux builds of a vulnerable driver have their own hashes, so only the ones LOLDrivers lists are caught. Most Linux modules are not in the feed.
- **Modules loaded at boot** (listed in `/etc/modules` or `/etc/modules-load.d/`): these are reported, never blacklisted or removed, because the host might not boot without them. The line carries `error="boot-start driver: ..."`.
- **Loaded modules:** `rmmod` refuses a module that is in use, and a module that is already loaded has done its damage if it was used. Isolate the host and investigate.
- **The blacklist stays** when the policy goes back to `off`, as the Windows service setting does. Remove `/etc/modprobe.d/90-siem-vulnerable-drivers.conf` by hand to undo it.
- **No Microsoft blocklist** on Linux: that setting is Windows only.

## Microsoft Vulnerable Driver Blocklist

This is the value `VulnerableDriverBlocklistEnable` under `HKLM\SYSTEM\CurrentControlSet\Control\CI\Config`. In the dashboard it is Windows Security → Device security → Core isolation → *Microsoft Vulnerable Driver Blocklist*.

Windows 11 22H2 and later turn it on themselves. On older systems it is enforced where HVCI, Smart App Control or S mode is on.

**What the agent does with it:**
- **Entering block:** the agent sets the value to 1 and remembers what was there before (`driver_blocklist.json` in the state directory). If it was already 1, the agent leaves it alone.
- **Leaving block:** the host's own value comes back, or the value is removed if there was none.
- **If someone turns it off while in block:** the agent turns it on again.

Lines are `driver_blocklist` events. Some raise an alert:

| Action | Rule |
|---|---|
| `enabled` (`previous` = what was there), `restored` | none: informational |
| `reenabled` | **Vulnerable Driver Blocklist Was Turned Off** (high): someone with admin rights switched it off |
| `failed` | **Agent Could Not Turn On The Vulnerable Driver Blocklist** (medium) |

## Rolling it out

1. Leave the policy at `detect` for a week and review the **Known Malware On Endpoint** alerts with `malware.trigger: driver_load`. Overclocking and RGB tools, hardware diagnostics and old vendor utilities often ship a listed driver.
2. For each such driver, decide: remove the tool, or mark the hash *not malware*.
3. Switch the group to `block`.

Tests: `agent/internal/drivers` (the check, block, boot-start and blocklist state; enumeration and registry on Windows), `agent/internal/winsensor` `TestOnDriverSeesDriverLoads`, `tests/worker/test_loldrivers_feed.py`, `tests/worker/test_known_malware.py` (lines and alerts), `tests/server-api/test_agent_policy.int.py`.
