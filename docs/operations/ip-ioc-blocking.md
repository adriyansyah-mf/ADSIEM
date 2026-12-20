# IP IoC blocking on endpoints

Agents drop or report traffic to and from IP indicators of compromise in real time, on Linux and Windows, without packet capture or a driver.

## Where the list comes from

`ip_block_entries` (server-api `app/services/ip_blocks.py`), per group plus `*` for every group:

- **Dashboard → IP Blocklist** (`/api/ip-blocks`): an address or CIDR, a reason, an optional expiry. Analysts may block internal (private) hosts.
- **SOAR → Block IOC → `ip_block`** (`worker/worker/soar/nodes.py`): the alert's group, for `days` (default 30). Automation refuses private and special space.
- **Tor exit nodes** (`worker/worker/tor_feed.py`, setting `ip_feed_tor_enabled`, default on): every 6 hours the Tor Project's list (`check.torproject.org/torbulkexitlist`, about 1,300 addresses) is added for every group (`*`), source `feed`, reason "Tor exit node (check.torproject.org)", each entry expiring after 48 hours unless the next list still has it. A list with fewer than 100 or more than 20,000 addresses (an error page, a captive portal) is refused and the previous entries stay until they expire. Turning the setting off removes them within a minute. Agents then drop traffic to and from Tor exits where `ip_ioc` is block, which stops Tor Browser and malware using Tor for C2 even through a system VPN (the firewall rules apply on every interface, the tunnel's too).
- Always refused: loopback, link-local, multicast, reserved, unspecified, and networks broader than /16 (IPv4) or /48 (IPv6).

SOAR `web_block` puts a domain on the Web Protection blocklist of the alert's group the same way (the group's allowlist still wins).

## What agents do

The group policy's **IP IoC blocklist** (`ip_ioc`, Policies page) decides:

| Mode | Sync | Firewall | `ioc_match` alerts |
|---|---|---|---|
| `block` (default) | yes | drops traffic both ways | yes, `blocked=true` |
| `detect` | yes | nothing | yes, `blocked=false` |
| `off` | no (list dropped) | nothing | no |

The heartbeat names `ip_blocklist_version` (`<group>:<seq>:<mode>`); `agent/internal/ipblock` syncs deltas from `POST /api/ingest/ip-blocklist`, saves the list in the state dir (`ip_blocklist.json`) and re-applies it at start. Routine changes are spread over a minute across the fleet.

- **Linux**: one atomic `nft -f` transaction rebuilds table `inet siem_ioc` (interval sets `v4`/`v6`, input/output/forward chains at priority -10, no established-connection accept, so existing connections to a newly listed address are cut too).
- **Windows**: Windows Filtering Platform filters from user mode (`fwpuclnt.dll`, no driver, no signing): one block filter per CIDR on `ALE_AUTH_CONNECT` and `ALE_AUTH_RECV_ACCEPT` (v4/v6), in a **dynamic session**: Windows deletes them when the agent's engine handle closes, so nothing outlives the agent. A change builds the new session before closing the old one. ALE filters stop new connections; an established one stays until it closes. If WFP refuses, the list falls back to `SIEM-IOC-in/-out` netsh rules.
- **Both**: the firewall's anti-lockout guard drops any entry covering the SIEM server, the default gateway, loopback or `firewall.protected_ips`; refused entries are logged and reported in the `ioc_set_applied` `firewall_gate` event. At most 50,000 entries are enforced.

## Detection

The agent watches its own network telemetry as it is buffered: `linux_network_connect/accept` (eBPF), `linux_network_snapshot` (the `ss` fallback), `windows_etw_network`. A connection to or from a listed address becomes an `ioc_match` line (deduplicated per address and process for 10 minutes, at most 120 a minute):

- `Connection To IP IoC Blocked` (medium): the firewall dropped it.
- `Connection To IP IoC Not Blocked` (high): `detect` mode, or the firewall could not take the list.

Fields: `threat.indicator.ip`, `threat.indicator.cidr`, `threat.indicator.provider` (manual, soar), `threat.indicator.description`, `process.executable`, `process.pid`, `network.direction`.

## IoC whitelist

A whitelisted IoC (IoC whitelist page, `/api/ioc-whitelist`) is never put on this list automatically. An IP is refused when it equals, sits inside or contains an entry, so blocking `103.204.15.0/24` fails while `103.204.15.5` is whitelisted. The check runs in SOAR (`Block Case IPs`, `Block IOC`, response `block_ip`), the Tor feed, case remediation, the AI chat's block and manual blocks (422 with the entry named). A whitelisted address also gets no agent block task, so a host never firewalls it; `Block Case IPs` skips it and lists it under `whitelisted`. Remove the whitelist entry first to block it on purpose.

- `protect` (default): alerts stay visible and carry a "Trusted IoC" label.
- `silence`: no alert is created when the source or destination IP, domain, URL or file hash matches, in any role: an attack aimed at a silenced server is hidden too. Use it for known noise only. Alert creation reads entries through a 30 second cache.
- Blocking protection covers IP addresses and networks. Domain and hash entries only silence or label alerts; Web Protection keeps its own allowlist for domains.
- On the agent (1.41.0 and later): the heartbeat response carries the group's whitelisted IPs and CIDRs (`trusted_ips`, part of `config_hash`). The firewall guard refuses any block that equals, sits inside or contains one, whatever asks: a per-agent firewall rule, a `block_ip` task, local detection (brute force) or the IoC blocklist. A block already in force is lifted when the entry arrives (`firewall_rule_whitelisted` event), and the IoC set is re-applied without it. The server also stops sending per-agent rules that cover a whitelisted address and refuses new ones (422). Removing the entry makes the address blockable again.
- Entries hold an IP, a CIDR (no broader than /8 IPv4, /32 IPv6), a domain (covers its subdomains) or a SHA-256, for one group or `*` (superadmin). The agent still refuses its own addresses and the SIEM server on its own.

## What a host blocks (Firewall page)

Agents → host → **Firewall & blocked IPs** (`/agents/{id}/firewall`) lists every address the host blocks right now, from the agent's heartbeat `firewall_blocks` (agents 1.41.0 and later; `GET /api/agents/{id}/blocked-ips`):

- **Source**: `Firewall rule` (the per-agent rules on the same page), `Response` (a `block_ip` task: SOAR, case remediation, AI chat), `Local detection` (the agent's own brute-force or scan block). The IoC blocklist is shown as a count; it is managed on the IP Blocklist page.
- **Unblock** (`POST /api/agents/{id}/blocked-ips/unblock`, `agents:manage`): a firewall rule is deleted (the agent drops it on its next heartbeat); a response or local detection block gets an `unblock_ip` task. "Unblock all" does the same for every listed block.
- **Whitelist**: adds the address to the IoC whitelist in mode silence for the host's group (no alerts, never blocked) and unblocks it. The "Whitelisted addresses" section lists, adds and removes the group's IP and CIDR entries.

A `block_ip` task's block stays until its TTL or an unblock. Before 1.41.0 the agent's firewall sync, which runs on every config change and on the first heartbeat after a restart, removed every rule that was not on the server's per-agent list except local detection ones, so responses lasted only until then.

## Troubleshooting

- No `ioc_match` but traffic dropped: on Windows a WFP block happens before the connect completes and ETW may not report it; the block is still in force (`firewall_gate` `ioc_set_applied`).
- `firewall backend cannot enforce the IP IoC blocklist` in the agent log: `firewall.enabled` is false or the backend degraded (no `nft`/`CAP_NET_ADMIN`, not elevated). Matches are still reported, as not blocked.

Tests: `tests/server-api/test_agent_blocked_ips.int.py`, `agent/internal/firewall/trusted_test.go`, `report_test.go`, `sync_test.go`, `agent/internal/task/firewall_report_test.go`, `tests/worker/test_ioc_whitelist.py`, `tests/worker/test_alert_whitelist.py`, `tests/server-api/test_ioc_whitelist.int.py`, `tests/server-api/test_ip_blocks.int.py`, `tests/worker/test_ip_iocs.py`, `tests/worker/test_ioc_match.py`, `tests/worker/test_soar_new_nodes.py`, `agent/internal/ipblock`, `agent/internal/firewall/ioc_test.go`, `wfp_types_test.go`, and `wfp_windows_test.go` on the windows-agent runner.
