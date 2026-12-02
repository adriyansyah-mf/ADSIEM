# IoC Whitelist: Design

Status: approved by the user in conversation on 2026-12-02 ("gas, terus dukung CIDR juga").

## Intent and why

On 2026-12 the Zimbra host `mail` (103.204.15.5) went down with 504s. The SOAR playbook
"Notify When New Case Created" has a `case_block_ips` node. It blocked every IP found in
a case's evidence, including the victim host's own public IP (put there by the AI as an
`ip:` indicator) and 103.204.15.250 (likely the office NAT). PR #335 stops an agent from
blocking its own addresses, but the server still lets SOAR, blocklists and AI indicators
block any trusted IoC, and the existing `AlertSuppression` only matches an exact
`source_ip`.

The user wants one whitelist of trusted IoCs that is honoured everywhere.

## Goals

- One list of trusted IoCs: IP, CIDR, domain, SHA-256. Scoped to a group or to all groups. Optional expiry.
- Two modes per entry:
  - `protect` (default): alerts are still created and carry a "trusted" label. The IoC is never blocked or isolated automatically.
  - `silence`: also, alerts matching the IoC are not created.
- Every automatic blocking path honours the list through one chokepoint.
- Not in this change: seeding hosts' own public IPs. Agents do not report their IP in the heartbeat, so the server does not know it; the agent guard from PR #335 covers it locally. A follow-up can add the IP to the heartbeat and seed `protect` entries.
- CIDR support, for both whitelist entries and matching (an IP matches a CIDR entry; a CIDR to block that overlaps a whitelisted entry is refused).

## Non-goals and anti-goals

- Not replacing `AlertSuppression` (hostname/user/rule_title entries stay as they are) or policy exclusions (image/path/hash/cmdline) or `web_allowlist`.
- Not a way to hide attacks by default: `silence` is opt-in per entry.
- The agent-side guard (PR #335) stays as the last line of defence; this is the server-side layer.

## Approaches

1. Extend `AlertSuppression` with CIDR and more entity types. Rejected: it is tied to alert entities, has no hook on the blocking path, and mixes two meanings.
2. **New `ioc_whitelist` table plus a central check** (chosen): one place to ask "is this IoC trusted?", called from alert creation and from every block path.
3. Only add a filter in `case_block_ips`. Rejected: other paths (blocklists, AI indicators, manual ipblock) stay open.

## Design

- Table `ioc_whitelist`: id, ioc_type (`ip`|`cidr`|`domain`|`sha256`), value (normalised), mode (`protect`|`silence`), reason, group_id (`*` = all groups, as in `ip_block_entries`), is_active, expires_at, hit_count, last_hit_at, created_by, created_at.
- Matching helper in the worker (`worker/worker/ioc_whitelist.py`): `is_trusted(session, value, group_id) -> match | None`. IPs match exact entries and any containing CIDR (`ipaddress` module); domains match the entry or a parent domain; hashes match exactly. Expired or inactive entries are ignored.
- Block chokepoint: `ip_iocs.block_until` (and the ipblock entry creation used by the API) refuse a trusted IP or a CIDR that overlaps a trusted one, record why, and return without creating the entry. `case_block_ips` reports the skipped IPs in its node output.
- Alert creation (`alert_manager.create_alert`): check source IP, destination IP, and the indicators of the alert. `silence` match: drop like a suppression and count the hit. `protect` match: create the alert and tag it `trusted_ioc` with the matching entries in its context.
- API (`server-api`): list, create, update, delete under `/api/ioc-whitelist`, with validation (valid IP/CIDR/domain/sha256, reject `0.0.0.0/0` and prefixes shorter than /8 for IPv4 and /32 for IPv6 unless explicitly confirmed).
- Dashboard: page "Whitelist IoC" (table, add form with mode and expiry), and a "Whitelist" action on alert and case IoCs.
- Alert Suppression stays; its IP check is left unchanged.

## Constraints

- Follow the repo's existing migration, model and route patterns.
- No behaviour change for installs with an empty whitelist, at all.
- Tests for the matcher (exact, CIDR containment, overlap, domain parent, expiry, group scope), for the block refusal, and for alert tagging/silencing.

## Left to the builder

- Exact file layout inside the existing worker and server-api packages.
- Migration naming and the UI component structure.
- Tables are created by `Base.metadata.create_all` in `server-api/app/main.py`; the model goes in both `server-api/app/models/models.py` and `worker/worker/models.py`.
