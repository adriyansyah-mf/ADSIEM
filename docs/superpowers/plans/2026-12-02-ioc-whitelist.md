# IoC Whitelist Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One whitelist of trusted IoCs (IP, CIDR, domain, SHA-256) that no automatic block path may block and that can optionally silence alerts.

**Architecture:** A stdlib-only matcher module (`worker/worker/ioc_whitelist.py`, copied into the server-api image like `ip_iocs.py`) reads rows of a new `ioc_whitelist` table. Block paths call it before writing a block; `alert_manager.create_alert` calls it to tag (`protect`) or drop (`silence`) alerts. A server-api CRUD route and a dashboard page manage the entries.

**Tech Stack:** Python 3 (FastAPI, SQLAlchemy async, `ipaddress`), PostgreSQL, React + TypeScript (Vite), pytest.

**Spec:** `docs/superpowers/specs/2026-12-02-ioc-whitelist-design.md`

## Global Constraints

- `worker/worker/ioc_whitelist.py` imports only the standard library and `worker.web_domains` (both are copied into the server-api image; add the new file to the `COPY worker/worker/...` line in `server-api/Dockerfile`).
- Group `"*"` means every group (same convention as `ip_block_entries` and `web_allowlist`); an entry applies to a group when `group_id IN (<group>, '*')`.
- Modes are exactly `protect` and `silence`; types are exactly `ip`, `cidr`, `domain`, `sha256`.
- Active means `is_active` and (`expires_at IS NULL` or `expires_at > now()`).
- An empty whitelist must change no behaviour.
- Tables come from `Base.metadata.create_all` (`server-api/app/main.py`); the model is declared in both `server-api/app/models/models.py` and `worker/worker/models.py`.
- Git: `git add` specific files only (never `.claude/`, `~/`, `agent/internal/yara/builtin_test.go`); commit with `git -c user.name=AdrianMF -c user.email=72158292+adriyansyah-mf@users.noreply.github.com commit`, message ends `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Do not push or open a PR unless asked.
- Work on a new branch from `feature/siem-implementation`: `feat/ioc-whitelist`.

## Review Focus

- A block of `103.204.15.0/24` while `103.204.15.5/32` is whitelisted must be refused (overlap in either direction), not only exact matches.
- An expired or inactive entry must not protect anything.
- An entry of group A must not protect group B, but a `*` entry protects every group.
- A case_block_ips run where some IPs are whitelisted must still block the others and report the skipped ones.
- IPv4-mapped IPv6 (`::ffff:1.2.3.4`) and a domain's parent (`mail.example.com` vs entry `example.com`) must match.

---

### Task 1: Matcher module

**Files:**
- Create: `worker/worker/ioc_whitelist.py`
- Modify: `server-api/Dockerfile:32` (add `worker/worker/ioc_whitelist.py` to the COPY list)
- Test: `tests/worker/test_ioc_whitelist.py`

**Interfaces:**
- Produces:
  - `TYPES = ("ip", "cidr", "domain", "sha256")`, `MODES = ("protect", "silence")`, `ALL_GROUPS = "*"`
  - `class WhitelistError(ValueError)`
  - `normalize_entry(ioc_type: str, value: str) -> tuple[str, str]` returns the canonical `(ioc_type, value)`; an `ip` or `cidr` input becomes `ip` for a single host (`/32`, `/128`) and `cidr` otherwise, with a canonical network string; a domain is lowercased via `web_domains.normalize`; a sha256 is 64 lowercase hex. Raises `WhitelistError` with an analyst-readable message. Refuses `0.0.0.0/0`, `::/0`, and IPv4 prefixes shorter than /8 or IPv6 shorter than /32.
  - `class Entry(NamedTuple)`: `id: str`, `ioc_type: str`, `value: str`, `mode: str`, `reason: str`
  - `match(value: str, entries: Iterable[Entry]) -> Entry | None`: IP value matches an `ip`/`cidr` entry that equals or contains it; a CIDR value matches an entry that contains it or is contained by it (overlap); a domain matches the same or a parent domain entry; a hash matches exactly (case-insensitive). Unparseable values return `None`. When several match, `silence` is not preferred over `protect`: return the first by input order.
  - `async load(db, group: str) -> list[Entry]`: active entries for `group` and `*` via `text()` SQL on `ioc_whitelist`.

- [ ] **Step 1: Write the failing tests** in `tests/worker/test_ioc_whitelist.py` (pure, no DB): `test_normalize_entry_canonicalises` (`("ip","103.204.15.5")` → `("ip","103.204.15.5")`, `("cidr","103.204.15.5/32")` → `("ip","103.204.15.5")`, `("ip","::ffff:1.2.3.4")` → `("ip","1.2.3.4")`, `("domain","Mail.Example.COM.")` → `("domain","mail.example.com")`, a 64-char uppercase hash → lowercase), `test_normalize_entry_rejects` (`0.0.0.0/0`, `10.0.0.0/7`, `not-an-ip`, a 63-char hash, unknown type), `test_match_ip_cidr_overlap` (entry `103.204.15.5` matches `103.204.15.5`, `103.204.15.0/24` and `103.204.0.0/16`; entry `103.204.15.0/24` matches `103.204.15.250` and `103.204.15.5/32`; neither matches `103.204.16.1`), `test_match_domain_parent` (entry `example.com` matches `mail.example.com` and `example.com`, not `notexample.com`), `test_match_hash_case_insensitive`, `test_match_ignores_garbage` (returns `None`).
- [ ] **Step 2: Run** `pytest tests/worker/test_ioc_whitelist.py -v`; expect ImportError/FAIL.
- [ ] **Step 3: Implement** the interface above in `worker/worker/ioc_whitelist.py` using `ipaddress` (`strict=False`, convert IPv4-mapped IPv6 like `ip_iocs.normalize` does) and `worker.web_domains.normalize` for domains; `load` selects `id, ioc_type, value, mode, reason` where `is_active AND (expires_at IS NULL OR expires_at > now()) AND group_id IN (:g, '*')`.
- [ ] **Step 4: Add the file to `server-api/Dockerfile`'s COPY list; run the tests; expect PASS.**
- [ ] **Step 5: Commit** (`feat: ioc whitelist matcher`).

### Task 2: Model and API

**Files:**
- Modify: `server-api/app/models/models.py` (add `IocWhitelist` after `AlertSuppression`), `worker/worker/models.py` (same model), `server-api/app/main.py` (import and register the router near `suppressions_router`, lines 46 and 760)
- Create: `server-api/app/api/routes/ioc_whitelist.py`
- Test: `tests/server-api/test_ioc_whitelist.int.py` (same style as `test_suppressions_api.int.py`)

**Interfaces:**
- Consumes: `normalize_entry`, `WhitelistError`, `TYPES`, `MODES`, `ALL_GROUPS` from Task 1.
- Produces: table `ioc_whitelist` (columns id UUID pk, ioc_type String(10), value String(255), mode String(10), reason Text, group_id String(100) default `"default"`, is_active Boolean default true, expires_at, hit_count BigInteger default 0, last_hit_at, created_by UUID, created_at; unique index on `(group_id, ioc_type, value)`), and routes under `/api/ioc-whitelist`:
  - `GET ""` list (group-scoped with `get_scoped_group`, includes `*` entries; `?include_expired=false` default)
  - `POST ""` body `{ioc_type, value, mode="protect", reason, group_id?, expires_in_days?}`; permission `alerts:manage`; `group_id="*"` only for admins (check how `ip_blocks.py` gates `*` and mirror it); 422 on `WhitelistError`; 409 on duplicate; audit `ioc_whitelist.add`
  - `PATCH "/{id}"` (mode, reason, expires_at, is_active) and `DELETE "/{id}"`, audited.

- [ ] **Step 1: Write failing integration tests**: create/list/duplicate(409)/invalid value(422)/patch mode/delete/scoping (a group-A entry not listed for group B, `*` listed for both)/non-admin cannot create `*`.
- [ ] **Step 2: Run** `pytest tests/server-api/test_ioc_whitelist.int.py -v` (needs the DB, as the other `.int.py` tests do); expect FAIL.
- [ ] **Step 3: Implement** model, route and registration, mirroring `suppressions.py` (response model with `from_attributes`, datetimes typed as `datetime`).
- [ ] **Step 4: Run tests; expect PASS. Commit** (`feat: ioc whitelist model and api`).

### Task 3: Block paths honour the whitelist

**Files:**
- Modify: `worker/worker/ip_iocs.py` (`block_until`), `worker/worker/soar/nodes.py` (`_block_ip_ioc`, ~line 660), `worker/worker/tor_feed.py`, `server-api/app/services/ip_blocks.py` (`block_ip`), `server-api/app/services/intel_import.py`, `worker/worker/soar/case_nodes.py` (report skipped IPs)
- Test: `tests/worker/test_ip_iocs.py` (extend), `tests/server-api/test_ip_blocks.int.py` (extend)

**Interfaces:**
- Consumes: `ioc_whitelist.load(db, group)` and `ioc_whitelist.match(cidr, entries)`.
- Produces: `async def ip_iocs.trusted(db, cidr: str, group: str) -> str | None` returning the matching entry's value (for the message) or `None`; lazy-imports `worker.ioc_whitelist` so the module stays stdlib-only at import time. For group `"*"` blocks it checks every group's entries (the block affects all groups): `load` is called with `"*"` plus a flag, or a second helper `load_all`; the builder chooses, but a `*` block must be refused when any active entry overlaps.

- [ ] **Step 1: Write failing tests**: `block_until` with a whitelisted IP returns it in `refused` and writes no row (fake `db` recording `execute` calls, as `test_ip_iocs.py` does); a covering CIDR is refused; a non-overlapping IP in the same call is still blocked; `_block_ip_ioc` raises `NodeError` ("whitelisted") for a trusted IP; the manual route returns 422 with the entry in the message; an expired entry does not refuse.
- [ ] **Step 2: Run the new tests; expect FAIL.**
- [ ] **Step 3: Implement** `ip_iocs.trusted` and call it in each path before the UPSERT; `block_until` appends refused values to `skipped`; `tor_feed` and `intel_import` skip trusted entries and count them; `case_nodes` already prints `refused`, so only adjust the wording to "not listed (whitelisted or not blockable)".
- [ ] **Step 4: Run the worker and server-api suites touching these files; expect PASS. Commit** (`feat: block paths refuse whitelisted IoCs`).

### Task 4: Alert creation

**Files:**
- Modify: `worker/worker/alert_manager.py` (`create_alert`, after `_is_suppressed`, ~line 160)
- Test: `tests/worker/test_alert_whitelist.py` (style of `test_alert_below_threshold.py`)

**Interfaces:**
- Consumes: `ioc_whitelist.load`, `match`.
- Produces: `async def _whitelist_hits(group_id, source_ip, fields) -> list[Entry]` checking `source_ip` and every IP, domain and hash value found in `fields` (use the existing extraction in `worker/worker/alert_iocs.py` `collect` if it returns values by kind; otherwise scan `fields` for keys named `destination.ip`, `dst_ip`, `domain`, `url` host, `sha256`/`hash`). In `create_alert`: any `silence` hit returns `None` and bumps that entry's `hit_count`/`last_hit_at`; any `protect` hit sets `alert.context["trusted_ioc"] = [{"value", "mode", "reason"}]` and the alert is otherwise created normally. Counting failures never let a silenced alert through (log and still return `None`).

- [ ] **Step 1: Write failing tests**: silence on `source_ip` returns `None` and creates nothing; silence on a CIDR containing the destination IP in `fields`; protect creates the alert with `context["trusted_ioc"]`; no entries leaves the alert untouched; a `*` entry applies to another group.
- [ ] **Step 2: Run; expect FAIL.**
- [ ] **Step 3: Implement.** One `load` per alert (not per value).
- [ ] **Step 4: Run `pytest tests/worker/test_alert_whitelist.py tests/worker/test_alert_below_threshold.py tests/worker/test_alert_manager_iocs.py`; expect PASS. Commit** (`feat: alerts honour the ioc whitelist`).

### Task 5: Dashboard

**Files:**
- Create: `dashboard/src/pages/IocWhitelistPage.tsx`
- Modify: `dashboard/src/App.tsx` (lazy import next to `IpBlocklistPage`, route `/ioc-whitelist` with `minRole="analyst"`), `dashboard/src/components/AppSidebar.tsx` (entry next to `/ip-blocklist`, line 87), `dashboard/src/components/AlertDetailView.tsx` (a "Whitelist" action on an alert's IP/domain/hash IoCs posting to `/api/ioc-whitelist`)
- Test: `tests/dashboard/` (follow the existing dashboard test style for a page render and the add form)

**Interfaces:**
- Consumes: the Task 2 routes via `dashboard/src/api/client.ts`.
- Produces: a page with a table (type, value, mode badge, reason, group, expiry, hits), an add form (type select incl. CIDR, value, mode, reason, expiry days, group) and delete/toggle-mode actions; follow `IpBlocklistPage.tsx` and `AlertSuppressions.tsx` for components, styling and error toasts.

- [ ] **Step 1: Write the failing page test** (renders rows, add form posts the right body, invalid value shows the API error).
- [ ] **Step 2: Run the dashboard test command used by existing tests in `tests/dashboard`; expect FAIL.**
- [ ] **Step 3: Implement page, route, sidebar link and the alert action.**
- [ ] **Step 4: Run dashboard tests and `npm run build` in `dashboard/`; expect PASS. Commit** (`feat(dashboard): ioc whitelist page`).

### Task 6: Verification and docs

**Files:**
- Modify: `README.md` / `docs/` page that lists SOAR or blocklist behaviour (find with `grep -ril "ip blocklist" docs README.md`) with a short "IoC whitelist" section: modes, CIDR, that `protect` alerts stay visible.

- [ ] **Step 1:** Run the full worker unit tests (`pytest tests/worker -q -m "not int"` or the repo's CI command from `pytest.ini`/CI config) and `tests/server-api` unit tests; expect no new failures.
- [ ] **Step 2:** Manual check against the stack if available: add `103.204.15.5/32` as `protect`, run a case with that IP through `case_block_ips`, confirm the node output lists it under `not_listed` and no `ip_block_entries` row appears.
- [ ] **Step 3: Commit** (`docs: ioc whitelist`).
