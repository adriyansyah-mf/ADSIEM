# Software CVEs from NVD Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Check Windows programs and third-party Linux packages against a local NVD mirror, and show their CVEs in the existing Vulnerabilities and Posture views.

**Architecture:** A worker job mirrors NVD CVE and CPE-match data into Postgres. A pure matcher maps a software name and version to CVEs, grading each match `high` or `low`. The daily vuln scan merges these findings with the existing OSV and MSRC findings.

**Tech Stack:** Python 3 (worker, server-api), SQLAlchemy async + asyncpg, httpx, Redis, pytest; React/TypeScript dashboard (source tag only).

**Spec:** `docs/superpowers/specs/2026-12-06-software-cves-nvd-design.md`

## Global Constraints

- The repo is PUBLIC: no production hostname or IP in code, tests, commits, or PRs.
- NVD endpoint: `https://services.nvd.nist.gov/rest/json/cves/2.0`; no host data is ever sent to NVD.
- Without API key: 6 s between requests. With `nvd_api_key`: 0.6 s, sent as header `apiKey`.
- Settings: `vuln_nvd_enabled` default `true` (not secret); `nvd_api_key` default `""` (secret).
- Linux distro packages are never matched to NVD by upstream version (backport false positives).
- `low` confidence matches never raise KEV alerts.
- Commits: `git -c user.name=adriyansyah-mf -c user.email=adriyansyahmf0@gmail.com`, end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. NVD page with an unexpected shape (missing `vulnerabilities`, `cpeMatch` without `criteria`) → sync skips that item and continues; expected: no crash, the rest is stored.
2. NVD returns 403/429 mid-sync → retried with backoff, progress kept; expected: resume, no duplicate rows.
3. Software versions with epoch, letters, or `-` suffixes (`1:2.3-4`, `2.0b1`) → compare without exception; unparseable host version is not matched.
4. Generic names (`client`, `server`, `update`, `tools`) → never produce a match.
5. Zimbra with `zimbra-patch` absent or a different patch level → only the matching patch level is reported.

## File Structure

- Create `worker/worker/nvd_sync.py`: NVD paging, pacing, retries, parsing, DB writes.
- Create `worker/worker/cpe_match.py`: pure name normalisation, version comparison, product matching.
- Create `worker/worker/cpe_overrides.yaml`: override rules (Zimbra).
- Modify `worker/worker/models.py`: `NvdCve`, `NvdCpeMatch` ORM classes; `confidence` column on `HostVulnerability` in `server-api/app/models/models.py` (same schema, both files mirror models).
- Modify `worker/worker/vuln_intel.py`: call NVD sync from `sync_once`.
- Modify `worker/worker/vuln_scan.py`: `nvd_findings()`, merge in `scan_once`, KEV rule.
- Modify `server-api/app/main.py`: seed `vuln_nvd_enabled`, `nvd_api_key`.
- Modify `db/migrate.sql`: new tables + `confidence` column.
- Modify `dashboard/src/pages/VulnerabilitiesPage.tsx`: source tag.
- Tests: `tests/worker/test_cpe_match.py` (unit), `tests/worker/test_nvd_sync.int.py`, `tests/worker/test_vuln_scan.int.py` (extend).

## Task 1: NVD mirror tables and sync

**Files:**
- Create: `worker/worker/nvd_sync.py`
- Modify: `worker/worker/models.py`, `db/migrate.sql`, `worker/worker/vuln_intel.py`, `server-api/app/main.py`
- Test: `tests/worker/test_nvd_sync.int.py`

**Interfaces:**
- Consumes: `vuln_intel._download`-style HTTP client; `get_setting(key, default)` from worker config.
- Produces: `async def sync_nvd(redis, db_factory=AsyncSessionLocal, client=None) -> dict` returning `{"status", "pages", "cves", "last_modified"}`; `def parse_page(payload: dict) -> list[tuple[dict, list[dict]]]` (cve row, cpe match rows); ORM `NvdCve(cve_id, cvss, severity, title, published, last_modified)` and `NvdCpeMatch(id, cve_id, vendor, product, version, update, version_start_incl, version_start_excl, version_end_incl, version_end_excl)`.

- [ ] **Step 1: Write failing parser test** — `parse_page` on a recorded-shape fixture (one CVE with CVSS 3.1 9.8 and two `cpeMatch` entries, one with `vulnerable: false`): expect one tuple, cvss `9.8`, severity `critical`, only the vulnerable match kept, `version`/`update` copied, `*` preserved.
- [ ] **Step 2: Run it, expect FAIL** (`pytest tests/worker/test_nvd_sync.int.py -k parse -v`, module missing).
- [ ] **Step 3: Implement `parse_page`.** CVSS: v3.1, else v3.0, else v4.0 base score; severity via existing `severity_of`; title = first sentence of English description, max 300 chars; skip items lacking `cve.id`; skip `vulnStatus == "Rejected"` (returned separately as delete list).
- [ ] **Step 4: Failing test for `sync_nvd` paging/retry** — fake client returns page 1 (with `totalResults` 3), then 429, then page 2 and 3; expect all 3 CVEs stored, `resultsPerPage` 2000 sent, sleep called between requests. Use a monkeypatched `asyncio.sleep`.
- [ ] **Step 5: Implement `sync_nvd`:** page with `startIndex`; incremental via `lastModStartDate`/`lastModEndDate` when a last-sync timestamp exists in Redis key `siem:nvd:state` (windows ≤120 days, else full); progress `startIndex` kept in `siem:nvd:progress`; retry on 403/429/5xx/transport with delays (5, 20, 60); replace a CVE's match rows as a whole; delete rejected CVEs.
- [ ] **Step 6: Add ORM classes and `db/migrate.sql` statements** (`CREATE TABLE IF NOT EXISTS nvd_cves`, `nvd_cpe_matches` with indexes on `product` and `cve_id`). Verify `create_all` imports cleanly: `python -c "import worker.models"` from worker dir.
- [ ] **Step 7: Hook into `vuln_intel.sync_once`** behind `vuln_nvd_enabled`; add result under key `nvd` in state.
- [ ] **Step 8: Seed settings** in `server-api/app/main.py` `_seed_settings`: `("vuln_nvd_enabled", "true", False, desc)`, `("nvd_api_key", "", True, desc)`.
- [ ] **Step 9: Run tests, expect PASS;** run `pytest tests/worker/test_nvd_sync.int.py -v`.
- [ ] **Step 10: Commit** — `feat(vulns): mirror NVD CVEs and CPE matches`.

## Task 2: Name-to-product matcher and version comparison

**Files:**
- Create: `worker/worker/cpe_match.py`, `worker/worker/cpe_overrides.yaml`
- Test: `tests/worker/test_cpe_match.py`

**Interfaces:**
- Consumes: none (pure).
- Produces: `normalise(name: str) -> list[str]`; `version_key(v: str) -> tuple | None`; `version_in_range(host: str, m: CpeRow) -> bool` where `CpeRow` is a dataclass `(vendor, product, version, update, start_incl, start_excl, end_incl, end_excl)`; `match_software(name: str, version: str, index: dict[tuple[str,str], list[CpeRow]]) -> list[Match]` with `Match(cve_id, confidence, fixed)`; `load_overrides(path) -> list[Rule]`.

- [ ] **Step 1: Failing tests** for: `normalise("7-Zip 23.01 (x64)")` contains `["7","zip"]`; `version_key("1:2.3-4")` orders above `"2.3"`; `version_key("2.0b1") < version_key("2.0")`; `version_key("garbage!!")` is None and `version_in_range` returns False.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** normalisation (lowercase, drop `(x64)`, `64-bit`, `x86_64`, locale tags, trailing version token; split on non-alnum), and piecewise version key (epoch, numeric runs as ints, alpha runs as tuples so `b` < release).
- [ ] **Step 4: Failing tests for matching:** Chrome (`Google Chrome 130.0.6723.70`) matches product `chrome` vendor `google` → `high`; a product seen under one vendor with no vendor token → `low` only when product length ≥ 5; `client` → no match; Rocky `openssl` (`source` rpm) is not passed to this function (routing test belongs to Task 3).
- [ ] **Step 5: Implement `match_software`** with longest-contiguous-token product match; confidence rules from the spec; `update` must equal host update when CPE has concrete update.
- [ ] **Step 6: Failing tests for overrides:** `zimbra-patch` version `8.8.15.1701429424.p45-1.r8` yields version `8.8.15`, update `p45` and three CPEs; `zimbra-foo` is ignored; `zimbra-core` yields version `8.8.15` with no update.
- [ ] **Step 7: Implement** `load_overrides` from the YAML (add a PyYAML import only if already in worker requirements; otherwise a JSON-compatible YAML file parsed with `json`, and name the file `cpe_overrides.json`). Write the three entries from the spec.
- [ ] **Step 8: Run `pytest tests/worker/test_cpe_match.py -v`, expect PASS.**
- [ ] **Step 9: Commit** — `feat(vulns): name-to-CPE matching with confidence and overrides`.

## Task 3: Scan integration

**Files:**
- Modify: `worker/worker/vuln_scan.py`, `worker/worker/models.py` (`HostVulnerability.confidence`), `server-api/app/models/models.py`, `db/migrate.sql`
- Test: `tests/worker/test_vuln_scan.int.py` (extend)

**Interfaces:**
- Consumes: `match_software`, `load_overrides` (Task 2); `NvdCpeMatch`, `NvdCve` (Task 1).
- Produces: `async def nvd_findings(db, snap) -> dict[tuple[str,str], dict]` with the same shape as `linux_findings`, `source="nvd"`, `confidence` set. `apply()` writes `confidence`.

- [ ] **Step 1: Failing integration test:** seed a Windows snapshot with `Google Chrome 130.0.6723.70` and `7-Zip 23.01`, NVD tables with one CVE for chrome (range end-excl `131.0`) and none for 7-Zip; run `scan_once`; expect one open row, `source="nvd"`, `confidence="high"`, `fixed_version="131.0"`.
- [ ] **Step 2: Failing test:** Linux snapshot (rocky, rpm) with `openssl` 1.1.1k and `zimbra-patch 8.8.15.1701429424.p45-1.r8` → openssl produces no NVD row, Zimbra rows exist with `confidence="high"`.
- [ ] **Step 3: Failing test:** a `low` match causes no KEV alert even when the CVE is KEV.
- [ ] **Step 4: Run, expect FAIL.**
- [ ] **Step 5: Implement `nvd_findings`:** Windows: every `source=="windows"` entry with version; Linux: only packages matched by an override (distro rule waits for Task 5). Load the product index once per scan (cache in the function's arguments, passed from `scan_once`). Key rows by `(cve, software name)`.
- [ ] **Step 6: Implement merge in `scan_once`:** for Windows hosts, `windows_findings` plus `nvd_findings`; for Linux, `linux_findings` plus `nvd_findings`. Merge dicts; on key collision keep the higher-CVSS row. Pass `confidence` into `apply` and into `alert_kev` filter (only `high` or non-NVD).
- [ ] **Step 7: Add `confidence` column** to model in both files and to `db/migrate.sql` (`ALTER TABLE host_vulnerabilities ADD COLUMN IF NOT EXISTS confidence VARCHAR(10)`).
- [ ] **Step 8: Run `pytest tests/worker/test_vuln_scan.int.py -v`, expect PASS** (DB tests may skip locally; CI runs them).
- [ ] **Step 9: Commit** — `feat(vulns): scan Windows programs and third-party packages against NVD`.

## Task 4: Source tag in the dashboard

**Files:**
- Modify: `dashboard/src/pages/VulnerabilitiesPage.tsx`
- Test: existing dashboard type check and build.

**Interfaces:**
- Consumes: API `source` field (`osv` | `msrc` | `nvd`) and new `confidence` field (`high` | `low` | null) on vulnerability rows (extend the API response type).
- Produces: UI only.

- [ ] **Step 1:** Add `confidence` to the API response model (`server-api/app/api/routes/vulnerabilities.py`, and the `CveItem`/host item schema) passing through from the row.
- [ ] **Step 2:** In `VulnerabilitiesPage.tsx`, render a tag: `OSV`, `Microsoft`, or `NVD`; when `confidence === "low"` show `approximate` with title "matched by product name only".
- [ ] **Step 3:** Run `npm run build` (or the project's typecheck script) in `dashboard`; expect success.
- [ ] **Step 4:** Commit — `feat(vulns): show source and match confidence`.

## Task 5: Agent vendor field and Linux third-party rule (separate release)

**Files:**
- Modify: `agent/internal/hygiene/types.go`, `agent/internal/hygiene/collector_linux*.go` (rpm `%{VENDOR}`, dpkg Maintainer, apk `m:`), `agent/internal/hygiene/collector_windows.go` (registry `Publisher`), `worker/worker/vuln_scan.py`.
- Test: Go unit test for the rpm/dpkg parser; Python test for the distro-vendor rule.

**Interfaces:**
- Consumes: none new.
- Produces: `InstalledPackage.Vendor string \`json:"vendor,omitempty"\``; server rule `is_third_party(pkg: dict) -> bool` (False when vendor contains any of Rocky, Red Hat, AlmaLinux, CentOS, Fedora, EPEL, Oracle, Ubuntu, Debian, Alpine, case-insensitive substring; True when vendor is non-empty and not distro; absent vendor → False, i.e. override-only).

- [ ] **Step 1: Failing Go test** parsing a sample `rpm -qa --qf` line with a vendor column yields `Vendor`.
- [ ] **Step 2: Implement** the vendor field and collector changes; run `go test ./internal/hygiene/...`, expect PASS.
- [ ] **Step 3: Failing Python test** for `is_third_party` on Zimbra (`Zimbra Collaboration Suite` → True), `Rocky Enterprise Software Foundation` → False, missing vendor → False.
- [ ] **Step 4: Implement `is_third_party`;** in `nvd_findings` on Linux, include packages where `is_third_party` is True and the matcher finds a match.
- [ ] **Step 5: Run Python tests, expect PASS;** commit — `feat(agent): report package vendor; match third-party Linux packages`.
- [ ] **Step 6:** Note for the user: this task ships in a new agent release (tag `agent-vX.Y.Z`), deployed separately.

## Deployment order

0. Deploy server-api before the worker: its startup adds
   `host_vulnerabilities.confidence`, which the worker writes and the API reads.
1. Merge Tasks 1–2 and deploy the worker: the mirror fills in the background (about 20 min without key).
2. Merge Task 3 once the mirror has finished; trigger a scan (`lpush siem:vuln_scan:queue`).
3. Task 4 with the server-api deploy.
4. Task 5 with the next agent release.
