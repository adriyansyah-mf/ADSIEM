# Posture Vulnerabilities From DB Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Posture's per-host vulnerabilities come from `host_vulnerabilities` (filled by the daily scan) instead of a live osv.dev call.

**Architecture:** The endpoint reads stored rows and maps them onto the snapshot's packages; the worker's existing scheduled scan stays the only writer, now daily by default.

**Tech Stack:** FastAPI, SQLAlchemy async, pytest (int tests on TEST_DATABASE_URL), React + TanStack Query.

**Spec:** `docs/superpowers/specs/2026-12-01-posture-vulns-from-db-design.md`

## Global Constraints
- Response keeps `{agent_id, package_count, vulnerable_count, vulnerable[], checked_at}`; `vulnerable[]` items are `{package: {name, version, source}, vulns: [{id, summary, severity}], vuln_count}`.
- At most 5 CVEs in `vulns` per package, highest CVSS first; `vuln_count` is the full count.
- Default `vuln_scan_hours` = `24`.

## Review Focus
- Linux binary package whose stored row uses its source package name (libssl3 → openssl) must still be flagged. → test in Task 1.
- Windows host (row package `Windows`, no such snapshot package) must still show its CVEs. → test in Task 1.
- Resolved rows and another group's rows must not appear. → test in Task 1.
- Malformed agent id must give 404, not 500. → test in Task 1.
- Host never scanned: empty `vulnerable`, `checked_at` null. → test in Task 1.

---

### Task 1: Endpoint reads host_vulnerabilities

**Files:**
- Modify: `server-api/app/api/routes/hygiene.py` (replace `get_agent_vulns`, delete `_query_osv`, `_parse_vuln`, `_cvss_severity`, OSV constants, unused imports)
- Test: `tests/server-api/test_hygiene_vulns.int.py`

**Interfaces:**
- Produces: `GET /api/hygiene/{agent_id}/vulns`; module constant `SCAN_STATE_KEY = "siem:vuln_scan:state"`; `checked_at` = that hash's `last_attempt` or null.

- [ ] Step 1: tests `test_vulns_come_from_stored_findings` (source_name mapping, severity upper-cased, 5-cap with vuln_count 6, resolved/other-group excluded), `test_windows_findings_without_package`, `test_unscanned_and_bad_id`.
- [ ] Step 2: run, expect FAIL.
- [ ] Step 3: implement.
- [ ] Step 4: run, expect PASS.
- [ ] Step 5: commit.

### Task 2: Daily default + dashboard copy

**Files:**
- Modify: `server-api/app/main.py` (seed `24`, one-time move `6`→`24`), `worker/worker/vuln_scan.py` (`get_setting` fallback `24`), `dashboard/src/types/index.ts` (`checked_at`), `dashboard/src/pages/HygienePage.tsx` (last-scan text, unlisted entries shown).

- [ ] Step 1: implement; `npx tsc --noEmit` and `npm run build` in dashboard pass.
- [ ] Step 2: commit.
