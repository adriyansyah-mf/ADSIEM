# Posture vulnerabilities from the database — design (small change)

## Intent
Posture → host → Packages showed vulnerabilities by calling osv.dev live on
every page open: slow, never stored, Linux only, and could disagree with the
Vulnerabilities page. The user wants findings stored in the DB, refreshed by a
periodic scan about once a day.

## What exists
`worker/vuln_scan.py` already scans every host's latest posture snapshot
(Linux via OSV, Windows via MSRC fixes) on `vuln_scan_hours` and keeps
`host_vulnerabilities` current (resolves what is gone, KEV alerts). Only the
Posture endpoint `GET /api/hygiene/{agent_id}/vulns` ignores it.

## Approaches
1. **Posture reads `host_vulnerabilities` (picked).** One source of truth, no
   new scheduler, Windows covered, page is instant.
2. Separate table + scheduler for Posture: duplicates the worker, two numbers
   for the same thing. Rejected.
3. Cache the live OSV call: still not stored, still Linux only. Rejected.

## Design
- `GET /api/hygiene/{agent_id}/vulns` returns open `host_vulnerabilities` rows
  for the agent (group scoped), in the existing response shape:
  `{agent_id, package_count, vulnerable_count, vulnerable[], checked_at}`.
  Rows are matched to snapshot packages by `source_name or name` (the scanner
  stores the source package), so the UI's lookup by package name still works.
  Rows with no matching package (Windows OS, package `Windows`) are returned
  as their own entry. Up to 5 CVEs per package (highest CVSS first), full count
  in `vuln_count`. `checked_at` = last scan time from the scan state.
- Dashboard: summary shows "last scan <time>" instead of "via osv.dev"; entries
  without a listed package (Windows) are shown at the top of the list.
- Scan interval default 6h → 24h (seed + worker fallback). Existing installs
  still on the old default `6` are moved to `24` once at startup
  (my call: the old default is indistinguishable from a deliberate 6).
- Remove the live OSV code from `routes/hygiene.py`.
- Integration test for the endpoint.

## Non-goals
No change to the scanner itself, the Vulnerabilities page, or the intel sync.
