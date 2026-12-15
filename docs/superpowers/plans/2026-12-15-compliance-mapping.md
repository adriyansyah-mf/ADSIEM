# Compliance Mapping Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Compliance page that groups ADSIEM alerts and rules by PCI DSS v4.0.1, ISO/IEC 27001:2022 and NIST SP 800-53 Rev.5 controls, derived from MITRE tags plus explicit rule tags.

**Architecture:** Static mapping data in `server-api/app/core/compliance/` (ATT&CK→NIST from CTID, NIST→ISO from the NIST crosswalk, NIST→PCI written by us, plus a control catalog). A pure service (`app/services/compliance.py`) maps one alert to controls and aggregates a framework summary; a thin route exposes it. Mapping happens at query time: no migration, no worker change. Dashboard gets `CompliancePage.tsx` and compliance chips on alert detail.

**Tech Stack:** FastAPI + SQLAlchemy async (server-api), pytest, React + TypeScript + TanStack Query (dashboard).

**Spec:** `docs/superpowers/specs/2026-12-15-compliance-mapping-design.md`

## Global Constraints

- Framework ids and versions, exactly: `pci_dss` = "PCI DSS" v4.0.1; `iso27001` = "ISO/IEC 27001" 2022 (Annex A); `nist_800_53` = "NIST SP 800-53" Rev. 5.
- Canonical control id formats: PCI `10.2.1.2`; ISO `A.8.15`; NIST base control `AU-9` (enhancements such as `AC-2(4)` are folded into their base control `AC-2`).
- Explicit rule tag namespaces (case-insensitive): `pci_dss.<id>`, `iso27001.<id>`, `nist.<id>` — e.g. `pci_dss.10.2.1.2`, `iso27001.a.8.15`, `nist.au-9`.
- Basis values: `"explicit"`, `"derived"`, `"both"`. Explicit wins over derived for a single alert; aggregates report `"both"` when a control has both kinds.
- Never claim compliance. UI copy uses "activity related to control" / "detection coverage"; no pass/fail, scores or "% compliant". The page footer reads exactly: `Activity related to a control is not a statement of compliance.`
- No copyrighted standard text: control names in `controls.json` are short names written by us.
- Every data file carries a `_meta` object with `source`, `version`, `license`, and `retrieved` (date).
- Group scoping via `get_scoped_group` on every route, same as `mitre.py`.
- No DB migration; no change under `worker/`.
- Git: identity `-c user.name=adriyansyah-mf -c user.email=adriyansyahmf0@gmail.com`; commit messages end with `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`. Never put server IPs/hostnames in commits. Do not commit `.claude/settings.json` or `.claude/worktrees/`. Work on branch `feat/compliance-mapping` cut from `feature/siem-implementation`; first commit on it is the spec file.

## Review Focus

1. Alerts whose `rule_id` is NULL (UEBA, deleted rules) — must still map via `mitre_techniques`, never crash. Test in Task 3.
2. `mitre_techniques` entries in mixed shapes (`"T1110.003"`, `"T1110.003 - Password Spraying"`, dicts) — use the existing `parse_technique` and still map. Test in Task 3.
3. Sub-technique without its own CTID row (e.g. `T1059.001`) — falls back to parent `T1059`. Test in Task 2.
4. Rule tag with an unknown or malformed control id (`pci_dss.99.9`, `nist.`) — ignored, not shown, no 500. Test in Task 2.
5. Group-scoped user — summary and drill-down only count alerts and rules in their group. Test in Task 4.

---

### Task 1: Control catalog and NIST→ISO / NIST→PCI tables

**Files:**
- Create: `server-api/app/core/compliance/__init__.py` (empty)
- Create: `server-api/app/core/compliance/controls.json`
- Create: `server-api/app/core/compliance/nist_to_iso27001.json`
- Create: `server-api/app/core/compliance/nist_to_pci.json`
- Test: `tests/server-api/test_compliance_data.py`

**Interfaces:**
- Produces: `controls.json` shape:
  ```json
  {"_meta": {...},
   "pci_dss":    {"groups": [{"id": "10", "name": "Log and monitor all access"}], "controls": {"10.2.1.2": {"name": "...", "group": "10"}}},
   "iso27001":   {"groups": [{"id": "A.8", "name": "Technological controls"}], "controls": {"A.8.15": {"name": "Logging", "group": "A.8"}}},
   "nist_800_53":{"groups": [{"id": "AU", "name": "Audit and Accountability"}], "controls": {"AU-9": {"name": "...", "group": "AU"}}}}
  ```
  Groups: PCI requirements 1–12; ISO themes A.5–A.8; NIST families (AC, AT, AU, CA, CM, CP, IA, IR, MA, MP, PE, PL, PM, PS, PT, RA, SA, SC, SI, SR). NIST controls: every base control referenced by Task 2's CTID data and by the two tables here. PCI: at least all sub-requirements in Req 1, 2, 5, 6, 7, 8, 10, 11, 12.10. ISO: all 93 Annex A controls.
- Produces: `nist_to_iso27001.json` and `nist_to_pci.json` shape: `{"_meta": {...}, "map": {"AU-9": ["A.8.15", "A.5.33"]}}` — keys are canonical NIST base ids, values canonical target ids.
- `nist_to_iso27001.json` source: NIST's official SP 800-53 Rev.5 ↔ ISO/IEC 27001:2022 mapping (csrc.nist.gov, public domain). Record URL and version in `_meta`.
- `nist_to_pci.json`: written by us, `_meta.source` = `"ADSIEM mapping"`. Must include at least: AU-2, AU-3, AU-6, AU-9, AU-11, AU-12 → 10.x; AC-2 → 8.2.x / 8.6.x; AC-6 → 7.2.x; AC-7 → 8.3.4; IA-2 → 8.4.x; IA-5 → 8.3.x; SI-3 → 5.2.x / 5.3.x; SI-4 → 10.4.x / 11.5.1; SI-7 → 11.5.2; CM-3 → 6.5.x; CM-7 → 2.2.x; RA-5 → 11.3.x; IR-4/IR-5/IR-6 → 12.10.x; SC-7 → 1.x.

- [ ] **Step 1: Write the failing integrity test** `tests/server-api/test_compliance_data.py`:
  - `test_meta_present`: each of the three files has `_meta` with keys `source, version, license, retrieved`.
  - `test_targets_exist`: every value in `nist_to_iso27001.map` is a key of `controls["iso27001"]["controls"]`; same for PCI; every key of both maps is in `controls["nist_800_53"]["controls"]`.
  - `test_groups_exist`: every control's `group` is in its framework's `groups`.
  - `test_iso_annex_a_complete`: `len(controls["iso27001"]["controls"]) == 93`.
- [ ] **Step 2: Run** `cd server-api && pytest ../tests/server-api/test_compliance_data.py -v` — Expected: FAIL (files missing).
- [ ] **Step 3: Create the four files.**
- [ ] **Step 4: Run the test** — Expected: PASS.
- [ ] **Step 5: Commit** `feat(compliance): control catalog and NIST crosswalk tables`.

---

### Task 2: ATT&CK→NIST data and the mapping module

**Files:**
- Create: `server-api/scripts/build_attack_nist.py`
- Create: `server-api/app/core/compliance/attack_to_nist.json`
- Create: `server-api/app/core/compliance/mapping.py`
- Modify: `server-api/app/core/compliance/controls.json` (add any NIST base controls the CTID data references that Task 1 lacked)
- Test: `tests/server-api/test_compliance_mapping.py`

**Interfaces:**
- `build_attack_nist.py`: downloads the CTID Mappings Explorer NIST 800-53 Rev.5 ↔ ATT&CK JSON (latest ATT&CK version available, Apache-2.0), keeps rows whose `mapping_type` is a mitigation/protection mapping, folds enhancements to base ids, writes `{"_meta": {...}, "map": {"T1110": ["AC-7", "IA-2", ...]}}` with sorted unique values. Run once by hand; its output is committed. No runtime network access.
- Produces in `mapping.py`:
  ```python
  FRAMEWORKS: dict[str, dict]  # {"pci_dss": {"name": "PCI DSS", "version": "4.0.1"}, "iso27001": {...}, "nist_800_53": {...}}
  def catalog(framework: str) -> dict          # controls.json[framework]; KeyError for unknown
  def normalize_nist(raw: str) -> str | None   # "ac-2(4)" -> "AC-2"; invalid -> None
  def explicit_controls(tags: list[str] | None) -> dict[str, set[str]]
      # {"pci_dss": {...}, "iso27001": {...}, "nist_800_53": {...}}; unknown ids dropped
  def derived_controls(techniques: list) -> dict[str, set[str]]
      # technique entries in any shape accepted by app.core.mitre_tactics.parse_technique;
      # technique -> NIST (parent fallback) -> ISO and PCI via the Task 1 tables; NIST set included
  def controls_for_alert(mitre_techniques: list | None, rule_tags: list[str] | None) -> dict[str, dict[str, str]]
      # {"pci_dss": {"10.2.1.2": "explicit", "8.3.4": "derived"}, ...}; explicit wins
  ```
  All JSON loaded once (`functools.cache`).

- [ ] **Step 1: Write the build script and run it**; commit-ready `attack_to_nist.json` exists, `_meta.version` names the ATT&CK and CTID release.
- [ ] **Step 2: Write failing tests** in `tests/server-api/test_compliance_mapping.py`:
  ```python
  def test_normalize_nist():
      assert normalize_nist("ac-2(4)") == "AC-2"
      assert normalize_nist("AU-9") == "AU-9"
      assert normalize_nist("") is None and normalize_nist("xx") is None

  def test_explicit_tags_parsed_case_insensitive():
      got = explicit_controls(["attack.t1070", "PCI_DSS.10.2.1.2", "iso27001.a.8.15", "nist.au-9"])
      assert got["pci_dss"] == {"10.2.1.2"} and got["iso27001"] == {"A.8.15"} and got["nist_800_53"] == {"AU-9"}

  def test_unknown_explicit_ids_dropped():
      got = explicit_controls(["pci_dss.99.9", "nist.", "iso27001.a.99.1"])
      assert all(not s for s in got.values())

  def test_subtechnique_falls_back_to_parent():
      assert derived_controls(["T1059.001"])["nist_800_53"] == derived_controls(["T1059"])["nist_800_53"] != set()

  def test_derived_reaches_all_frameworks():
      got = derived_controls(["T1110"])
      assert "AC-7" in got["nist_800_53"] and got["iso27001"] and "8.3.4" in got["pci_dss"]

  def test_explicit_wins():
      got = controls_for_alert(["T1110"], ["pci_dss.8.3.4"])
      assert got["pci_dss"]["8.3.4"] == "explicit"

  def test_no_input():
      assert controls_for_alert(None, None) == {"pci_dss": {}, "iso27001": {}, "nist_800_53": {}}
  ```
  Plus `test_ctid_targets_in_catalog`: every NIST id in `attack_to_nist.json` is in `catalog("nist_800_53")["controls"]`.
- [ ] **Step 3: Run** `cd server-api && pytest ../tests/server-api/test_compliance_mapping.py -v` — Expected: FAIL (import error).
- [ ] **Step 4: Implement `mapping.py`.**
- [ ] **Step 5: Run Task 1 and Task 2 tests** — Expected: PASS.
- [ ] **Step 6: Commit** `feat(compliance): ATT&CK to NIST data and alert-to-control mapping`.

---

### Task 3: Summary and drill-down service

**Files:**
- Create: `server-api/app/services/compliance.py`
- Test: `tests/server-api/test_compliance_service.py`

**Interfaces:**
- Consumes: Task 2 `controls_for_alert`, `explicit_controls`, `derived_controls`, `catalog`, `FRAMEWORKS`.
- Produces (pure functions, no DB):
  ```python
  @dataclass
  class AlertRow: id: str; title: str; severity: str; created_at: datetime; mitre_techniques: list; rule_id: str | None
  @dataclass
  class RuleRow: id: str; title: str; source: str; is_enabled: bool; tags: list[str]; mitre_tags: list[str]

  def summarize(framework: str, alerts: list[AlertRow], rules: list[RuleRow], period_days: int) -> dict
  def control_detail(framework: str, control_id: str, alerts: list[AlertRow], rules: list[RuleRow], limit: int = 50) -> dict
  ```
  `summarize` return shape (spec): `{framework, name, version, period_days, totals: {controls_total, controls_with_activity, controls_with_rules, alerts_mapped}, groups: [{group, name, controls: [{id, name, alerts, rules, basis}]}]}`. Groups in catalog order; controls sorted by `-alerts, -rules, id`; every catalog control listed (zero rows included); `basis` is `null` for a control with no alert and no rule. Alert tags come from its rule's `tags` (lookup by `rule_id` in `rules`); an alert whose rule is missing uses its techniques only. `rules` counts only `is_enabled` rules, basis from `explicit_controls(tags)` vs `derived_controls(mitre_tags)`.
  `control_detail` return: `{framework, control: {id, name, group}, alerts: [{id, title, severity, created_at, basis}] newest first, max limit, rules: [{id, title, source, basis}]}`; raises `KeyError` for unknown framework or control.

- [ ] **Step 1: Write failing tests:**
  - `test_summary_lists_all_catalog_controls`: empty input → `totals.controls_total == len(catalog(fw)["controls"])`, `controls_with_activity == 0`.
  - `test_alert_without_rule_maps_via_techniques`: one `AlertRow(rule_id=None, mitre_techniques=["T1110"])` → `pci_dss` control `8.3.4` has `alerts == 1`, `basis == "derived"`.
  - `test_technique_entry_shapes`: `mitre_techniques=["T1110 - Brute Force"]` and `[{"id": "T1110"}]` both count toward `AC-7` (NIST).
  - `test_explicit_and_derived_become_both`: alert A via rule tagged `pci_dss.8.3.4`, alert B with technique only → `8.3.4` basis `"both"`, alerts 2.
  - `test_disabled_rules_not_counted`.
  - `test_detail_newest_first_and_limit`: 60 matching alerts → 50 returned, first is newest.
  - `test_unknown_framework_and_control_raise_keyerror`.
- [ ] **Step 2: Run** `pytest ../tests/server-api/test_compliance_service.py -v` — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** — Expected: PASS.
- [ ] **Step 5: Commit** `feat(compliance): framework summary and control drill-down service`.

---

### Task 4: API routes

**Files:**
- Create: `server-api/app/api/routes/compliance.py`
- Modify: `server-api/app/main.py` (import and include `compliance_router` next to `mitre_router`, line ~64 and ~810)
- Test: `tests/server-api/test_compliance_route.py`

**Interfaces:**
- Consumes: Task 3 `summarize`, `control_detail`, `AlertRow`, `RuleRow`; Task 2 `FRAMEWORKS`.
- Produces, `APIRouter(prefix="/api/compliance", tags=["compliance"])`, all with `get_current_user` and `get_scoped_group`:
  - `GET /frameworks` → `[{"id", "name", "version"}]` in order pci_dss, iso27001, nist_800_53.
  - `GET /{framework}/summary?days=30` (`ge=1, le=365`) → `summarize(...)`.
  - `GET /{framework}/controls/{control_id}?days=30` → `control_detail(...)`.
  - Unknown framework or control → 404. Alerts selected with `Alert.created_at >= since` plus group filter; rules with group filter (same as `mitre.py /coverage`).
- A helper `async def _load(db, group_filter, days) -> tuple[list[AlertRow], list[RuleRow]]` does both queries.

- [ ] **Step 1: Write failing tests** with FastAPI `TestClient` and dependency overrides for `get_db`, `get_current_user`, `get_scoped_group`; monkeypatch `_load` to return fixtures:
  - `test_frameworks_list` — three ids in order.
  - `test_summary_ok_and_days_bounds` — 200 for `days=30`; 422 for `days=0` and `days=366`.
  - `test_unknown_framework_404`, `test_unknown_control_404`.
  - `test_group_filter_passed_to_loader` — override `get_scoped_group` → `"g1"`; assert `_load` called with `group_filter == "g1"`.
- [ ] **Step 2: Run** `pytest ../tests/server-api/test_compliance_route.py -v` — Expected: FAIL.
- [ ] **Step 3: Implement route and register it.**
- [ ] **Step 4: Run** — Expected: PASS. Also run `pytest ../tests/server-api/test_mitre_coverage.py -v` — still PASS.
- [ ] **Step 5: Commit** `feat(compliance): /api/compliance routes`.

---

### Task 5: Compliance on alert detail

**Files:**
- Modify: `server-api/app/schemas/schemas.py:737` (`AlertDetailOut`: add `compliance: dict[str, dict[str, str]] = {}`)
- Modify: `server-api/app/api/routes/alerts.py` (`get_alert`, after the MITRE block ~line 162: `out.compliance = controls_for_alert(techniques, rule.tags if rule else None)` — reuse the merged `techniques` list so UEBA techniques count)
- Modify: `dashboard/src/types/index.ts` (alert detail type: `compliance?: Record<string, Record<string, 'explicit' | 'derived'>>`)
- Modify: `dashboard/src/components/AlertDetailView.tsx` (a "Compliance" section after the MITRE block ~line 240: one row per framework with chips; explicit chips filled, derived outlined; each chip links to `/compliance?fw=<id>&control=<id>`; section hidden when all three are empty; show at most 8 chips per framework then "+N more")
- Test: `tests/server-api/test_compliance_mapping.py` (add `test_alert_detail_schema_has_compliance`: `AlertDetailOut.model_fields["compliance"].default == {}`)

- [ ] **Step 1: Add the failing schema test; run; FAIL.**
- [ ] **Step 2: Implement backend + frontend.**
- [ ] **Step 3: Verify** — pytest for the file PASS; `cd dashboard && npx tsc --noEmit && npm run build` PASS.
- [ ] **Step 4: Commit** `feat(compliance): compliance controls on alert detail`.

---

### Task 6: Compliance page

**Files:**
- Create: `dashboard/src/pages/CompliancePage.tsx`
- Modify: `dashboard/src/App.tsx` (route `/compliance`)
- Modify: `dashboard/src/components/AppSidebar.tsx:60-63` (add `{ to: '/compliance', label: 'Compliance' }` to the `intel` group after MITRE coverage)

**Interfaces:**
- Consumes: Task 4 endpoints via `api` from `@/api/client`, TanStack Query; canvas components (`CanvasHeader`, `CanvasPage`, `Empty`, `Seg`) as in `MitreHeatmapPage.tsx`.
- URL state: `fw` (default `pci_dss`), `days` (default `30`, options `[7, 30, 90, 180, 365]`), `control` (opens drawer). Reload keeps them.
- Layout per spec sketch: framework tabs (`PCI DSS v4.0.1`, `ISO 27001:2022`, `NIST 800-53 Rev.5`), three tiles (`Controls with activity  X / total`, `Controls with detection rules  X / total`, `Alerts mapped`), collapsible groups (groups with activity expanded by default), rows `id · name · N alerts · N rules · basis badge`, filter toggle "Only controls with activity". Footer copy exactly as Global Constraints.
- Drawer for `control`: alerts list (link `/alerts/<id>`), rules list (link to the rule editor route used by `RulesPage`), basis badges, "ADSIEM mapping" note when framework is `pci_dss`.
- Export menu: JSON (summary as returned) and CSV with header `framework,group,control_id,control_name,alerts,rules,basis`, filename `compliance-<fw>-<days>d.<ext>`; CSV fields quoted when they contain `,` `"` or newline.

- [ ] **Step 1: Implement page, route, sidebar link.**
- [ ] **Step 2: Verify** — `cd dashboard && npx tsc --noEmit && npm run build` PASS.
- [ ] **Step 3: Manual check on the dev stack:** all three tabs show groups and tiles; `days` switch refetches; clicking a control opens drawer and the URL gets `control=`; reload restores tab, days and drawer; CSV opens in a spreadsheet with correct columns; a chip on alert detail lands on the right tab and drawer.
- [ ] **Step 4: Commit** `feat(compliance): Compliance page with framework tabs, drill-down and export`.

---

### Task 7: Explicit tags on key custom rules

**Files:**
- Modify: 20–30 files in `rules/` (add tags to the existing `tags:` list; do not change detection logic). Start from the spec's candidate list; include FIM rules (`grep -l "fim\|file_integrity" rules/*.yaml`) and `win_admin_group_member_added.yaml`. Each tagged rule gets at least one tag per framework.
- Test: `tests/server-api/test_compliance_rule_tags.py`

- [ ] **Step 1: Write the failing test** `test_rule_compliance_tags_known`: for every `rules/*.yaml`, every tag starting with `pci_dss.`, `iso27001.` or `nist.` resolves via `explicit_controls([tag])` to a non-empty set; and `test_seed_rules_tagged`: at least 20 rule files carry at least one tag in each of the three namespaces. Run — FAIL on the second test.
- [ ] **Step 2: Add tags.** Prefer PCI Req 10 (logging/monitoring) and Req 8 (auth) sub-requirements; ISO A.8.15/A.8.16/A.5.15–A.5.18/A.8.7; NIST AU/AC/IA/SI.
- [ ] **Step 3: Run** — PASS. Also `pytest ../tests/server-api -k "rule and not int" -q` to confirm rule loading tests still pass.
- [ ] **Step 4: Commit** `feat(compliance): explicit compliance tags on key detection rules`.

---

### Task 8: Verify the whole branch

- [ ] **Step 1:** `cd server-api && pytest ../tests/server-api/test_compliance_data.py ../tests/server-api/test_compliance_mapping.py ../tests/server-api/test_compliance_service.py ../tests/server-api/test_compliance_route.py ../tests/server-api/test_compliance_rule_tags.py ../tests/server-api/test_mitre_coverage.py -v` — all PASS.
- [ ] **Step 2:** `cd dashboard && npx tsc --noEmit && npm run build` — PASS.
- [ ] **Step 3:** `grep -rn "compliant" dashboard/src/pages/CompliancePage.tsx dashboard/src/components/AlertDetailView.tsx` — only the footer sentence ("not a statement of compliance") may match; no "% compliant", "pass", "fail" labels.
- [ ] **Step 4: Report** which checks ran and their output. Do not push, open a PR or deploy without the user's go-ahead.
