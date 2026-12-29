# Task 10 report: API fields and dashboard

## Server
- `InvestigationOut` (server-api/app/api/routes/investigations.py) now has `mode`, `trigger_alert_id`, `gate`, `incident_report`. The detail, list, cancel and budget routes share it, so all return the fields.
- Test `test_investigation_detail_returns_mode_gate_and_incident_report` (int): an autonomous confirmed row returns the four fields, a manual row returns mode "manual", gate None. Its proposed action (no message_id, no requester) is listed by the chat route with status `proposed`.
- Routes are called as functions in these int tests, so response_model is not applied; the test serialises with `InvestigationOut.model_validate(...)` in a fresh session (a first version passed without any implementation, so it was corrected).
- TDD: RED = KeyError 'mode' (implementation reverted via git checkout); GREEN = 1 passed. Command: `$PY -m pytest tests/server-api/test_investigator.int.py -k mode_gate`.
- slowapi not installed; `app.main` not needed: the test calls the router functions directly like the existing int tests.

## Dashboard
- AiInvestigationPanel.tsx: "autonomous" pill; "Autonomous gate" box (passed, or each failure code in plain words from the one constant `GATE_FAILURE`, covering all 10 codes emitted by `evaluate_gate`: no_report, report_not_true_positive, no_panel, reviewer_missing, reviewer_not_true_positive, confidence_below_floor, open_challenges, unverified_claims, no_cited_claims, no_hunter_evidence; unknown code falls back to the raw code); "Incident report" rendered through the existing `MarkdownNote`; timeline lines for `hunter_started`, `hunter_finished`, `knowledge_draft` (`warning` already rendered); hunter `tool` steps carry a "Hunter" pill.
- useInvestigationLedger.ts: `'hunter'` added to both source types; InvestigationLedger.tsx shows a "Hunter" tag on hunter actions.
- Proposed actions: InvestigationChat.tsx already lists actions with no message_id (or unknown message) under "Other proposals" using the same approve/reject card; no change needed. Server decide() only reads requested_by for display (None handled). The chat tab shows only when the run is not active, which is when autonomous proposals exist.
- SettingsPage.tsx: the page renders every `ai_` key in the AI section automatically, but selects need CHOICE_KEYS. Added labels, hints and choices for `ai_autonomous_soc_enabled` (false/true, default false from server defaults in main.py) and `ai_autonomous_min_severity` (info/low/medium/high/critical, all in the server's SEVERITY_RANK). Uses the existing settings API and permission.

## Verification
- `npm ci` then `npm run build` (tsc -b && vite build) in dashboard/: clean, built in ~6.5 s (only a pre-existing rolldown directive warning from node_modules). No lint script exists in package.json.
- `pytest tests/server-api/test_investigator.int.py`: 27 passed, 5 failed, all known env failures: test_malwarebazaar_defaults_require_opt_in_and_mask_the_key (slowapi), test_a_lost_lease_stops_this_copy_without_finishing_the_run, test_commands_wait_for_an_analyst (flaky clock), the two yara tests (yara_rules.py unreadable). No other failure.
- Brief Step 5 (manual dev-stack check) was NOT done; covered by the int test above.
