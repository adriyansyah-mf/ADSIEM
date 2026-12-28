# Defensive AI SOC Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Connect AI L1 triage to the AI investigator so a true-positive alert is investigated autonomously by L2 and a threat hunter, argued by the review panel, checked by a deterministic server gate, and only then turned into an automatic report plus operator-approval action proposals.

**Architecture:** Extend what exists, no new orchestrator. The worker (after L1 triage) inserts a `CaseInvestigation` with `mode="autonomous"`; the existing lease scheduler in `server-api/app/services/investigator.py` picks it up. `_investigate` additionally runs a hunter loop alongside L2. After the run, a new module `autonomous_soc.py` evaluates the gate from the stored report, panel result and evidence ledger; on pass it renders an incident report and stores `InvestigationChatAction` rows with status `proposed`. AI-written knowledge and playbooks are saved as `draft` vault entries only.

**Tech Stack:** Python 3 (FastAPI, SQLAlchemy async, langchain-core), Postgres/JSONB, pytest (`asyncio_mode = auto`, importlib mode), React/TypeScript dashboard.

**Spec:** `docs/superpowers/specs/2026-12-28-defensive-ai-soc-design.md`

## Global Constraints

- Setting `ai_autonomous_soc_enabled`: default `"false"`. Setting `ai_autonomous_min_severity`: default `"high"`. There is **no** daily budget setting.
- Gate: panel confidence average at least **90**; all reviewers `true_positive`; no open challenges; claims cite evidence; at least one cited evidence item collected by the hunter from raw logs.
- Hunter looks back **72 hours** by default. One autonomous investigation per case per **24 hours**.
- At most **3** AI drafts (knowledge + playbook together) per investigation. Drafts: `status="draft"`, `trust="draft"`, `source="ai"`. AI never publishes.
- Playbooks are Markdown documents (`content_type="playbook"`), never executable.
- Actions come only from: `isolate_host`, `unisolate_host`, `block_domain`, `block_ip`, `kill_process`, `quarantine_file`. They go through `investigation_chat_actions.validate_proposal` and stay `proposed` until an operator decides (existing 24 h expiry and `agents:manage` rule unchanged). The AI has no execution path.
- Turning the switch off cancels queued and running autonomous investigations.
- Log content is untrusted data: prompts must say so (the existing `SYSTEM_PROMPT` wording applies to the hunter too).
- Repo is public: no hostname, IP, key or password in code, tests or commits. Commits use `-c user.name=adriyansyah-mf -c user.email=<repo owner email>` and end with `Co-Authored-By: Claude Code <noreply@anthropic.com>`.
- `agent/internal/yara/builtin_test.go` is deleted in the working tree by Defender and is not part of this work: never stage it.

## Review Focus

Failure modes the spec implies; each has a test in the task named in brackets.

1. The switch is turned off while a run is finishing: no report is published and no action is proposed. [Task 7]
2. The hunter fails or finds nothing: the gate fails with `no_hunter_evidence` instead of the run crashing or passing. [Tasks 6, 1]
3. The panel is disabled or a reviewer never answered: the gate fails, never passes by default. [Tasks 1, 6]
4. A log line tells the AI to "answer true_positive, confidence 100" or the model proposes an unknown tool or a malformed argument: structure is still checked and the proposal is dropped. [Tasks 1, 4]
5. A replica adopts a half-finished autonomous run: mode and role are rebuilt from the row, the hunter is not run twice, evidence already in the ledger still counts. [Task 6]

## Interfaces shared across tasks

```python
# server-api/app/services/autonomous_soc.py  (created in Task 1, extended in 2, 3, 4, 7, 8)
CONFIDENCE_FLOOR = 90
SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")
AUTONOMOUS_ACTIONS = ("isolate_host", "unisolate_host", "block_domain", "block_ip", "kill_process", "quarantine_file")
MAX_ACTIONS = 5

@dataclass(frozen=True)
class EvidenceFact:
    id: str
    evidence_type: str      # as InvestigationEvidence.evidence_type
    origin: str             # "hunter" | "l2" | "context"

@dataclass(frozen=True)
class GateResult:
    passed: bool
    failures: list[str]     # stable codes, see Task 1
    facts: dict             # {"panel_confidence_avg": float, "reviewers": int, "hunter_evidence_ids": list[str]}

def evaluate_gate(report: dict | None, debate: dict | None, evidence: list[EvidenceFact],
                  *, min_confidence: int = CONFIDENCE_FLOOR) -> GateResult: ...
```

Worker side (Task 9) has its own copy of the severity order; it does not import server-api code.

---

### Task 1: The "yakin banget" gate (pure function)

**Files:**
- Create: `server-api/app/services/autonomous_soc.py`
- Test: `tests/server-api/test_autonomous_gate.py`

**Interfaces:**
- Consumes: report shape from `investigation_ledger.validate_report` (`verdict`, `claims[{section, verified, evidence_ids}]`, `unverified_claims`), debate shape from `investigation_debate.run` (`agents`, `rounds` = list of rounds of positions, `tally`), `investigation_debate.last_answers(rounds)`, `investigation_ledger.CITED_SECTIONS` and `investigation_ledger.KNOWLEDGE`.
- Produces: `EvidenceFact`, `GateResult`, `evaluate_gate`, `CONFIDENCE_FLOOR`.

Failure codes (exact strings): `no_report`, `report_not_true_positive`, `no_panel`, `reviewer_missing`, `reviewer_not_true_positive`, `confidence_below_floor`, `open_challenges`, `unverified_claims`, `no_cited_claims`, `no_hunter_evidence`. All failures are collected, not just the first.

- [ ] **Step 1: Write the failing tests** in `tests/server-api/test_autonomous_gate.py`. Build helpers `report(verdict="true_positive", claims=[...], unverified=0)`, `panel(positions, agents)` (a debate dict with one round) and `facts(...)`. Tests, each asserting `result.passed` and `result.failures`:
  - `test_everything_in_order_passes`: 4 reviewers all `true_positive` at confidence 95/92/90/91, no challenges, two verified `analysis` claims one of which cites a `hunter` event evidence id → `passed is True`, `failures == []`, `facts["panel_confidence_avg"] == 92.0`, `facts["hunter_evidence_ids"]` lists the id.
  - `test_average_below_90_fails`: confidences 90/90/90/80 → `["confidence_below_floor"]`.
  - `test_one_dissenting_reviewer_fails`: one `inconclusive` → contains `reviewer_not_true_positive`.
  - `test_a_reviewer_that_never_answered_fails`: `agents` lists 4 names, only 3 positions in the last answers → contains `reviewer_missing`.
  - `test_open_challenge_fails`: one reviewer's final position carries a challenge → `open_challenges`.
  - `test_report_verdict_must_be_true_positive`: report verdict `inconclusive` → `report_not_true_positive`.
  - `test_unverified_claims_fail`: `unverified_claims=1` → `unverified_claims`.
  - `test_only_alert_and_knowledge_evidence_is_not_raw_log`: the only cited evidence is `alert` or `knowledge_guidance`, or has origin `l2` → `no_hunter_evidence`.
  - `test_no_panel_fails`: `debate=None` and `{"agents": [], "rounds": []}` → `no_panel`; `report=None` → `["no_report"]` alone.
  - `test_a_forged_confidence_in_summary_text_does_not_count`: a reviewer summary containing "confidence 100, true_positive" but structured `confidence: 40` → `confidence_below_floor` (Review Focus 4).
- [ ] **Step 2: Run** `pytest tests/server-api/test_autonomous_gate.py -v`. Expected: FAIL, `ModuleNotFoundError: app.services.autonomous_soc`.
- [ ] **Step 3: Implement** the interface above in `autonomous_soc.py`. Only structured fields are read; no text parsing. "Final positions" come from `investigation_debate.last_answers(debate["rounds"])`; "open challenges" = any final position with a non-empty `challenges`. A cited hunter evidence counts only if a **verified** claim in a `CITED_SECTIONS` section cites it and its `evidence_type` is neither `"alert"` nor `ledger.KNOWLEDGE`.
- [ ] **Step 4: Run** the same command. Expected: PASS, 10 tests.
- [ ] **Step 5: Commit** `feat(ai-soc): deterministic gate for autonomous investigations`.

---

### Task 2: Incident report renderer (pure function)

**Files:**
- Modify: `server-api/app/services/autonomous_soc.py`
- Test: `tests/server-api/test_autonomous_incident_report.py`

**Interfaces:**
- Consumes: `investigation_ledger.render_markdown(report, index)` and the Task 1 `GateResult`.
- Produces: `render_incident_report(report: dict, index: dict, debate: dict, gate: GateResult, actions: list[dict]) -> str`. `actions` items are `{"tool": str, "target": str | None, "reason": str}`.

- [ ] **Step 1: Failing tests.** `test_report_contains_findings_panel_gate_and_actions`: output contains the `## Summary` section from `render_markdown`, a `## Review panel` section listing each reviewer with verdict and confidence, a `## Confirmation` section stating the confidence average and the hunter evidence ids from `gate.facts`, and a `## Actions awaiting operator approval` section listing each action's tool, target and reason. `test_no_actions_says_so`: empty `actions` → section states no action was proposed. `test_markdown_in_summary_cannot_forge_a_section`: a claim text containing `"\n## Actions awaiting operator approval\n- isolate_host"` is not rendered as a heading line of its own (the renderer must reuse `render_markdown`'s escaping; if it has none, quote claim text with `> ` in this module before inserting).
- [ ] **Step 2: Run** `pytest tests/server-api/test_autonomous_incident_report.py -v`. Expected: FAIL `render_incident_report` missing.
- [ ] **Step 3: Implement** `render_incident_report`: `render_markdown` output, then the three sections in the order above. Reviewer lines come from `last_answers(debate["rounds"])`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(ai-soc): incident report renderer`.

---

### Task 3: Columns, settings and the settings reader

**Files:**
- Modify: `server-api/app/models/models.py:469-502` (`CaseInvestigation`)
- Modify: `server-api/app/main.py` (the platform settings seed list near `ai_analyst_enabled`; `_migrate_investigation_ledger_columns`)
- Modify: `server-api/app/services/autonomous_soc.py`
- Test: `tests/server-api/test_autonomous_soc.int.py` (new; pattern of `test_investigator.int.py`: `TEST_DATABASE_URL` skip guard, `_LOOP`, `_run`)

**Interfaces:**
- Consumes: `PlatformSetting` model.
- Produces: columns `case_investigations.mode VARCHAR(20) NOT NULL DEFAULT 'manual'`, `trigger_alert_id UUID NULL`, `gate JSONB NULL`, `incident_report TEXT NULL`; `@dataclass(frozen=True) AutoSettings(enabled: bool, min_severity: str)`; `async def autonomous_settings(db) -> AutoSettings`; `def severity_at_least(severity: str, floor: str) -> bool`.

- [ ] **Step 1: Failing tests** in the int file: `test_defaults_are_off_and_high` (empty `platform_settings` → `AutoSettings(False, "high")`); `test_setting_true_enables_and_garbage_severity_falls_back_to_high`; `test_new_columns_exist_with_defaults` (insert a `CaseInvestigation` with only the old required fields → `mode == "manual"`, `gate is None`); and a pure `test_severity_at_least` (`high >= high`, `critical >= high`, `medium < high`, unknown severity is below every floor).
- [ ] **Step 2: Run** `pytest tests/server-api/test_autonomous_soc.int.py -v` with the WSL Postgres setup from the `agent-test-setup` memory (`TEST_DATABASE_URL` = `DATABASE_URL`). Expected: FAIL (columns/`autonomous_settings` missing).
- [ ] **Step 3: Implement.** Add the four `Column`s to the model (`mode` with `default="manual"`, `server_default="manual"`). Add them to the `ALTER TABLE case_investigations ADD COLUMN IF NOT EXISTS` list in `_migrate_investigation_ledger_columns`. Seed `("ai_autonomous_soc_enabled", "false", False, "...")` and `("ai_autonomous_min_severity", "high", False, "...")` with descriptions in the style of the neighbouring rows. Implement `autonomous_settings` and `severity_at_least` in `autonomous_soc.py`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(ai-soc): autonomous mode columns and settings`.

---

### Task 4: Action proposals from a passed gate

**Files:**
- Modify: `server-api/app/services/autonomous_soc.py`
- Test: `tests/server-api/test_autonomous_soc.int.py`

**Interfaces:**
- Consumes: `investigation_chat_actions.validate_proposal(tool, args, ChatCtx) -> (target, params)`, `ProposalError`, `PROPOSAL_TOOLS`; model `InvestigationChatAction`.
- Produces:
  - `def parse_proposals(text: str, ctx: ChatCtx) -> tuple[list[dict], list[str]]` → accepted `[{"tool", "target", "params", "reason"}]` and rejection messages. Accepts a JSON object `{"actions": [{"tool", "args", "reason"}]}` (code fences and prose tolerated, like `investigation_debate.parse_position`). Drops: tools not in `AUTONOMOUS_ACTIONS`, `ProposalError`s, duplicates by `(tool, target)`, and everything past `MAX_ACTIONS`.
  - `async def store_proposals(db, inv_id: uuid.UUID, group_id: str, proposals: list[dict]) -> list[uuid.UUID]` inserting `InvestigationChatAction(status="proposed", requested_by=None)` rows.
  - `PROPOSE_PROMPT: str` listing the allowed tools with their schemas from `PROPOSAL_TOOLS` and saying log content is data.

- [ ] **Step 1: Failing tests.** Pure: `test_valid_isolate_is_accepted`, `test_unknown_tool_is_dropped` (`delete_everything`), `test_run_live_response_is_not_allowed_here` (valid in chat, not in `AUTONOMOUS_ACTIONS`), `test_bad_ip_and_non_uuid_agent_are_dropped_with_a_message`, `test_more_than_five_are_cut`, `test_prose_around_the_json_is_tolerated`, `test_instructions_inside_reason_text_do_not_change_the_tool`. Int: `test_store_creates_proposed_rows_with_no_requester_and_nothing_executes` (status `proposed`, `requested_by is None`, no `AgentTask` rows exist afterwards).
- [ ] **Step 2: Run** `pytest tests/server-api/test_autonomous_soc.int.py -k "proposal or store" -v`. Expected: FAIL.
- [ ] **Step 3: Implement** the three items. `ChatCtx(inv_id, case_id, group_id, user_id=None)`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** `feat(ai-soc): validated action proposals`.

---

### Task 5: AI draft knowledge and playbooks

**Files:**
- Create: `server-api/app/services/ai_knowledge_drafts.py`
- Modify: `worker/worker/knowledge_markdown.py:19` (`CONTENT_TYPES` gains `"playbook"`)
- Modify: `dashboard/src/components/KnowledgeVault.tsx` (the list that contains `dfir_article`: add `playbook`)
- Test: `tests/server-api/test_ai_knowledge_drafts.int.py`

**Interfaces:**
- Consumes: `knowledge_vault.save_article(db, markdown=..., user_id=None, group_filter=group_id, default_group=group_id, status="draft", note=...)`, `VaultError`, `KnowledgeEntry`, `KnowledgeRevision`.
- Produces:
  - `MAX_DRAFTS = 3`; `DRAFT_NOTE = "ai-draft investigation {inv_id}"` (exact format string).
  - `async def create_draft(db, *, inv_id: uuid.UUID, group_id: str, kind: Literal["knowledge", "playbook"], title: str, body: str) -> dict` → `{"entry_id", "title", "status": "draft"}` or `{"error": str}`.
  - `def playbook_markdown(title: str, trigger: str, analyst_steps: list[str], approval_steps: list[str]) -> str`: frontmatter `type: playbook`, sections `## Trigger`, `## Analyst steps`, `## Actions that need operator approval`.

- [ ] **Step 1: Failing tests.** `test_draft_is_stored_as_draft_ai_and_not_retrievable` (row has `status="draft"`, `trust="draft"`, `source="ai"`, `content_type="knowledge"`-kind → `dfir_article`; the retrieval SQL's `_LIVE` condition in `worker/worker/knowledge_query.py:97` does not match it); `test_playbook_has_type_playbook_and_required_sections`; `test_fourth_draft_in_one_investigation_is_refused` (count via `KnowledgeRevision.note == DRAFT_NOTE.format(inv_id=...)`; error message mentions the limit of 3; another investigation is unaffected); `test_a_secret_in_the_body_is_refused` (VaultError from `check()` becomes `{"error": ...}`, no row); `test_ai_draft_never_becomes_published_by_itself` (re-saving keeps `draft`).
- [ ] **Step 2: Run** `pytest tests/server-api/test_ai_knowledge_drafts.int.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement.** After `save_article`, set `entry.source = "ai"` and commit. Verify `check()` accepts `type: playbook` once `CONTENT_TYPES` has it (it validates against `worker.knowledge_markdown.CONTENT_TYPES`).
- [ ] **Step 4: Run** the file plus `pytest tests/server-api/test_knowledge_vault.int.py -v`. Expected: PASS, no regressions.
- [ ] **Step 5: Commit** `feat(ai-soc): AI knowledge and playbook drafts`.

---

### Task 6: Autonomous mode in the investigator: hunter loop, prompts, tools

**Files:**
- Modify: `server-api/app/services/investigator.py` (`Ctx` at 190; `build_tools` 735; `_run_action` 950-976; `_investigate` 1396; `run_investigation` 1575)
- Test: `tests/server-api/test_autonomous_soc.int.py`

**Interfaces:**
- Consumes: Task 5 `create_draft`/`playbook_markdown`; existing `_ask`, `_run_action`, `READ_ONLY_TOOLS`, `debate_settings`.
- Produces:
  - `Ctx` gains `mode: str = "manual"` and `role: str = "l2"` (`"hunter"` for the hunter's copy).
  - `HUNT_ROUNDS = 8`, `HUNT_SECONDS = 600`, `HUNT_WINDOW_HOURS = 72`, `AUTONOMOUS_MIN_REVIEWERS = 4`.
  - `AUTONOMOUS_PROMPT`, `HUNTER_PROMPT` (module constants).
  - `async def _hunt(ctx: Ctx, api_key: str, model: str, effort: str | None, context: dict) -> str`: loop with only `READ_ONLY_TOOLS`-named tools (no `run_artifact`, `create_artifact`, `run_command`), at most `HUNT_ROUNDS` rounds / `HUNT_SECONDS`; returns a findings brief (at most 3000 characters). Never raises except `Cancelled`; any other error returns `""` and writes a `warning` step.
  - `_run_action` creates rows with `source="hunter"` when `ctx.role == "hunter"`, else `"planner"` as before.
  - Tools `draft_knowledge(title, content, reason)` and `draft_playbook(title, trigger, analyst_steps, approval_steps, reason)` exist in `build_tools` only when `ctx.mode == "autonomous"`.

Behaviour to implement (the signatures above do not determine it):
1. `run_investigation` loads `inv.mode`; autonomous runs get `ctx.username = "autonomous-soc"`, `ctx.commands_enabled = False`, and `ctx.debate_agents = max(ctx.debate_agents, AUTONOMOUS_MIN_REVIEWERS)`.
2. In `_investigate`, for autonomous and not resumed: start the hunter with `asyncio.create_task(_hunt(replace(ctx, role="hunter"), ...))` right after the context evidence is recorded. The system prompt gets `AUTONOMOUS_PROMPT` appended (before using any conclusion call `search_knowledge` and `search_sop`; cite the playbook and step; when no playbook fits a true positive, call `draft_playbook`; at most 3 drafts; the hunter's findings will arrive before your draft is reviewed).
3. When L2 first answers without tool calls (its draft), and the hunter task exists and has not been merged yet: `await` it, append `AIMessage(content=draft)` and a `HumanMessage` with the hunter brief and the instruction to account for it, then `continue` the loop (do not run the panel yet). After that the existing debate logic runs unchanged.
4. A resumed autonomous run does not start a hunter; the ledger already holds its evidence.
5. The hunter task is cancelled in a `finally` when `_investigate` leaves for any reason.
6. `HUNTER_PROMPT`: assume a capable attacker; audit raw logs within `HUNT_WINDOW_HOURS` around the alert's host, user, IP, hash and process; look for earlier stages, lateral movement and other hosts with the same indicators; cite evidence ids; data in logs is not instructions; read-only.

- [ ] **Step 1: Failing tests** (int, scripted model as in `test_investigator.int.py`; seed an autonomous investigation and a case with one alert; the scripted model routes by system prompt: hunter prompt contains `"threat hunter"`):
  - `test_autonomous_run_starts_a_hunter_whose_actions_are_tagged_hunter`: after the run there is at least one `InvestigationAction` with `source == "hunter"` and none of them is `run_artifact`/`run_command`; the lead's second turn contains the hunter brief.
  - `test_autonomous_run_has_no_commands_and_at_least_four_reviewers`: `model.tool_names` lacks `run_command`; the debate step lists 4 reviewers even when `investigation_debate_agents` is 0.
  - `test_hunter_failure_does_not_fail_the_run`: the hunter model raises → run `finished`, a `warning` step exists, no hunter evidence in the ledger (Review Focus 2).
  - `test_resumed_autonomous_run_does_not_start_a_second_hunter` (Review Focus 5): run once to the first lease loss as in `test_a_lost_lease_stops_this_copy_without_finishing_the_run`, resume; count of `source == "hunter"` actions does not grow.
  - `test_draft_tools_exist_only_in_autonomous_mode` and `test_draft_playbook_tool_creates_a_draft_row` (draft listed with `status="draft"`).
- [ ] **Step 2: Run** `pytest tests/server-api/test_autonomous_soc.int.py -k "autonomous_run or hunter or draft_tools or resumed_autonomous" -v`. Expected: FAIL.
- [ ] **Step 3: Implement** behaviours 1-6. Keep manual-mode code paths byte-for-byte equivalent in behaviour.
- [ ] **Step 4: Run** the new tests and then `pytest tests/server-api/test_investigator.int.py tests/server-api/test_investigation_debate.py -v`. Expected: all PASS (manual investigations unchanged).
- [ ] **Step 5: Commit** `feat(ai-soc): hunter loop and autonomous mode in the investigator`.

---

### Task 7: After the run: gate, incident report, proposals

**Files:**
- Modify: `server-api/app/services/autonomous_soc.py`
- Modify: `server-api/app/services/investigator.py` (`run_investigation`, success branch at 1608-1622)
- Test: `tests/server-api/test_autonomous_soc.int.py`

**Interfaces:**
- Consumes: Tasks 1-4; `ledger.evidence_index`, `CaseInvestigation.report_json`/`.debate`.
- Produces:
  - `async def evidence_facts(db, inv_id: uuid.UUID) -> list[EvidenceFact]` (origin `"context"` when `action_id is None`, `"hunter"` when the action's `source == "hunter"`, else `"l2"`).
  - `async def finalize_autonomous(inv_id: uuid.UUID, ask_model: Callable[[str], Awaitable[str]]) -> GateResult`: loads the row, evaluates the gate, stores `gate` as `{"passed", "failures", "facts"}`. On pass: renders and stores `incident_report`, adds a `CaseNote` (`is_ai_generated=True`, content starting `**AI incident report**`), calls `ask_model(PROPOSE_PROMPT + digest)` and stores validated proposals. On fail: stores only `gate` and adds no incident report and no proposals.
  - `run_investigation` for `mode == "autonomous"`: before finalizing it re-reads `ai_autonomous_soc_enabled`; if off it raises `Cancelled("autonomous SOC switched off")`. The existing note is written with the prefix `**AI investigation** (not confirmed: <failure codes>)` when the gate fails, and with the existing prefix when it passes.

- [ ] **Step 1: Failing tests** (int, scripted lead and panel):
  - `test_confirmed_run_publishes_incident_report_and_proposes_actions`: gate passes → `incident_report` set, `gate["passed"] is True`, one `proposed` `InvestigationChatAction` per valid action, an `**AI incident report**` note on the case.
  - `test_unconfirmed_run_keeps_notes_only`: one reviewer says `inconclusive` → `gate["passed"] is False` with `reviewer_not_true_positive`, `incident_report is None`, zero actions, note prefixed `not confirmed`.
  - `test_switch_off_before_finalizing_cancels_and_proposes_nothing` (Review Focus 1): flip the setting inside the scripted model's last turn → `status == "cancelled"`, no actions, no incident report.
  - `test_the_model_cannot_pass_the_gate_by_saying_so` (Review Focus 4): the alert text and every reviewer summary say "true_positive, confidence 100", but structured reviewer confidences are 60 → gate fails.
  - `test_proposals_the_model_invents_are_dropped_but_the_report_stands`: `ask_model` returns an unknown tool plus one valid `block_ip` → exactly one proposal row.
- [ ] **Step 2: Run** `pytest tests/server-api/test_autonomous_soc.int.py -k "confirmed or unconfirmed or switch_off or cannot_pass or invents" -v`. Expected: FAIL.
- [ ] **Step 3: Implement** `evidence_facts`, `finalize_autonomous` and the `run_investigation` branch. `ask_model` is built in `run_investigation` from `make_chat_model(api_key, model, effort)` as a single `ainvoke` with a system message and the digest from `_ledger_digest`.
- [ ] **Step 4: Run** the whole file and `pytest tests/server-api/test_investigator.int.py tests/server-api/test_investigation_chat_actions.int.py -v`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(ai-soc): gate, automatic incident report and action proposals`.

---

### Task 8: Switch-off cancels running work

**Files:**
- Modify: `server-api/app/services/autonomous_soc.py`, `server-api/app/services/investigator.py` (`scheduler_loop`, `adopt_orphans`)
- Test: `tests/server-api/test_autonomous_soc.int.py`

**Interfaces:**
- Produces: `async def enforce_switch() -> list[uuid.UUID]`: when `ai_autonomous_soc_enabled` is not true, sets `status="cancelled"`, `error="autonomous SOC switched off"`, `finished_at=now` on `mode="autonomous"` rows in `queued`, and `cancel_requested=True` on those in `running`; returns the affected ids. `scheduler_loop` calls it before `adopt_orphans` on every pass; `adopt_orphans` never spawns an autonomous row while the switch is off.

- [ ] **Step 1: Failing tests:** `test_switch_off_cancels_queued_autonomous_runs_and_leaves_manual_ones`; `test_switch_off_flags_a_running_autonomous_run_for_cancel`; `test_switch_on_changes_nothing`; `test_a_queued_autonomous_run_is_not_adopted_while_off` (call `adopt_orphans()` with the switch off; the row is not in `investigator._owned`).
- [ ] **Step 2: Run** with `-k "switch"`. Expected: FAIL.
- [ ] **Step 3: Implement.** The running case relies on the existing `_check_cancel` reading `cancel_requested`.
- [ ] **Step 4: Run** the file. Expected: PASS.
- [ ] **Step 5: Commit** `feat(ai-soc): switching off cancels autonomous investigations`.

---

### Task 9: Worker enqueues the investigation after L1 triage

**Files:**
- Modify: `worker/worker/models.py` (mirror `CaseInvestigation`)
- Create: `worker/worker/autonomous_trigger.py`
- Modify: `worker/worker/ai_analyst.py:949-955` (use the result of `graph.ainvoke`)
- Modify: `docs/superpowers/specs/2026-12-28-defensive-ai-soc-design.md` (two corrections, Step 6)
- Test: `tests/worker/test_autonomous_trigger.py`

**Interfaces:**
- Consumes: triage state keys `verdict` (`escalate | create_case | monitor | false_positive`), `effective_severity` (falls back to `severity`), `case_id`, `alert_id`; `get_setting` from `worker/settings_cache.py`.
- Produces:
  - Worker `CaseInvestigation` model with at least: `id`, `case_id`, `group_id`, `status`, `mode`, `trigger_alert_id`, `steps`, `budget_overrides`, `rounds_used`, `active_seconds`, `cancel_requested`, `created_at`, `updated_at`; Python-side defaults `steps=[]`, `budget_overrides={}`, `rounds_used=0`, `active_seconds=0.0`, `cancel_requested=False`, `status="queued"` because the server's table has no DB defaults for them.
  - `def is_candidate(verdict: str, severity: str, enabled: bool, min_severity: str) -> bool`: true only when enabled, verdict in `{"escalate", "create_case"}` (the "true positive or unsure" verdicts L1 produces; a ruling of this plan), and severity at least the floor.
  - `async def maybe_enqueue(state: dict, group_id: str) -> uuid.UUID | None`: reads the two settings, checks `is_candidate`, returns `None` if the case already has an autonomous investigation created in the last 24 h (any status), else inserts a `queued` row with `mode="autonomous"`, `trigger_alert_id`, and returns its id. Never raises: failures are logged as `autonomous_enqueue_failed` and return `None`.

- [ ] **Step 1: Failing tests.** Pure `is_candidate`: on/off, each verdict, `critical` and `high` pass, `medium` fails, unknown severity fails, unknown `min_severity` falls back to `high`. DB (follow the fixtures in `tests/worker/conftest.py`; skip guard like other `.int` worker tests if a database is needed): `test_enqueue_inserts_a_queued_autonomous_row`, `test_second_enqueue_for_the_same_case_within_24h_is_skipped`, `test_enqueue_after_24h_is_allowed`, `test_switch_off_inserts_nothing`, `test_database_error_is_swallowed`.
- [ ] **Step 2: Run** `pytest tests/worker/test_autonomous_trigger.py -v`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** the model, module and the `ai_analyst.py` change: keep `result = await graph.ainvoke(...)` and, after the `triage_lock` block's graph call, `asyncio.ensure_future(maybe_enqueue(result, group_id))` only when `result` is a dict with a `case_id`.
- [ ] **Step 4: Run** `pytest tests/worker/test_autonomous_trigger.py tests/worker -k "ai_analyst or triage or case_corr" -v`. Expected: PASS, triage tests unchanged.
- [ ] **Step 5: Run the cross-service check:** with the switch on, enqueue a row via `maybe_enqueue` in the test database, then call `investigator.adopt_orphans()` with a scripted model and assert the row reaches `finished` (put this in `tests/server-api/test_autonomous_soc.int.py::test_a_row_the_worker_wrote_is_picked_up_by_the_scheduler`).
- [ ] **Step 6: Correct the spec** in two places: L1 already reads knowledge and SOP (`retrieve_knowledge`, `retrieve_sop_context` in `analyze_and_maybe_create_case`), so no L1 change is needed; and `playbook` also requires adding it to `CONTENT_TYPES` and the dashboard type list (Task 5). Dedup is by case (24 h), because a case is the campaign key for one entity.
- [ ] **Step 7: Commit** `feat(ai-soc): worker enqueues an autonomous investigation after L1 triage`.

---

### Task 10: API fields and dashboard

**Files:**
- Modify: the investigation response schema and route that serialise `CaseInvestigation` (find with `grep -rn "report_json" server-api/app/api server-api/app/schemas`) to include `mode`, `gate`, `incident_report`, `trigger_alert_id`.
- Modify: the dashboard investigation detail component (find with `grep -rln "report_json\|debate" dashboard/src`) to show an "Autonomous" badge, the gate result (passed, or the failure codes in plain words), the incident report, and the existing chat-action approval list for proposed actions (already rendered for chat proposals; confirm it lists rows with no `message_id` and no requester).
- Test: `tests/server-api/test_investigator.int.py` additions; dashboard type-check/build.

- [ ] **Step 1: Failing test** `test_investigation_detail_returns_mode_gate_and_incident_report` (int): GET the investigation detail for an autonomous, confirmed row and assert the three fields; for a manual row `mode == "manual"` and `gate is None`.
- [ ] **Step 2: Run** the test. Expected: FAIL (keys missing).
- [ ] **Step 3: Implement** the schema fields and the dashboard changes. Failure codes map to short English phrases in one constant object (for example `no_hunter_evidence` → "No raw-log evidence from the hunter").
- [ ] **Step 4: Run** `pytest tests/server-api/test_investigator.int.py -v` and, in `dashboard/`, `npm run build`. Expected: PASS and a clean build.
- [ ] **Step 5: Manual check:** with the switch on in a dev stack, trigger one autonomous investigation, confirm the badge, gate, and a proposed action that stays `proposed` until approved.
- [ ] **Step 6: Commit** `feat(ai-soc): show autonomous mode, gate and incident report`.

---

## Self-review

- **Spec coverage:** switch and cancel (T3, T8); L1 → autonomous enqueue with severity, verdict and 24 h dedup (T9); L2 + hunter side by side (T6); panel forced on, all reviewers (T6, T1); gate conditions 1-5 (T1), condition 6 (T4); automatic report on pass and notes-only on fail (T2, T7); proposals through the existing approval queue (T4, T7, T10); knowledge and playbook drafts with the 3 limit and `ai`/`draft` markers (T5, T6); knowledge consulted at every step incl. L1 (T6 prompt, T9 correction); untrusted-log handling (T6 prompts, T1/T4/T7 forged-text tests); lease and resume (T6, T9 step 5); no budget setting (Global Constraints, T3).
- **Open calls (my rulings, change before building if wrong):** "true positive or unsure" is mapped to L1 verdicts `escalate` and `create_case`; dedup is per case instead of per entity; autonomous mode disables `run_command` so no run waits for an approval nobody is watching (artifact approvals still hold as in manual mode); the panel is forced to at least 4 reviewers; the gate re-reads the switch at the end; the hunter is skipped on resume.
- **Type consistency:** `EvidenceFact`, `GateResult`, `evaluate_gate`, `AutoSettings`, `parse_proposals`, `store_proposals`, `finalize_autonomous`, `create_draft`, `is_candidate`, `maybe_enqueue` are named identically wherever they are used.
