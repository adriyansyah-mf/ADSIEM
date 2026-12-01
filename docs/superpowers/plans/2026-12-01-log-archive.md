# Log and Alert Archive Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Before retention deletes them, write every finished UTC day of `logs` and every purged alert to gzip NDJSON files on disk, with a chained `.sum` per file, plus `verify` and `restore` commands.

**Architecture:** A new package `worker/worker/archive/` has three parts. `chain.py` handles files and `.sum` and knows nothing about ES or Postgres. `es.py` exports, counts, and restores a day of `logs`. `__main__.py` is the CLI. `maintenance.py` runs the archive step before every purge and lets `_purge_logs` delete a day only once it is archived. `_purge_alerts` writes rows to the archive before deleting them. `es_disk_guard.guard()` gets a hook that archives a day before deleting it.

**Tech Stack:** Python 3.12 asyncio, httpx (ES REST, PIT + `search_after`), SQLAlchemy `text()` on asyncpg, stdlib `gzip`/`hashlib`/`shutil`, pytest (+ `*.int.py` against Postgres in CI), React settings labels.

**Spec:** `docs/superpowers/specs/2026-12-01-log-archive-design.md`. This branch is based on `feat/retention-registry` (PR #328).

## Global Constraints

- Archive root comes from `ARCHIVE_DIR` in `worker/worker/config.py`, default `/archive`. Layout: `<root>/YYYY/Mon/<chain>-DD[.P].ndjson.gz` plus `<chain>-DD[.P].sum`. `Mon` is the English month abbreviation (`%b`, C locale). Part 1 has no `.P` suffix.
- There are two chains, `logs` and `alerts`. Days are UTC. The `logs` day comes from `created_at`.
- `.sum` is `key: value` lines in this order: `file, day, seq, records, first, last, sha256, previous, previous_sha256`. `day` (ISO date) is added beyond the spec example. `previous` and `previous_sha256` are empty for `seq: 1`.
- Files are written as `*.partial` and then `os.replace`d, the `.gz` first and the `.sum` last. A file with no `.sum` does not exist as far as every reader is concerned. Leftover `*.partial` files are deleted at the start of each write.
- Gzip blocking work (serialize, compress, hash) runs in `asyncio.to_thread`. The worker shares one event loop with ingest.
- Documents with `restored_at` are never counted, exported, or deleted by normal log retention.
- Health events (via `agent_health.health_event`, `hostname="archive"`): `archive_failed`, `archive_skipped_disk_full`, `archive_chain_broken`. Each one raises a SIEM alert at level `high`.
- New settings: `archive_enabled` = `"true"`, `retention_archive_days` = `"365"` (0 = forever), `retention_restored_days` = `"7"`. Any value other than `true`/`false` for `archive_enabled` counts as `true`.
- Commit with `git -c user.name=AdrianMF -c user.email=72158292+adriyansyah-mf@users.noreply.github.com commit`, using `git add <files>` only. Never stage `.claude/settings.json` or `agent/internal/yara/builtin_test.go`.
- Local test run: `C:/Users/wonka/AppData/Local/Temp/claude/9c3b20b0cef86084/7beafe7b-8335-4ec0-962f-cc885a67d8e7/scratchpad/venv/Scripts/python -m pytest <path>`, with `PYTHONPATH=worker`. `*.int.py` tests need Postgres and skip locally. CI runs them.

## Review Focus

1. **The worker crashes halfway through a write.** Expect no `.sum` for that file and the next run to rewrite it. Pinned in Task 1 (`test_partial_is_ignored_and_rewritten`).
2. **A day with zero logs** (an outage, or a fresh install). Expect no file and no gate stall: purge moves past it. Pinned in Task 4 (`test_empty_day_does_not_block_purge`).
3. **Archive turned off after it was on.** Expect purge to behave as in #328, and the existing files to stay. Pinned in Task 4 (`test_disabled_archive_purges_without_gate`).
4. **The same day is restored twice, or a restored day is old enough for retention.** Expect the same `_id`s with no duplicates, the docs to survive normal purge, and the docs to go once `restored_at` passes `retention_restored_days`. Pinned in Task 2 (`test_restore_is_idempotent_and_marked`) and Task 4 (`test_restored_docs_survive_log_purge`).
5. **Settings hold garbage** (`retention_archive_days = "abc"`). Expect `_days` to return 0, which means keep the archive forever. Never delete. Pinned in Task 4 (`test_bad_archive_days_keeps_files`).

---

### Task 1: The chain, meaning files, `.sum`, verify and prune

**Files:**
- Create: `worker/worker/archive/__init__.py` (empty docstring only)
- Create: `worker/worker/archive/chain.py`
- Modify: `worker/worker/config.py` (add `ARCHIVE_DIR: str = os.environ.get("ARCHIVE_DIR", "/archive")`)
- Test: `tests/worker/test_archive_chain.py`

**Interfaces:**
- Produces:
  - `CHAINS = ("logs", "alerts")`
  - `@dataclass(frozen=True) class Sum: chain: str; day: date; part: int; seq: int; file: str; records: int; first: str | None; last: str | None; sha256: str; previous: str | None; previous_sha256: str | None; path: Path`. Here `path` is the `.sum` path and `gz` is a property for the data file path.
  - `def sums(root: Path, chain: str) -> list[Sum]`, sorted by `seq`.
  - `def day_sums(root: Path, chain: str, day: date) -> list[Sum]`
  - `def day_records(root: Path, chain: str, day: date) -> int`, which is 0 when there are no files.
  - `async def write(root: Path, chain: str, day: date, batches: AsyncIterator[list[dict]], time_key: Callable[[dict], str | None]) -> Sum`. It writes the next part for `day` and links it to the current chain head. `first` and `last` are the min and max of `time_key` over records.
  - `def read(s: Sum) -> Iterator[dict]`
  - `@dataclass class Verdict: anchor: Sum | None; problems: list[str]; missing_days: list[date]`
  - `def verify(root: Path, chain: str, *, hashes: bool, until: date | None = None) -> Verdict`
  - `def prune(root: Path, chain: str, before: date) -> int`, which returns the number of files removed.

- [ ] **Step 1: Write the failing tests** (all use `tmp_path` and a helper `async def batches(*lists)`):

```python
def test_write_links_seq_and_hashes(tmp_path):
    a = run(chain.write(tmp_path, "logs", date(2026, 11, 12), batches([{"t": "2026-11-12T01:00:00Z"}]), lambda r: r["t"]))
    b = run(chain.write(tmp_path, "logs", date(2026, 11, 13), batches([{"t": "x2"}, {"t": "x1"}]), lambda r: r["t"]))
    assert (a.seq, b.seq) == (1, 2) and b.previous == a.path.name
    assert b.previous_sha256 == hashlib.sha256(a.path.read_bytes()).hexdigest()
    assert b.gz == tmp_path / "2026" / "Nov" / "logs-13.ndjson.gz" and (b.records, b.first, b.last) == (2, "x1", "x2")
    assert list(chain.read(b)) == [{"t": "x2"}, {"t": "x1"}]

def test_second_write_same_day_is_part_2(tmp_path):  # file name logs-13.2.ndjson.gz, day_records sums both
def test_partial_is_ignored_and_rewritten(tmp_path):
    # leave logs-13.ndjson.gz.partial and a .gz with no .sum; sums() == []; next write -> part 1, seq 1, no .partial left
def test_verify_detects_edit_gap_and_missing_day(tmp_path):
    # 3 days 11,12,14; edit bytes of day-12 .gz -> hashes=True reports it, hashes=False does not
    # delete day-12 .sum -> problems mention seq 3 previous broken
    # missing_days with until=date(2026,11,14) == [date(2026,11,13)]  (logs chain only; alerts never reports missing days)
def test_prune_stops_at_first_young_file(tmp_path):
    # seq1 day 1, seq2 day 5, seq3 day 1 part 2; prune(before=day 3) removes only seq1 (seq2 is young, so seq3 stays)
    # verify afterwards: anchor seq2, no problems
def test_write_failure_leaves_no_sum(tmp_path):
    # batches generator raises midway -> exception propagates, sums() == [], no .partial left
```

- [ ] **Step 2: Run the tests and confirm they fail.**
  Run: `PYTHONPATH=worker <venv python> -m pytest tests/worker/test_archive_chain.py -q`
  Expected: `ModuleNotFoundError: worker.archive`.
- [ ] **Step 3: Implement `chain.py`.**
  - `seq` = head seq + 1, where the head is the max seq in `sums()`.
  - Hashing runs over the finished `.gz` bytes, streamed in 1 MiB chunks.
  - Use gzip level 6 and one JSON line per record (`separators=(",", ":")`, `ensure_ascii=False`).
  - `verify` walks `sums()` in seq order. Rules:
    - A missing `seq - 1` counts as a break, except for the anchor.
    - Compare `previous_sha256` against the actual bytes of the previous `.sum`.
    - With `hashes=True`, recompute the `.gz` sha256 and compare it with the `.sum`.
- [ ] **Step 4: Run the tests and confirm they pass.**
- [ ] **Step 5: Commit** `feat(archive): chained gzip day files with .sum, verify and prune`.

### Task 2: Export, count and restore a day of `logs`

**Files:**
- Create: `worker/worker/archive/es.py`
- Modify: `worker/worker/es_disk_guard.py`. `delete_before` gets the keyword `keep_restored: bool = False`. When it is true, the query becomes `bool{filter: range, must_not: exists restored_at}`. `oldest_log` excludes `restored_at` docs.
- Test: `tests/worker/test_archive_es.py`, using a fake ES on `httpx.MockTransport` in the style of `tests/worker/test_es_disk_guard.py::FakeES`. It must implement `_pit`, `_search` with `pit`/`search_after`, `_count`, `_bulk`, `_mapping`, and `DELETE _pit`.

**Interfaces:**
- Consumes: `chain.write`, `chain.read`, `chain.day_sums`, `chain.day_records` (Task 1).
- Produces:
  - `class ArchiveError(Exception)`
  - `async def day_count(client: httpx.AsyncClient, day: date) -> int`. This counts docs with `created_at` in `[day, day+1)` and no `restored_at`.
  - `async def export_day(root: Path, client, day: date) -> Sum`
  - `async def export_late(root: Path, client, day: date) -> Sum | None`. It writes only the docs whose `_id` is not in the day's existing parts, and returns `None` when there are none.
  - `async def restore_day(root: Path, client, day: date) -> int`
  - `async def purge_restored(client, days: int) -> int`. It deletes docs whose `restored_at` is older than `days`. With `days <= 0` it does nothing.
  - `def day_bounds(day: date) -> tuple[datetime, datetime]`
  - `EXPORT_PAGE = 5000`, `RESTORE_BULK = 2000`

- [ ] **Step 1: Write the failing tests.**

```python
def test_export_day_pages_with_pit_and_matches_count(tmp_path):
    es = FakeES({D13: 12_001, D14: 5})          # docs with created_at inside each day, plus 3 restored docs on D13
    s = run(arch_es.export_day(tmp_path, es.client(), D13))
    assert s.records == 12_001 and es.pages >= 3 and es.pits_closed == es.pits_opened
    assert all("_id" in r and "_source" in r for r in chain.read(s))

def test_export_count_mismatch_raises_and_leaves_nothing(tmp_path):
    # FakeES whose _count says one more than the search yields -> ArchiveError, chain.sums(tmp_path,"logs") == []

def test_export_late_writes_only_new_ids(tmp_path):
    # export D13, then add 2 docs to D13 -> export_late gives records == 2, part == 2; again -> None

def test_restore_is_idempotent_and_marked(tmp_path):
    # export D13, wipe ES D13, restore twice -> ES holds 12_001 docs with the original _ids, each with restored_at
    # day_count(D13) == 0 (restored docs are not counted); a _mapping PUT for restored_at:date happened first

def test_delete_before_keep_restored_query():
    # keep_restored=True -> request body has must_not exists restored_at
```

- [ ] **Step 2: Run the tests and confirm they fail.**
- [ ] **Step 3: Implement.**
  - **Export.** Open a PIT with `keep_alive=2m` and sort on `[{"created_at": "asc"}, {"_shard_doc": "asc"}]`. The day's range query excludes `restored_at`. Yield pages as `[{"_id": h["_id"], "_source": h["_source"]}]`. Close the PIT in `finally`.
  - **Check after export.** Re-read the written file through `chain.read` and count the lines. If the count differs from `day_count`, delete the `.gz` and `.sum`, then raise `ArchiveError`. The file is the newest, so deleting it keeps the chain intact.
  - **`export_late`.** Build a `set` of `_id`s from the day's existing parts. Memory grows with the size of one day, and this only runs when counts differ.
  - **`restore_day`.** First PUT `/logs/_mapping {"properties":{"restored_at":{"type":"date"}}}`. Then send `_bulk` `index` actions with the original `_id` and `_source | {"restored_at": now}`, and raise if `errors` is true.
- [ ] **Step 4: Run the tests and confirm they pass.** Also run `tests/worker/test_es_disk_guard.py`, which must still pass.
- [ ] **Step 5: Commit** `feat(archive): export, count and restore a day of logs`.

### Task 3: Archive alerts before deleting them

**Files:**
- Modify: `worker/worker/maintenance.py` (`_purge_alerts`).
- Test: extend `tests/worker/test_retention.int.py`. Its DDL needs `alert_notes(id uuid, alert_id uuid references alerts on delete cascade, content text, created_at timestamptz)`, and `ARCHIVE_DIR` is monkeypatched to `tmp_path`.

**Interfaces:**
- Consumes: `chain.write` (Task 1).
- Produces: `async def _purge_alerts(days: int, *, archive_root: Path | None) -> int`. When `archive_root` is `None`, there is no archive, as in #328.

- [ ] **Step 1: Write the failing tests.**

```python
async def test_alerts_are_archived_with_notes_before_delete(db, tmp_path):
    # 3 closed old alerts, one with 2 notes; BATCH=2
    n = await maintenance._purge_alerts(30, archive_root=tmp_path)
    rows = [r for s in chain.sums(tmp_path, "alerts") for r in chain.read(s)]
    assert n == 3 and {r["id"] for r in rows} == ids and len(next(r for r in rows if r["notes"])["notes"]) == 2
    assert chain.sums(tmp_path, "alerts")[0].day == today_utc

async def test_alert_write_failure_deletes_nothing(db, tmp_path, monkeypatch):
    # monkeypatch chain.write to raise -> _purge_alerts raises, all 3 alerts still in DB

async def test_alert_reopened_between_select_and_delete_is_kept(db, tmp_path, monkeypatch):
    # wrap chain.write so it flips one alert to 'investigating' before returning -> that alert remains
```

- [ ] **Step 2: Run the tests.** They skip locally, so read them against the spec instead.
- [ ] **Step 3: Implement.**
  - **Select.** Read the candidates once, all of them (in pages of `BATCH` by `id`), as `to_jsonb(a) || jsonb_build_object('notes', COALESCE((SELECT jsonb_agg(to_jsonb(n) ORDER BY n.created_at) FROM alert_notes n WHERE n.alert_id = a.id), '[]'::jsonb))` from `alerts a WHERE {ALERT_WHERE}`.
  - **Write.** Write them as one `alerts` file for today, with `time_key=lambda r: r["created_at"]`.
  - **Delete.** Delete in batches with `WHERE id = ANY(:ids) AND {ALERT_WHERE}`. Re-applying the condition keeps a reopened alert. Its stale copy in the archive is harmless.
  - **Nothing selected.** Write no file.
  - **IoCs.** `alert_iocs.delete_for_alerts` runs only for the ids actually deleted.
- [ ] **Step 4:** Run `tests/worker/test_retention.py` locally. It must pass.
- [ ] **Step 5: Commit** `feat(archive): closed alerts and their notes are archived before purge`.

### Task 4: The maintenance step, gate, settings and UI

**Files:**
- Create: `worker/worker/archive/run.py`
- Modify: `worker/worker/maintenance.py`, `server-api/app/main.py` (`_DEFAULT_SETTINGS`), `dashboard/src/pages/SettingsPage.tsx`
- Create: `rules/siem_archive.yaml`
- Test: `tests/worker/test_archive_run.py`, which uses the Task 2 fake ES plus `tmp_path` and monkeypatches `get_setting` and the health-event sender.

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces:
  - `async def enabled() -> bool`
  - `async def report(event: str, **fields) -> None`. It does an `xadd` of `health_event(event, agent_id=None, group_id="default", hostname="archive", **fields)`, the same as `es_disk_guard._report`.
  - `async def archive_finished_days(root: Path, client, now: datetime) -> int`. It handles days from the oldest non-restored log up to the last day that ended at least `FINISH_DELAY = timedelta(hours=2)` ago. Days with no file and `day_count > 0` are exported, oldest first. An `ArchiveError` reports `archive_failed` and stops this run. Each day written logs `archive_day_written` (day, records), which is the backfill progress on a first run.
  - `async def purge_logs_archived(root: Path, client, cutoff: datetime) -> int`. It goes through whole days only, with `day_end <= cutoff`, oldest first:
    - If `day_count == 0`, skip the day.
    - If `day_records < day_count` and the day has a file, call `export_late`.
    - If there is still no file, or the records are still short, stop. This is the gate.
    - Otherwise call `delete_before(client, day_end, keep_restored=True)`.
  - `async def check_links(root: Path) -> None`. It calls `verify(hashes=False, until=yesterday)` for each chain and reports `archive_chain_broken` with `chain` and the first problem.
  - `async def archive_and_purge(client, now) -> dict`. This is the whole step, called by `maintenance_loop`.

- [ ] **Step 1: Write the failing tests.**

```python
def test_finished_days_archived_but_not_today_or_last_2h(tmp_path)        # now = D16 01:00 -> D13, D14 archived; D15 not (ended 1h ago)
def test_purge_deletes_only_archived_whole_days(tmp_path)                 # D14 file missing -> D13 deleted, D14+ kept
def test_late_docs_get_part_2_before_purge(tmp_path)
def test_empty_day_does_not_block_purge(tmp_path)                         # D13 has 0 docs, D14 archived -> D14 deleted
def test_disabled_archive_purges_without_gate(tmp_path)                   # archive_enabled=false -> #328 _purge_logs path, no files
def test_restored_docs_survive_log_purge(tmp_path)                        # restored D10 docs stay; purge_restored(7) after 8 days removes them
def test_bad_archive_days_keeps_files(tmp_path)                           # retention_archive_days="abc" -> prune not called
def test_broken_chain_reports_event(tmp_path)                             # delete a middle .sum -> report("archive_chain_broken", chain="logs", ...)
def test_archive_events_raise_alerts()                                    # like test_es_disk_guard.test_health_events_raise_alerts, 3 events, level high
```

- [ ] **Step 2: Run the tests and confirm they fail.**
- [ ] **Step 3: Implement `run.py` and wire it into `maintenance_loop`.**
  - **Archive enabled.** `maintenance_loop` follows this order:
    1. `archive_and_purge`, meaning archive, then purge logs through the gate.
    2. `_purge_alerts(..., archive_root=root)`.
    3. `purge_restored(client, retention_restored_days)`.
    4. `prune` both chains, using `before = today - retention_archive_days` when that value is above 0.
    5. `check_links`.
    6. `purge_tables`.
  - **Archive disabled.** Keep the #328 calls unchanged.
  - **Logging.** Log `archive_days_written`, `archive_files_pruned` and `restored_deleted` in `maintenance_done`.
  - **Settings.** Add the three settings to `_DEFAULT_SETTINGS` and describe them in the descriptions.
  - **UI.**
    - Labels: `archive_enabled: 'Archive Logs and Alerts'`, `retention_archive_days: 'Archive Retention (days)'`, `retention_restored_days: 'Restored Logs Kept (days)'`.
    - Help text tells the operator about `BACKUP_DIR/archive` and the restore command.
    - Extend the `data` section regex to `/^(retention_|archive_|es_disk|evidence_|storage)/`.
  - **Rule.** Write `rules/siem_archive.yaml` with 3 documents, titles:
    - "Log Archive Write Failed"
    - "Logs Deleted Without Archive (Backup Disk Full)"
    - "Log Archive Chain Broken"
- [ ] **Step 4: Run the tests and confirm they pass.** Run `test_archive_*.py`, `test_retention.py` and `test_es_disk_guard.py`, plus `npx tsc --noEmit` in `dashboard/`.
- [ ] **Step 5: Commit** `feat(archive): archive before purge, restored-log expiry, settings and alert rules`.

### Task 5: The disk guard archives first

**Files:**
- Modify: `worker/worker/es_disk_guard.py`
- Test: `tests/worker/test_es_disk_guard.py`

**Interfaces:**
- Consumes: `run.enabled`, `run.report`, `arch_es.export_day`, `chain.day_records`, `arch_es.day_count`.
- Produces: `guard(..., before_delete: Callable[[date], Awaitable[None]] | None = None)`. It is awaited with the oldest day before each `delete_before`, and its exceptions are logged and never stop the delete. Also produces `async def archive_before_delete(day: date) -> None`, which `es_disk_guard_loop` passes as the hook when `await run.enabled()`.

- [ ] **Step 1: Write the failing tests.**

```python
def test_guard_calls_hook_before_each_delete()            # hook records days; order == days deleted, each before its delete call
def test_hook_error_does_not_stop_delete()                # hook raises -> day still deleted, status freed
def test_archive_skipped_when_backup_disk_lacks_room(tmp_path, monkeypatch)
    # shutil.disk_usage -> free=100 MB, estimate 1 GB -> no file, report("archive_skipped_disk_full", day=...)
def test_archive_failure_reports_archive_failed(tmp_path, monkeypatch)
```

- [ ] **Step 2: Run the tests and confirm they fail.**
- [ ] **Step 3: Implement.**
  - **Hook.** `archive_before_delete` skips the day if `day_records >= day_count`.
  - **Room check.** `estimate = store_bytes(logs) * day_count / total_count / 8`, from `GET /logs/_stats/store` and `_count`. The day is archived only if `shutil.disk_usage(ARCHIVE_DIR).free >= estimate + 1 GiB`. Otherwise it reports `archive_skipped_disk_full` with `day` and `estimate_bytes`.
  - **Delete.** The guard's own `delete_before` uses `keep_restored=False`, so under disk pressure restored docs go too, being the oldest.
- [ ] **Step 4: Run the tests and confirm they pass.**
- [ ] **Step 5: Commit** `feat(archive): disk guard archives a day before freeing it, or says it could not`.

### Task 6: CLI, compose and runbook

**Files:**
- Create: `worker/worker/archive/__main__.py`
- Modify: `docker-compose.yml` (worker `volumes`: `- ${BACKUP_DIR:-./backups}/archive:/archive`), `docs/operations/backup-restore.md`, `README.md` (retention bullet, one line about the archive)
- Test: `tests/worker/test_archive_cli.py`

**Interfaces:**
- Consumes: `chain.verify`, `arch_es.restore_day`, `es_client._get_client`.
- Produces: `def main(argv: list[str]) -> int` with these forms:
  - `verify [--links-only]`: prints per chain `anchor <file> seq <n>`, each problem, and each missing day. Exit code 1 on any problem.
  - `restore YYYY-MM-DD`: prints `restored <n> documents from <k> files`. Exit code 2 if the day has no file.

- [ ] **Step 1: Write the failing tests.** These cover verify exit codes on a clean and a tampered `tmp_path` chain, restore on a day with no file returning 2, and a bad date argument returning 2 with usage.
- [ ] **Step 2: Run the tests and confirm they fail.**
- [ ] **Step 3: Implement.** Use `argparse`. Run with `asyncio.run` and close the httpx client.
  - **Runbook section "Log and alert archive".** It covers:
    - the layout;
    - the `docker compose exec worker python -m worker.archive verify` and `restore` commands;
    - reading a day without ES (`zcat … | jq`);
    - what the chain proves and what it does not (spec, Anti-goals 3);
    - the three settings;
    - the disk guard behavior;
    - copying `BACKUP_DIR` off the host.
  - **Settings table.** Add an `ARCHIVE_DIR` row to it.
- [ ] **Step 4: Run the full worker test files touched by this plan.** Expected: all pass, and the `*.int.py` files skip locally.
- [ ] **Step 5: Commit** `feat(archive): verify and restore commands, compose mount, runbook`.

## Calls made in this plan (beyond the spec)

- Logs are purged in whole UTC days only. The partial day at the cutoff waits for the next daily run, so logs may live up to 1 day longer than the setting.
- The late-part export dedups with an in-memory `_id` set for one day. It only runs when counts differ.
- The disk-guard room check requires the estimate plus 1 GiB to be free.
- `archive_failed` is a health event (spec said "log"), because a stuck archive halts log purge.
- `.sum` gains a `day:` line, so prune and missing-day checks do not parse file names.
