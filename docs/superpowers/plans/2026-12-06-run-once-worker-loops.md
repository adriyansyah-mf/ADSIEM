# Run-once worker loops (multi-node phase 0) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every worker background loop that must run once runs once across all worker replicas and hosts, through one Postgres-lease helper.

**Architecture:** A new `worker/worker/singleton.py` holds cluster-wide leases as Postgres session advisory locks on one dedicated asyncpg connection per process (outside the SQLAlchemy pool). `run_singleton(name, factory)` waits for the lease, runs the loop while it holds it, and cancels the loop the moment the lease connection is lost. `worker/worker/loop_modes.py` classifies every supervised loop (`replica`, `shared`, `once`); `main._supervise` wraps the `once` loops. The netflow collector wraps its cluster-wide loops the same way.

**Tech Stack:** Python 3 asyncio, asyncpg 0.32 (direct connection), SQLAlchemy 2.1 (existing), prometheus-client, pytest + pytest-asyncio (auto mode).

**Spec:** `docs/superpowers/specs/2026-12-06-multi-node-design.md`, section "1. Run-once background jobs".

## Global Constraints

- Singletons use a Postgres advisory lock held on a dedicated connection for the life of the loop; lost connection = lost lock = the loop stops and another replica takes over. Never a Redis `SET NX` lock (spec: a Sentinel failover can lose the key).
- The lease connection is not taken from `worker.database.engine`'s pool (pool_size 10 + overflow 15 would be drained by ~20 held leases). One extra connection per worker process.
- DSN for the lease connection: `worker.config.DATABASE_URL` with the `postgresql+asyncpg://` scheme rewritten to `postgresql://`.
- Every loop name passed to `_supervise` in `worker/worker/main.py` must appear in `loop_modes.MODES`; the test in Task 2 enforces it.
- No change to retention settings or to what any loop does inside its body. Inner Redis NX "due" locks in knowledge, malware_feed, tor_feed, vuln_intel, vuln_scan and webblock_feeds stay (they also set cadence); the lease is added around them.
- Repo is public: no production hostnames or IPs in code, tests, commits or PR.
- Commits: `git -c user.name=adriyansyah-mf -c user.email=adriyansyahmf0@gmail.com commit`, message ends with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Loop audit (the classification Task 2 encodes)

`replica` = must run in every process. `shared` = safe in every process because work is claimed atomically or the effect is idempotent. `once` = wrapped in `run_singleton`.

| Loop | Mode | Reason (from the code) |
|---|---|---|
| control | replica | per-process heartbeat / restart request |
| consume | replica | Redis consumer group splits entries |
| adaptive | replica | tunes this process's concurrency |
| reload | replica | reloads this process's engines |
| health_probe | replica | this process's /health gauges |
| ai_analysis | shared | `BLPOP` hands each item to one process |
| ai_retry | shared | `ZREM` guard: only the process that removes an entry requeues it |
| ti_lookup | shared | `BLPOP` |
| evidence_dispatch | shared | `FOR UPDATE SKIP LOCKED` |
| evidence_retention | shared | `FOR UPDATE SKIP LOCKED` (Task 2 confirms `evidence_pressure_once` claims the same way; if it does not, it becomes `once`) |
| soar | shared | `_claim` and `_expire_and_reap` use `SKIP LOCKED` |
| stream_maintenance | shared | `XAUTOCLAIM` is atomic; trim is idempotent |
| ueba_score | shared | dirty hash read and deleted in one MULTI |
| agent_monitor | shared | already claims with `SKIP LOCKED` + per-event NX keys |
| es_index_tuning | shared | sets index settings to a target; idempotent |
| audit_checkpoint | shared | `op_type=create` on `_doc/{seq}`; a second write is refused |
| dlq_retry | once | `XRANGE` then `XADD`+`XDEL`: two processes re-inject the same lines (duplicate logs) |
| webhook_retry | once | reads pending deliveries without a claim: a webhook is sent twice |
| report | once | Redis "last sent" read-then-write: digest e-mailed twice |
| ai_backfill | once | both processes select the same 50 `new` alerts: double LLM analysis |
| hunt | once | selects `pending` without a claim; `_recover_stale_hunts` resets the other process's `running` hunts on every start |
| retro_hunt | once | same two problems as hunt |
| hunt_scheduler | once | both create a hunt for the same due schedule |
| rag_index | once | periodic batch embeds the same un-indexed cases twice |
| sop_index | once | both index the same `pending` SOP documents |
| ueba_snapshot | once | hourly snapshot rows written twice |
| ueba_train | once | models retrained twice, racing on the stored model |
| maintenance | once | purges and archive writing; the archive's `flock` only works on one host |
| es_disk_guard | once | deletes indices (with the archive hook) |
| knowledge | once | had a Redis NX lock only |
| malware_feed | once | had a Redis NX lock only |
| tor_feed | once | had a Redis NX lock only |
| vuln_intel | once | had a Redis NX lock only |
| vuln_scan | once | had a Redis NX lock only |
| webblock_feeds | once | had a Redis NX lock only |

`alert_iocs_backfill` (one-shot at startup, Redis flag, stable document ids) is not supervised and stays as is. Netflow (separate container, Task 3): `detect_loop`, `retention_loop` and the silent-exporter check become `once`; flushing and table reloads stay per process.

## Review Focus

1. Postgres restarts while a process holds leases: every leased loop in that process stops within one ping interval, and leases come back after reconnect without two holders at once (the generation check in Task 1). Test: `test_reconnect_does_not_revive_old_leases`.
2. Postgres unreachable when the worker starts: `run_singleton` logs and retries every `retry` seconds; it does not raise into `_supervise` and does not spin. Test: `test_waits_when_database_down`.
3. A leased loop raises: the lease is released before the exception reaches `_supervise`, so another replica can take over during the backoff. Test: `test_release_on_crash`.
4. Two processes start at the same instant: exactly one runs the loop. Test: `test_one_holder_across_connections` (integration, real Postgres).
5. A new loop added to `main.py` without a mode: the test suite fails, not production. Test: `test_every_supervised_loop_has_a_mode`.

---

### Task 1: Lease helper

**Files:**
- Create: `worker/worker/singleton.py`
- Test: `tests/worker/test_singleton.py` (unit, fake connection)
- Test: `tests/worker/test_singleton_pg.int.py` (real Postgres, skipped without `TEST_DATABASE_URL`, same skip pattern as `tests/worker/test_agent_monitor.int.py`)

**Interfaces:**
- Produces:
  - `lease_key(name: str) -> int`: signed 64-bit int from the first 8 bytes of `sha256(b"adsiem:singleton:" + name.encode())`, big-endian, signed.
  - `class LeaseConnection` with `__init__(self, dsn: str | None = None, connect=asyncpg.connect)`, `generation: int`, `async try_acquire(name: str) -> int | None` (returns the generation it was acquired in, or None), `async release(name: str, generation: int) -> None`, `async alive(generation: int) -> bool`, `async close() -> None`. One `asyncio.Lock` serialises all calls on the connection.
  - `default_lease() -> LeaseConnection`: the process-wide instance (lazy).
  - `async run_singleton(name: str, factory: Callable[[], Awaitable[None]], *, lease: LeaseConnection | None = None, retry: float = 15.0, ping: float = 10.0) -> None`
  - Prometheus `Gauge("siem_worker_singleton_held", "1 while this process holds the loop's lease", ["loop"])`.

Behaviour that the tests pin:
- `try_acquire` runs `SELECT pg_try_advisory_lock($1)`. Any connection error closes the connection, bumps `generation`, and returns None (a new connection is opened lazily on the next call).
- `alive(gen)` is False when `gen != generation`, or when `SELECT 1` (timeout 5 s) fails; a failure closes the connection and bumps `generation`. A reconnect never makes an old generation alive again: Postgres dropped those locks with the old session.
- `release` runs `pg_advisory_unlock` only when `gen == generation`; errors are swallowed (the session is gone, so is the lock).
- `run_singleton`: loop forever { acquire or sleep `retry`; log `singleton_acquired` (loop=name), gauge 1; run `factory()` as a task; every `ping` seconds check `alive`; on not alive: cancel the task, await it, log `singleton_lost`, gauge 0, continue waiting; when the task raises: release, gauge 0, re-raise; when it returns: release, gauge 0, return }. Cancellation of `run_singleton` itself cancels the task and releases.

- [ ] **Step 1: Write the failing unit tests** in `tests/worker/test_singleton.py` with a `FakeConn` (records queries, can be told to fail; `connect` factory counts connections):
  - `test_lease_key_stable_and_distinct`: `lease_key("maintenance") == lease_key("maintenance")`, `lease_key("maintenance") != lease_key("report")`, `-2**63 <= lease_key("x") < 2**63`.
  - `test_runs_factory_when_acquired`: fake grants the lock; factory sets an event and returns; `run_singleton` returns; fake saw `pg_advisory_unlock` with `lease_key(name)`.
  - `test_waits_when_lock_taken`: fake returns False twice then True with `retry=0.01`; factory runs once; fake saw 3 `pg_try_advisory_lock` calls.
  - `test_waits_when_database_down`: `connect` raises `OSError` twice then succeeds; `run_singleton` does not raise and the factory runs once.
  - `test_cancels_loop_when_connection_lost`: factory blocks forever; fake fails `SELECT 1` after acquire; with `ping=0.01` the factory task is cancelled (`CancelledError` observed inside it), gauge for the loop reads 0, and with the lock then granted on the new connection the factory starts a second time.
  - `test_reconnect_does_not_revive_old_leases`: acquire returns gen 0; connection dropped and reopened (generation 1); `alive(0)` is False even though `SELECT 1` succeeds on the new connection.
  - `test_release_on_crash`: factory raises `RuntimeError("boom")`; `run_singleton` raises `RuntimeError`; the fake saw `pg_advisory_unlock` before the exception propagated.
- [ ] **Step 2: Run** `pytest tests/worker/test_singleton.py -v`. Expected: FAIL, `ModuleNotFoundError: worker.singleton`.
- [ ] **Step 3: Implement** `worker/worker/singleton.py` per the interface above.
- [ ] **Step 4: Run** `pytest tests/worker/test_singleton.py -v`. Expected: 7 passed.
- [ ] **Step 5: Write the integration tests** in `tests/worker/test_singleton_pg.int.py` (DSN from `TEST_DATABASE_URL`, scheme rewritten):
  - `test_one_holder_across_connections`: two `LeaseConnection`s (two sessions, as two processes); two `run_singleton("t-one", ...)` with `retry=0.05`; after 0.5 s exactly one factory has started.
  - `test_takeover_after_backend_killed`: holder A runs; `pg_terminate_backend` A's session pid from a third connection; within 1 s (with `ping=0.05`, `retry=0.05`) A's factory is cancelled and B's has started.
- [ ] **Step 6: Run** `TEST_DATABASE_URL=... pytest tests/worker/test_singleton_pg.int.py -v` against a local Postgres (`docker run --rm -e POSTGRES_PASSWORD=soc -e POSTGRES_USER=soc -e POSTGRES_DB=test -p 5432:5432 pgvector/pgvector:pg16`). Expected: 2 passed. Without the env var: 2 skipped.
- [ ] **Step 7: Commit** `feat(worker): Postgres lease so a loop runs once across replicas`.

### Task 2: Classify and wrap the worker loops

**Files:**
- Create: `worker/worker/loop_modes.py`
- Modify: `worker/worker/main.py` (`_supervise`, lines ~93-105; the `gather` at ~171-208 is unchanged except where a loop name changes: none)
- Test: `tests/worker/test_loop_modes.py`

**Interfaces:**
- Consumes: `run_singleton(name, factory)` from Task 1.
- Produces: `MODES: dict[str, Literal["replica", "shared", "once"]]` in `loop_modes.py`, one entry per row of the audit table above, each with a one-line `#` comment giving the table's reason.

- [ ] **Step 1: Read** `evidence_pressure_once` in `worker/worker/evidence_inbox.py`. If it updates rows without `FOR UPDATE SKIP LOCKED` (or an equivalent atomic claim), set `evidence_retention` to `once` instead of `shared` and say so in the commit message.
- [ ] **Step 2: Write the failing tests** in `tests/worker/test_loop_modes.py`:
  - `test_every_supervised_loop_has_a_mode`: parse `worker/worker/main.py` with `ast`, collect the first string argument of every `_supervise(...)` call; assert the set equals `set(MODES)`.
  - `test_modes_match_audit`: assert `{n for n, m in MODES.items() if m == "once"}` equals the 19 `once` names in the audit table (literal set in the test; 20 with `evidence_retention` if Step 1 moved it), and `{n for n, m in MODES.items() if m == "replica"} == {"control", "consume", "adaptive", "reload", "health_probe"}`.
  - `test_supervise_wraps_once_loops`: monkeypatch `worker.main.run_singleton` with a recorder; `await asyncio.wait_for(main._supervise("report", factory), 0.2)` with a factory that raises `asyncio.CancelledError` after being called through the recorder; assert the recorder got `name == "report"`. Same call with `"consume"` does not touch the recorder.
- [ ] **Step 3: Run** `pytest tests/worker/test_loop_modes.py -v`. Expected: FAIL (no `worker.loop_modes`).
- [ ] **Step 4: Implement**: `loop_modes.py`; in `main._supervise`, when `MODES[name] == "once"`, call `run_singleton(name, factory)` in place of `factory()` (backoff and logging unchanged). An unknown name raises `KeyError` at startup; the test prevents that from shipping.
- [ ] **Step 5: Run** `pytest tests/worker -q --ignore=tests/worker/test_pipeline.int.test.py`. Expected: all pass (int tests skip without `TEST_DATABASE_URL`).
- [ ] **Step 6: Commit** `feat(worker): run once-only loops under a cluster lease`, with the audit table summary (once/shared/replica counts) in the body.

### Task 3: Netflow cluster-wide loops

**Files:**
- Modify: `worker/worker/netflow/collector.py` (`housekeeping_loop` ~205-230, `main` gather ~250)
- Test: `tests/worker/test_netflow_singleton.py`

**Interfaces:**
- Consumes: `run_singleton` from Task 1.
- Produces: `async silent_loop(collector: Collector, redis) -> None` in `collector.py`: every `RELOAD_INTERVAL`, calls `detect.check_silent(redis, lambda ip: collector.table.lookup(ip) is not None)`, logging `netflow_silent_check_failed` on error (the code moved out of `housekeeping_loop`, unchanged).

- [ ] **Step 1: Write the failing tests** in `tests/worker/test_netflow_singleton.py`:
  - `test_housekeeping_no_longer_checks_silent`: monkeypatch `detect.check_silent` with a recorder, `load_table`, `enrich.load_iocs`, `load_internal_networks`, `collector.publish_stats` with no-ops; run one round of `housekeeping_loop` (cancel after the first sleep); recorder not called.
  - `test_main_wraps_cluster_loops`: monkeypatch `collector.run_singleton` with a recorder that returns immediately, and the UDP endpoint / `store.ensure_template` / `start_http_server` / `flush_loop` / `housekeeping_loop` with no-ops; run `collector.main()`; recorder names == `{"netflow_detect", "netflow_retention", "netflow_silent"}`.
- [ ] **Step 2: Run** `pytest tests/worker/test_netflow_singleton.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement**: move the `check_silent` block into `silent_loop`; in `main`, gather `flush_loop`, `housekeeping_loop`, `run_singleton("netflow_detect", detect.detect_loop)`, `run_singleton("netflow_retention", retention_loop)`, `run_singleton("netflow_silent", lambda: silent_loop(collector, redis))`.
- [ ] **Step 4: Run** `pytest tests/worker -q --ignore=tests/worker/test_pipeline.int.test.py`. Expected: all pass.
- [ ] **Step 5: Commit** `feat(netflow): detection, retention and silent-exporter check run once across collectors`.

### Task 4: Verify on a two-replica stack (no production)

- [ ] **Step 1:** Locally: `docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build worker postgres redis elasticsearch` (2 worker replicas from the prod file).
- [ ] **Step 2:** `docker compose logs worker | grep singleton_acquired | sort | uniq -c`: each of the 19 `once` loops appears once in total, split across the two replicas.
- [ ] **Step 3:** Stop the replica holding `maintenance` (`docker stop <container>`); within ~25 s (`retry` 15 s + ping 10 s) the other replica logs `singleton_acquired loop=maintenance`.
- [ ] **Step 4:** `curl` each replica's `:8001/metrics | grep siem_worker_singleton_held`: the 1-values over both replicas sum to 19.
- [ ] **Step 5:** Record the result in the PR description. Production deploy is a separate, user-approved step.
