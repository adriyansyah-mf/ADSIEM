# Multi-node Clients and Shared Files (multi-node phase 1b) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every app and worker process can reach Postgres, Elasticsearch and Redis when they run on several hosts, and the files each node needs (rules, decoders, GeoIP, agent packages, snapshots, dumps) reach every node without a shared disk.

**Architecture:** Postgres gets a multi-host connection built in code, because SQLAlchemy cannot parse a host list in the URL (see the ruling below). Elasticsearch gets a client that rotates through a host list and cools down dead hosts. Redis gets one factory for every process, which uses redis-py Sentinel when `REDIS_SENTINELS` is set. Shared files move to object storage or are rebuilt per node, as the spec's section 3 chooses per file. Elasticsearch snapshots use an S3 repository. pg_dump output is uploaded to object storage by a one-shot step in the worker image. Nothing here installs a cluster: phase 1c (installer) and phase 2 (HA data stores) come later.

**Tech Stack:** Python 3.12, SQLAlchemy 2.x async with asyncpg 0.32, redis-py 8 asyncio (`redis.asyncio.sentinel`), httpx, boto3 >= 1.36, Elasticsearch 8 `repository-s3` plugin (bundled in the official image), pytest with httpx MockTransport and a fake Sentinel.

**Spec:** `docs/superpowers/specs/2026-12-06-multi-node-design.md`, sections "3. Shared files", "4. Connecting to data stores that move", "5. Security between nodes" (only the points marked in the tasks), and phase 1.

**Branch:** `feat/multi-node-clients`, cut from `feat/archive-store` (PR #358), because it reuses the archive store and the ARCHIVE_* settings. Rebase onto `feature/siem-implementation` after #356, #357 and #358 are merged.

## Rulings made while writing this plan

- **R1, Postgres multi-host (spec section 4 changed).** The spec says `DATABASE_URL` accepts several hosts. Checked against SQLAlchemy 2.1.9: `make_url` raises `ValueError` on `host1:5432,host2:5432`, so the URL form cannot work. Ruling: a new variable `DATABASE_HOSTS` (`host1:5432,host2:5432`) is read in code and turned into asyncpg `connect_args` (`host` list, `port` list, `target_session_attrs=read-write`). If `DATABASE_HOSTS` is unset, `DATABASE_URL` is used exactly as today. Cost if wrong: one extra config variable, no effect on single node.
- **R2, Redis.** Spec section 4 says Sentinel via `REDIS_SENTINELS`. The current code builds Redis clients in 8 places (`worker/worker/redis_client.py` and 7 `aioredis.from_url` calls in server-api). They all go through one factory after Task 4. Cost if wrong: a larger diff in server-api routes.
- **R3, rules and decoders on disk (spec section 3, first row, "verify during planning").** The consumer loads `DECODERS_DIR` and `RULES_DIR` from disk (compose lines 242-267). Task 6 checks whether UI-created rules are written to disk. If they are, Task 6 moves them to Postgres (the spec's rule). If not, Task 6 only documents the bundle requirement. Cost if wrong: a rule created on one node is missing on another until the next bundle upgrade.
- **R4, agent packages (spec section 3, row 3).** Task 7 first tests whether two builds from the same image give identical bytes. If yes, each node builds its own (spec default). If not, packages go to object storage. This plan only does the test and the decision record; the object-storage path is not built here unless Task 7 says so, and then it becomes a separate plan.

## Global Constraints

- Single node is unchanged. With `DATABASE_HOSTS`, `REDIS_SENTINELS` and `ELASTICSEARCH_HOSTS` all unset, every process behaves exactly as on `feat/archive-store`.
- No credentials, hostnames or IPs in code, tests or docs. Examples use `<host-1>`, `<sentinel-1>`, `<bucket>`. Test values use `127.0.0.1` ports or names that cannot resolve.
- The new variable names are the same in worker and server-api.
- `DATABASE_HOSTS`: comma-separated `host:port` items. `REDIS_SENTINELS`: comma-separated `host:port`. `REDIS_SENTINEL_MASTER`: default `mymaster`. `ELASTICSEARCH_HOSTS`: comma-separated URLs (`http://host:9200`). Each falls back to its single-value variable when empty.
- Blocking calls stay in threads, as in the rest of the worker.

## Review Focus

1. **The first Postgres host is down at process start.** Expected: the engine connects to the second host and the process starts. Test: Task 2 `test_engine_connects_when_first_host_is_down`, against the CI Postgres as the second host (CI only).
2. **A Postgres failover makes the old primary read-only.** Expected: `target_session_attrs=read-write` makes new connections go to the new primary; pooled connections are refreshed by `pool_pre_ping`. Test: Task 2 `test_pool_pre_ping_is_set_on_multi_host_engine`.
3. **An Elasticsearch host dies mid-request.** Expected: the request is retried on the next host; the dead host is skipped for a cooldown; a request that fails on every host raises the last error. Test: Task 3 `test_request_moves_to_next_host_when_one_is_down`.
4. **Redis Sentinel fails over.** Expected: the client asks Sentinel for the current master on each new connection, so a promoted replica is used without a restart. Test: Task 4 `test_factory_resolves_master_through_sentinel`.
5. **Two nodes enable Elasticsearch snapshots at the same time.** Expected: registering the same S3 repository twice is a no-op, not an error. Test: Task 6 `test_s3_repository_registration_is_idempotent`.

---

### Task 1: Configuration for host lists

**Files:**
- Modify: `worker/worker/config.py`, `server-api/app/core/config.py`
- Create: `worker/worker/hosts.py` (pure helpers, no I/O)
- Test: `tests/worker/test_hosts.py`

**Interfaces:**
- Produces (in `worker/worker/hosts.py`):
  - `def parse_hostports(value: str) -> list[tuple[str, int]]`: splits on commas, trims, splits `host:port` (port defaults to the caller's default, passed as `default_port: int`), raises `ValueError` on an empty item or a non-integer port. Signature: `parse_hostports(value: str, default_port: int) -> list[tuple[str, int]]`.
  - `def parse_urls(value: str) -> list[str]`: comma-split, trimmed, empty items dropped.
- Produces (settings, both services): `DATABASE_HOSTS: str = ""`, `REDIS_SENTINELS: str = ""`, `REDIS_SENTINEL_MASTER: str = "mymaster"`, `ELASTICSEARCH_HOSTS: str = ""`. Each read from the environment, the same way the existing settings are.

- [ ] **Step 1: Write the failing tests**

```python
def test_parse_hostports_defaults_port():
    assert parse_hostports("a, b:6380", 5432) == [("a", 5432), ("b", 6380)]

def test_parse_hostports_rejects_empty_item():
    with pytest.raises(ValueError):
        parse_hostports("a,,b", 5432)

def test_parse_hostports_rejects_bad_port():
    with pytest.raises(ValueError):
        parse_hostports("a:notaport", 5432)

def test_parse_urls_drops_empty_items():
    assert parse_urls("http://a:9200, ,http://b:9200") == ["http://a:9200", "http://b:9200"]
```

- [ ] **Step 2: Run** `pytest tests/worker/test_hosts.py -v`. Expected: FAIL, `ModuleNotFoundError: worker.hosts`.
- [ ] **Step 3: Implement** `worker/worker/hosts.py` and the four settings in both config files.
- [ ] **Step 4: Run** the same command. Expected: 4 passed.
- [ ] **Step 5: Commit** `feat(config): host list settings for Postgres, Redis Sentinel and Elasticsearch`.

### Task 2: Multi-host Postgres engine

**Files:**
- Create: `worker/worker/db_engine.py` (`build_engine(url: str, hosts: str, **kwargs)`), and the same helper for server-api at `server-api/app/core/db_engine.py`. The two images share no code (as with the archive reader), so the logic is duplicated and both copies are tested the same way.
- Modify: `worker/worker/database.py:9`, `server-api/app/core/database.py` (the engine creation).
- Test: `tests/worker/test_db_engine.py`, and `tests/server-api/test_db_engine.py`.

**Interfaces:**
- Consumes: Task 1 `parse_hostports`.
- Produces: `def build_engine(url: str, hosts: str, **kwargs) -> AsyncEngine`. When `hosts` is empty it returns `create_async_engine(url, **kwargs)`, exactly as today. Otherwise it passes `url` through `make_url`, takes the driver and credentials and database from it, and calls `create_async_engine` with `connect_args={"host": [h for h, _ in items], "port": [p for _, p in items], "target_session_attrs": "read-write"}` merged into the existing `connect_args`. Keep `pool_pre_ping=True`.

- [ ] **Step 1: Write the failing tests** (no real database needed: inspect the engine)

```python
def test_single_host_is_unchanged():
    eng = build_engine("postgresql+asyncpg://u:p@h:5432/d", "")
    assert eng.url.host == "h"

def test_host_list_goes_to_connect_args():
    eng = build_engine("postgresql+asyncpg://u:p@h:5432/d", "a:5432,b:5433")
    assert eng.dialect.... # use the engine's connect args: asserted through the pool's creator kwargs
    # assert connect_args == {"host": ["a","b"], "port": [5432,5433], "target_session_attrs": "read-write"}

def test_pool_pre_ping_is_set_on_multi_host_engine():
    assert build_engine("postgresql+asyncpg://u:p@h/d", "a,b").pool._pre_ping is True
```

The first failing test asserts `connect_args` exactly as above. Read them from the engine's `dialect` / `pool` internals, or refactor `build_engine` to return `(url, connect_args)` so the test can check it without the engine. Prefer the refactor: a pure function `engine_args(url, hosts) -> (url, kwargs)` tested directly, with `build_engine` as a one-line wrapper.

- [ ] **Step 2: Run** the tests. Expected: FAIL, module missing.
- [ ] **Step 3: Implement** `engine_args` and `build_engine`. Replace the two engine constructions.
- [ ] **Step 4: Integration test (CI only)** `tests/worker/test_db_engine_pg.int.py`: `DATABASE_HOSTS` = `127.0.0.1:1,<TEST host from TEST_DATABASE_URL>`. The first host refuses the connection; `SELECT 1` succeeds. Skipped without `TEST_DATABASE_URL`.
- [ ] **Step 5: Run** the unit tests, then the full worker and server-api suites. Expected: the same pass counts as the base, plus the new tests.
- [ ] **Step 6: Commit** `feat(db): multi-host Postgres engine, read-write target`.

### Task 3: Elasticsearch host rotation

**Files:**
- Create: `worker/worker/es_hosts.py`, a `HostPool` with `next_base() -> str`, `mark_down(base: str) -> None`, and `dead_for(...)`. The worker's `es_client.py` and the server-api ES client use it.
- Modify: `worker/worker/es_client.py` (`_get_client` and the request helper), `server-api/app/services/...` (the ES client module, find it with `grep -rn "ELASTICSEARCH_URL" server-api/app`).
- Test: `tests/worker/test_es_hosts.py`.

**Interfaces:**
- Produces: `class HostPool(urls: list[str], cooldown: float = 30.0, clock=time.monotonic)`.
  - `order() -> list[str]`: the healthy hosts in round-robin order, then the cooling-down hosts last.
  - `mark_down(url: str) -> None`.
- Produces: `async def request(pool: HostPool, method: str, path: str, **kwargs) -> httpx.Response`. It tries `pool.order()` in turn. A connection error or 502/503/504 marks the host down and moves on. Any other response returns as is. If every host fails it raises the last exception.

- [ ] **Step 1: Write the failing tests** (httpx.MockTransport per host)

```python
async def test_request_moves_to_next_host_when_one_is_down():
    # host A raises httpx.ConnectError; host B returns 200 -> response 200, A marked down
async def test_down_host_is_skipped_until_cooldown_passes():
    # clock advances 10 s: A not tried; advances 31 s: A tried again
async def test_all_hosts_down_raises_last_error():
    # both raise ConnectError -> httpx.ConnectError raised
async def test_4xx_is_returned_not_retried():
    # host A returns 404 -> returned, B never called, A not marked down
```

- [ ] **Step 2: Run** `pytest tests/worker/test_es_hosts.py -v`. Expected: FAIL, module missing.
- [ ] **Step 3: Implement** `HostPool` and `request`. Switch `es_client` to `request` for every call. With one URL the behaviour is the same as the single `httpx.AsyncClient`, so the existing `tests/worker/test_es_*` must stay green.
- [ ] **Step 4: Run** the new tests, then `pytest tests/worker -q --ignore=tests/worker/test_pipeline.int.test.py`. Expected: all pass.
- [ ] **Step 5: Commit** `feat(es): rotate across Elasticsearch hosts and skip dead ones for a cooldown`.

### Task 4: Redis factory with Sentinel

**Files:**
- Create: `worker/worker/redis_factory.py` (`async def get_client() -> Redis`, module singleton, same options as `worker/worker/redis_client.py`), and `server-api/app/core/redis_factory.py` with the same logic.
- Modify: `worker/worker/redis_client.py` (`get_redis` delegates to the factory), `worker/worker/ai_queue.py`, and every `aioredis.from_url(settings.REDIS_URL, ...)` call in server-api (`grep -rn "from_url(" server-api/app | grep -v tests` lists them: `alerts.py`, `auth.py`, `cases.py` (2), `flows.py`, `ingest.py`, `netflow.py`, `stream.py` (2), `syslog_sources.py`, `ueba.py`). Those routes create a new client per request today; after this task they share one.
- Test: `tests/worker/test_redis_factory.py`, and `tests/server-api/test_redis_factory.py`.

**Interfaces:**
- Produces: `def make_client(url: str, sentinels: str, master: str, **opts) -> redis.asyncio.Redis`. Without `sentinels`: `aioredis.from_url(url, **opts)`. With `sentinels`: `Sentinel(parse_hostports(sentinels, 26379), socket_timeout=..., ...).master_for(master, **opts)`. The opts are the same as today's (`decode_responses=True`, socket timeouts, `health_check_interval`).
- Produces: `async def get_client() -> Redis`, a process singleton built from the settings.

- [ ] **Step 1: Write the failing tests** (a fake `Sentinel` class that records its arguments)

```python
def test_no_sentinels_uses_url():  # from_url called with the URL, master_for not called
def test_sentinels_use_master_for():  # Sentinel built with the parsed hosts on port 26379 by default; master_for(master, decode_responses=True, ...)
async def test_get_client_is_a_singleton():  # two calls return the same object
```

- [ ] **Step 2: Run** the tests. Expected: FAIL, module missing.
- [ ] **Step 3: Implement** `make_client` and `get_client`, then replace the call sites. Every replaced call passes `decode_responses=True` as before.
- [ ] **Step 4: Run** the full worker and server-api suites. Expected: the same pass counts as the base, plus the new tests. Any test that patched `aioredis.from_url` in server-api is updated to patch `get_client` or `make_client`; name each one in the commit message.
- [ ] **Step 5: Commit** `feat(redis): one client factory, Sentinel-aware when REDIS_SENTINELS is set`.

### Task 5: Verify the Postgres and Redis reconnect rules end to end (CI)

**Files:**
- Create: `tests/worker/test_multi_host_reconnect.int.py` (skipped without `TEST_DATABASE_URL` and `TEST_REDIS_URL`).

**Interfaces:**
- Consumes: Tasks 2 and 4.

- [ ] **Step 1: Write the test.** It opens an engine with `DATABASE_HOSTS` pointing at a dead port then the test database, runs `SELECT 1`, then runs `SELECT 1` again after the pooled connection is killed with `pg_terminate_backend`. Expect both to succeed. The Redis half runs `make_client` with an unreachable Sentinel host first and asserts that a fallback to a plain URL works when `REDIS_SENTINELS` is empty.
- [ ] **Step 2: Run** locally. Expected: skipped. CI runs it against Postgres and Redis.
- [ ] **Step 3: Commit** `test(db): multi-host reconnect against real Postgres and Redis (CI)`.

### Task 6: Elasticsearch snapshots to an S3 repository

**Files:**
- Modify: `worker/worker/es_snapshots.py` (`ensure`, `policy_body`), `worker/worker/config.py` (`ES_SNAPSHOT_REPO` default `fs`, `ES_SNAPSHOT_BUCKET`, `ES_SNAPSHOT_BASE_PATH` default `adsiem`).
- Modify: `docker-compose.yml` only for the Elasticsearch service comment about keystore (no value).
- Test: `tests/worker/test_es_snapshots.py`.

**Interfaces:**
- Produces: `async def ensure(client) -> bool` keeps its signature. When `ES_SNAPSHOT_REPO == "s3"`, the repository body is `{"type": "s3", "settings": {"bucket": ES_SNAPSHOT_BUCKET, "base_path": ES_SNAPSHOT_BASE_PATH, "compress": True}}`. The S3 access keys are not in the body: Elasticsearch reads them from its keystore (`s3.client.default.access_key` and `.secret_key`), which the installer sets. The repository is registered with `PUT /_snapshot/<name>`, which is idempotent for the same body.
- Also: `policy_body` keeps its schema; the SLM repository name is the same.

- [ ] **Step 1: Write the failing tests** (httpx MockTransport)

```python
async def test_s3_repository_body_has_no_keys(): ...  # body equals the dict above; no "access_key" anywhere
async def test_s3_repository_registration_is_idempotent(): ...  # PUT twice with the same body -> both succeed, ensure True
async def test_fs_default_is_unchanged(): ...  # ES_SNAPSHOT_REPO unset -> body {"type": "fs", ...} as before
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** The repository name stays the existing one.
- [ ] **Step 4: Run** the worker suite. Expected: all pass.
- [ ] **Step 5: Commit** `feat(es): snapshot repository on S3 when configured`.

### Task 7: Decide agent packages: rebuild per node or object storage

**Files:**
- Create: `docs/operations/multi-node-packages.md` (the decision and the evidence).
- Create: `scripts/check-package-reproducible.sh` (builds the package twice from the same image and compares SHA-256).

**Interfaces:**
- None consumed or produced; this task only decides.

- [ ] **Step 1: Run the reproducibility check** on a machine with Docker (not this Windows workstation; production is the only Docker host and is not used for this). Record the two hashes in the doc.
- [ ] **Step 2: Decide.** If identical, the doc records "each node rebuilds at start; no object storage needed". If different, the doc records the object-storage path as a separate plan.
- [ ] **Step 3: Commit** `docs(multi-node): agent package strategy with reproducibility evidence`.

Note: Task 7 cannot run on this workstation. The implementer records it as "pending: run on a Docker host" and the controller decides when to run it.

### Task 8: pg_dump to object storage

**Files:**
- Create: `worker/worker/backup_upload.py` (a `python -m worker.backup_upload <file>` one-shot: uploads one dump to `ARCHIVE_S3_*` with `BACKUP_S3_PREFIX`, then verifies the uploaded size equals the local size).
- Modify: `scripts/backup.sh`. After a successful dump, if `BACKUP_S3_ENABLED=true`, run the upload through a shared volume and the worker image. The backup container keeps its own image (pg_dump version matches the server); the upload runs in a second one-shot container.
- Modify: `docker-compose.yml`: a `backup-upload` service using the worker image, reading `/backups` read-only, with `profiles: ["s3-backup"]`, so it only starts when the profile is set.
- Test: `tests/worker/test_backup_upload.py` (Stubber), plus a shell test (`tests/worker/test_backup_sh.py`) that runs `backup.sh --once` with a stub `pg_dump` and asserts the upload is invoked only when `BACKUP_S3_ENABLED=true`.

**Interfaces:**
- Consumes: `worker.archive.store.from_config`-style S3 settings; reuse `S3Store` from `worker/worker/archive/store.py` with a `BACKUP_S3_PREFIX` as the prefix.
- Produces: `def upload_dump(store: S3Store, path: Path) -> str` returning the object key; raises `ValueError` on size mismatch.

- [ ] **Step 1: Write the failing tests** (Stubber for the upload; the shell test with a stub `pg_dump` on PATH).
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** the uploader, the script branch and the compose service.
- [ ] **Step 4: Run** the tests. Expected: pass.
- [ ] **Step 5: Commit** `feat(backup): upload pg_dump files to object storage when enabled`.

### Task 9: Rules, decoders and GeoIP per node (verify and document)

**Files:**
- Create: `docs/operations/multi-node-shared-files.md`: the findings for rules, decoders and mmdb, with file paths.
- If Task 9's investigation finds UI-created rules written to disk: create a test `tests/server-api/test_rules_in_postgres.py` and move the write to Postgres. Otherwise no code change.

**Interfaces:**
- None consumed or produced beyond what is stated in the doc.

- [ ] **Step 1: Find out** whether any UI or API path writes files under `RULES_DIR` or `DECODERS_DIR`. Use `grep -rn "RULES_DIR\|DECODERS_DIR" server-api/app worker/worker` and read every writer. Record the result.
- [ ] **Step 2: Act on the result** as described in Files above. If a path writes to disk, the rule is R3: move it to Postgres in this task, with a test first.
- [ ] **Step 3: Commit** the doc (and the code change, if any) with the finding in the message.

---

## Self-review

1. **Spec coverage:** section 3 rows (rules, decoders → Task 9; mmdb → Task 9 doc; agent packages → Task 7; ES snapshot repo → Task 6; pg_dump → Task 8). Section 4 (Postgres → Tasks 1, 2, 5; ES → Task 3; Redis → Tasks 1, 4, 5). Section 5 (security between nodes) is deliberately not in this plan: TLS and service accounts belong to the ES, Postgres and Redis security work in phase 2, where the data stores themselves change. Gap, ruled.
2. **Type consistency:** `parse_hostports(value, default_port)` is used identically in Tasks 2 and 4. `HostPool` and `request` are used only in Task 3. `make_client` and `get_client` are used in Tasks 4 and 5. `upload_dump` is used only in Task 8.
3. **Review Focus:** every line has its test named in the owning task (Tasks 2, 3, 4, 6). Line 5 (idempotent registration) is Task 6.
4. **Proportion:** each task names files, interfaces and tests; no full code bodies are written out.

## Execution handoff

Plan saved to `docs/superpowers/plans/2026-12-06-multi-node-clients-and-shared-files.md`.

Before execution, the spec needs one correction: section 4 says `DATABASE_URL` accepts several hosts. That is not true for SQLAlchemy (ruling R1). The plan uses `DATABASE_HOSTS` instead.

Recommended execution: **Subagent-driven**. The tasks share interfaces (`parse_hostports`, the host pools, `make_client`) and a shipped mistake in Postgres or Redis failover would show up only in production, so each task gets its own reviewer. Native is the cheaper option if you prefer it.

Which approach should we use, and does the plan capture what you want?
