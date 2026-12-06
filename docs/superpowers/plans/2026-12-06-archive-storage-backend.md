# Archive Storage Backend (multi-node phase 1a) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The daily log archive can live on the local disk (as today) or in any S3-compatible
store, with one writer per chain across hosts and a chain that a second writer cannot fork.

**Architecture:** A small synchronous `Store` interface (`local`, `s3`) sits under
`worker/worker/archive/chain.py`. Every archive function that takes a `root: Path` today
accepts a `Store` or a `Path`; a `Path` becomes a `LocalStore`, so the single-node code path
and its tests stay as they are. Writers claim each `seq` with a create-if-absent marker before
they upload. On `s3`, the per-chain writer lock is a Postgres advisory lock on the phase 0
lease connection instead of `flock`. server-api reads through a mirrored read-only store and
streams downloads.

**Tech Stack:** Python 3.12, asyncio, boto3 (S3 API; `IfNoneMatch="*"` conditional put),
asyncpg advisory locks (`worker/worker/singleton.py`), FastAPI `StreamingResponse`, pytest,
botocore `Stubber`, MinIO in CI for the integration test.

**Spec:** `docs/superpowers/specs/2026-12-06-multi-node-design.md`, section "2. Archive storage
backend", and phase 1 in "Phases".

**Branch:** `feat/archive-store`, cut from `feat/run-once-loops` (PR #356). This plan uses
`worker.singleton`. Rebase onto `feature/siem-implementation` once #356 is merged.

**Phase 1 is three plans.** This is 1a. 1b covers multi-host clients and shared files: spec
sections 3 and 4, the ES `s3` snapshot repo, pg_dump to object storage, and the agent
packages. 1c covers the installer (`single` and `scale`), the offline bundle and watchtower
being off in multi node. Each plan ships on its own.

## Global Constraints

- The object keys are the same as today's paths: `YYYY/Mon/<chain>-DD[.P].ndjson.gz` and `.sum`. The `.sum` text format is unchanged.
- `single` uses `local` by default. With `ARCHIVE_BACKEND` unset, behaviour, files and directory layout are exactly as today, apart from the new `.seq/` claim directory (Task 2). The local backend needs no new service.
- An archived `.sum` is never overwritten: every `.sum` write is create-if-absent.
- `local` keeps the existing `flock` writer lock (`worker/worker/archive/lock.py`). On `s3`, writer exclusion uses the Postgres lease `archive:<chain>`.
- Retention settings (`retention_archive_days`, `retention_logs_days`, `retention_alerts_days`) and their defaults stay untouched.
- No credentials, hostnames or IPs in code, tests, docs or compose. S3 keys come from the environment only.
- New environment variables, the same names in worker and server-api: `ARCHIVE_BACKEND` (`local` | `s3`, default `local`), `ARCHIVE_S3_ENDPOINT`, `ARCHIVE_S3_BUCKET`, `ARCHIVE_S3_PREFIX` (default empty), `ARCHIVE_S3_REGION` (default `us-east-1`), `ARCHIVE_S3_ACCESS_KEY`, `ARCHIVE_S3_SECRET_KEY`, `ARCHIVE_S3_CA_BUNDLE` (optional), `ARCHIVE_SPOOL_DIR` (default the system temp dir), `ARCHIVE_S3_OBJECT_LOCK_DAYS` (default `0` = off).
- Blocking I/O stays in `asyncio.to_thread`, as today. The worker shares one event loop with ingest.

## Review Focus

1. **The spool disk fills mid-write on `s3`.** Expected: the write raises, nothing is uploaded, the chain head is unchanged, `archive_failed` is reported, and no ES day is purged. Test: Task 2 `test_spool_failure_uploads_nothing`.
2. **The object store is unreachable when maintenance runs.** Expected: `usable()` is False, `archive_dir_unavailable` is reported, the purge gate stays closed, and ES keeps every day. Test: Task 3 `test_unusable_store_purges_nothing`.
3. **The `.gz` uploads but the `.sum` put fails.** Expected: the orphan `.gz` is invisible to readers, and the next write reuses the same part key and overwrites it. `.gz` puts are therefore plain puts; only `.sum` and claims are create-if-absent. Test: Task 2 `test_orphan_gz_is_overwritten_by_next_write`.
4. **The lease connection drops while a writer holds `archive:<chain>`, so a second writer starts.** Expected: at most one of them completes a given `seq`; the other raises `ChainConflict` and leaves no `.sum`. Test: Task 2 `test_claim_lost_midwrite_aborts`.
5. **A multi-GB archive file is downloaded from `s3`.** Expected: it is streamed in chunks, server-api memory stays bounded, and the download is audited as today. Test: Task 6 `test_download_streams_in_chunks`.

---

### Task 1: `Store` interface and `LocalStore`

**Files:**
- Create: `worker/worker/archive/store.py`
- Test: `tests/worker/test_archive_store.py`

**Interfaces:**
- Produces:
  - `class Exists(Exception)`: a create-if-absent put found the key taken.
  - `class Store(Protocol)` with these methods:

    | Method | Returns / behaviour |
    |---|---|
    | `name` | `str` |
    | `usable()` | `bool` |
    | `sum_keys(chain: str)` | `list[str]`, keys matching `*/*/<chain>-*.sum` |
    | `read_bytes(key)` | `bytes` |
    | `open(key)` | `BinaryIO` |
    | `size(key)` | `int \| None` |
    | `exists(key)` | `bool` |
    | `spool(key)` | `Path`: a writable local temp path for the object's bytes |
    | `put_file(key, src: Path, *, if_absent: bool)` | `None`; consumes `src` |
    | `put_bytes(key, data: bytes, *, if_absent: bool)` | `None` |
    | `delete(key)` | `None`; a missing key is fine |
    | `free_bytes()` | `int \| None`; `None` means no local disk limit |

  - `class LocalStore(root: Path)`.
  - `def as_store(x: Store | Path | str) -> Store`: a `Path` or `str` becomes a `LocalStore`.
  - Keys always use `/` as the separator, whatever the OS.

- [ ] **Step 1: Write the failing tests**

```python
def test_put_file_if_absent_refuses_existing(tmp_path):
    s = LocalStore(tmp_path)
    src = s.spool("2026/Dec/logs-01.sum"); src.write_bytes(b"a")
    s.put_file("2026/Dec/logs-01.sum", src, if_absent=True)
    src2 = s.spool("2026/Dec/logs-01.sum"); src2.write_bytes(b"b")
    with pytest.raises(Exists):
        s.put_file("2026/Dec/logs-01.sum", src2, if_absent=True)
    assert s.read_bytes("2026/Dec/logs-01.sum") == b"a"
    assert not src2.exists()            # a refused put still consumes its spool file

def test_put_file_replaces_when_not_if_absent(tmp_path): ...   # second put wins, bytes == b"b"
def test_put_bytes_if_absent(tmp_path): ...                    # Exists on second call
def test_sum_keys_matches_layout_only(tmp_path):
    # files at 2026/Dec/logs-01.sum, 2026/Dec/logs-01.2.sum, 2026/Dec/alerts-01.sum,
    # .seq/logs-0000000001, 2026/logs-01.sum (wrong depth)
    assert sorted(LocalStore(tmp_path).sum_keys("logs")) == ["2026/Dec/logs-01.2.sum", "2026/Dec/logs-01.sum"]
def test_spool_is_partial_beside_target(tmp_path):
    assert LocalStore(tmp_path).spool("2026/Dec/logs-01.ndjson.gz") == tmp_path / "2026/Dec/logs-01.ndjson.gz.partial"
def test_size_none_and_delete_missing_ok(tmp_path): ...
def test_usable_false_for_missing_root(tmp_path):
    assert not LocalStore(tmp_path / "nope").usable()
def test_as_store_wraps_path(tmp_path):
    assert isinstance(as_store(tmp_path), LocalStore) and as_store(LocalStore(tmp_path)).name == "local"
```

- [ ] **Step 2: Run** `pytest tests/worker/test_archive_store.py -v`. Expected: FAIL, `ModuleNotFoundError: worker.archive.store`.
- [ ] **Step 3: Implement `LocalStore`** in `worker/worker/archive/store.py`.
  - `put_file(if_absent=False)` uses `os.replace`.
  - `put_file(if_absent=True)` uses `os.link(src, dst)`, which raises `FileExistsError` if `dst` exists (that becomes `Exists`), then unlinks `src`. Both are atomic on POSIX and NTFS.
  - `put_bytes(if_absent=True)` uses `os.open(O_CREAT | O_EXCL)`.
  - `spool` creates the parent directory.
  - `usable` returns `root.is_dir() and os.access(root, os.W_OK)`, the same as `run.root_usable` today.
  - `free_bytes` returns `shutil.disk_usage(root).free`.
- [ ] **Step 4: Run** `pytest tests/worker/test_archive_store.py -v`. Expected: 8 passed.
- [ ] **Step 5: Commit** `feat(archive): Store interface with a local backend`.

### Task 2: chain on `Store`, with seq claims

**Files:**
- Modify: `worker/worker/archive/chain.py` (all of it)
- Test: `tests/worker/test_archive_chain.py` (existing 15 tests unchanged; add the new ones)

**Interfaces:**
- Consumes: Task 1 (`Store`, `Exists`, `as_store`).
- Produces:
  - `Sum` with `key: str`, the `.sum` key, in place of `path: Path`. `gz_key` is a property.
  - `Sum.path` and `Sum.gz` remain as properties for `LocalStore` only, so existing tests and callers keep working until Task 3.
  - `class ChainConflict(Exception)`.
  - Every public function (`sums`, `day_sums`, `day_records`, `write`, `read`, `verify`, `prune`) takes `store: Store | Path` as its first argument.
  - `read(s)` becomes `read(store, s)`. Task 3 updates its callers.
  - The claim key is `.seq/<chain>-<seq:010d>`. Its body is `"<nonce> <sum key>\n"`, where `nonce` is `uuid4().hex`.

- [ ] **Step 1: Write the failing tests** (`LocalStore(tmp_path)`; `_rows` gives one batch)

```python
async def test_write_refuses_when_seq_already_completed(tmp_path, monkeypatch):
    st = LocalStore(tmp_path)
    s1 = await chain.write(st, "logs", D1, _rows(2), _tk)
    stale = chain._scan(st, "logs")          # what a second writer read before the first finished
    await chain.write(st, "logs", D3, _rows(1), _tk)   # completes seq 2 (claim + .sum)
    monkeypatch.setattr(chain, "_scan", lambda *_: stale)
    with pytest.raises(chain.ChainConflict):
        await chain.write(st, "logs", D2, _rows(1), _tk)   # also computes seq 2
    monkeypatch.undo()
    assert [s.seq for s in chain.sums(st, "logs")] == [1, 2]   # nothing new landed
    assert chain.day_sums(st, "logs", D2) == []

async def test_stale_claim_without_sum_is_taken_over(tmp_path):
    # claim for seq 1 exists, its .sum does not (writer died): write succeeds as seq 1
async def test_claim_lost_midwrite_aborts(tmp_path):
    # batches() generator overwrites the claim with another nonce while writing:
    # write raises ChainConflict, no .sum for the day, its .gz is gone
async def test_orphan_gz_is_overwritten_by_next_write(tmp_path):
    # a .gz at the next part key with no .sum: write succeeds, gz content is the new one
async def test_spool_failure_uploads_nothing(tmp_path):
    # store whose spool() path is in a missing read-only dir (or put_file raises OSError):
    # write raises, sum_keys unchanged, no .seq claim left behind
async def test_verify_reports_duplicate_seq(tmp_path):
    # two .sum files with seq 2 -> problems contains "seq 2 is claimed by 2 files"
async def test_prune_removes_claims_below_anchor(tmp_path):
    # after prune of seq 1..2, .seq/logs-0000000001 and ...02 are gone, ...03 stays
```

- [ ] **Step 2: Run** `pytest tests/worker/test_archive_chain.py -v`. Expected: the 7 new tests FAIL; the 15 existing ones pass.
- [ ] **Step 3: Implement** in `chain.py`. Before the full suite is green, nothing outside `chain.py` changes, apart from Task 3's call sites if they break.

  `write(store, chain, day, batches, time_key)`:
  1. Scan as today: an unparseable `.sum` raises; compute `part`, `head` and `seq`.
  2. Claim the seq with `put_bytes(claim, nonce+key, if_absent=True)`. On `Exists`, read the claim:
     - If the `.sum` it names exists, raise `ChainConflict`.
     - Otherwise the previous writer died: overwrite the claim with `if_absent=False`.
  3. Write the gz into `store.spool(gz_key)` (blocking work in threads, as today), then `put_file(gz_key, if_absent=False)`.
  4. Build the `.sum` text in `store.spool(sum_key)`. `previous_sha256` is the sha256 of `store.read_bytes(head.key)`.
  5. Re-read the claim. If its nonce is not ours, delete `gz_key` and raise `ChainConflict`.
  6. `put_file(sum_key, if_absent=True)`. On `Exists`, delete `gz_key` and raise `ChainConflict`.
  7. On any exception, delete both spool paths and, if we still own it, the claim. The `.gz` is left alone, because it is invisible without its `.sum`.

  Other functions:
  - `verify` adds `f"seq {n} is claimed by {k} files"` for every duplicated seq.
  - `prune` deletes claims with seq below the new anchor's seq.
  - `_sha256_file` becomes `_sha256(store, key)`, streaming through `store.open`.
- [ ] **Step 4: Run** `pytest tests/worker/test_archive_chain.py tests/worker/test_archive_store.py -v`. Expected: all pass.
- [ ] **Step 5: Commit** `feat(archive): chain writes through a Store and claims each seq`.

### Task 3: archive callers on `Store`

**Files:**
- Modify:
  - `worker/worker/archive/es.py` (`_discard`, `_count_lines`, `_existing_ids`, `restore_day`)
  - `worker/worker/archive/run.py` (`root_usable`, `_room`, `archive_and_purge`, `archive_before_delete`, `prune_archive`, `check_links`, `_late_parts`)
  - `worker/worker/maintenance.py:109-155, 230-262`
  - `worker/worker/archive/__main__.py`
  - `worker/worker/config.py` (the new variables from Global Constraints)
- Test: the existing `tests/worker/test_archive_{es,run,cli,lock}.py` and `test_retention_archive.py` must stay green unchanged; add to `tests/worker/test_archive_run.py`.

**Interfaces:**
- Consumes: Task 2.
- Produces:
  - `store.from_config() -> Store`. It returns `LocalStore(config.ARCHIVE_DIR)` when `ARCHIVE_BACKEND` is `local`. For `s3` it raises `NotImplementedError` until Task 4.
  - `run.py` gets the store from `store.from_config()` in place of `Path(config.ARCHIVE_DIR)`.
  - `_room` returns `(True, estimate, -1)` when `free_bytes()` is `None`.
  - `archive_lock(store, chain)` keys on `store`. For `LocalStore` it does what it does today with `root = store.root`.

- [ ] **Step 1: Write the failing tests**

```python
async def test_unusable_store_purges_nothing(monkeypatch):
    # from_config -> fake store with usable() False; archive_and_purge reports
    # archive_dir_unavailable and delete_day is never called
async def test_store_without_disk_limit_skips_room_check(monkeypatch):
    # fake store free_bytes() None, huge estimate: export_day is called (no backup_disk_low)
```

- [ ] **Step 2: Run** `pytest tests/worker/test_archive_run.py -v`. Expected: the 2 new tests FAIL.
- [ ] **Step 3: Implement** the call-site changes. `maintenance._purge_alerts(archive_root=...)` becomes `archive_store=`. The CLI keeps `--root` for the local backend; without `--root` it uses `from_config()`.
- [ ] **Step 4: Run** `pytest tests/worker -q --ignore=tests/worker/test_pipeline.int.test.py`. Expected: all pass, with the count equal to the base plus the new tests.
- [ ] **Step 5: Commit** `refactor(archive): maintenance, disk guard and CLI use the configured store`.

### Task 4: `S3Store`

**Files:**
- Modify: `worker/worker/archive/store.py`, `worker/requirements.txt` (`boto3>=1.35`, the first release with `IfNoneMatch` on `put_object`)
- Test:
  - `tests/worker/test_archive_store_s3.py` (botocore `Stubber`)
  - `tests/worker/test_archive_s3_minio.int.py` (real MinIO, skipped without `TEST_S3_ENDPOINT`)
- Modify: `.github/workflows/ci.yml`. Add a step before pytest:

  ```
  docker run -d --name minio -p 9000:9000 -e MINIO_ROOT_USER=ci -e MINIO_ROOT_PASSWORD=ci-secret-123 minio/minio server /data
  ```

  Wait on `curl -sf localhost:9000/minio/health/live`. Pass `TEST_S3_ENDPOINT=http://localhost:9000`, `TEST_S3_ACCESS_KEY=ci` and `TEST_S3_SECRET_KEY=ci-secret-123`. These are throwaway CI values, like the existing `JWT_SECRET` there.

**Interfaces:**
- Consumes: Task 1 Protocol.
- Produces:
  - `class S3Store(client, bucket: str, prefix: str = "", spool_dir: Path | None = None, lock_days: int = 0)`.
  - `from_config()` builds one from the `ARCHIVE_S3_*` variables (`ARCHIVE_S3_CA_BUNDLE` becomes `verify=`).

- [ ] **Step 1: Write the failing tests** (Stubber)

```python
def test_if_absent_sends_if_none_match(): ...   # expected_params include IfNoneMatch="*"
def test_precondition_failed_maps_to_exists():   # 412 PreconditionFailed -> Exists
def test_sum_keys_lists_with_prefix_and_filters_layout(): ...  # paginated list_objects_v2, prefix "p/"
def test_size_none_on_404(): ...
def test_usable_false_when_head_bucket_fails(): ...
def test_free_bytes_is_none(): ...
def test_object_lock_days_sets_retention():      # lock_days=30 -> ObjectLockMode="COMPLIANCE",
                                                 # ObjectLockRetainUntilDate ~ now+30d on every put
```

The integration test (`.int.py`) does a full `chain.write` ×3 → `verify(hashes=True)` ok → `prune` round-trip against MinIO, and a real `Exists` on the second create-if-absent put of the same key.
- [ ] **Step 2: Run** `pytest tests/worker/test_archive_store_s3.py -v`. Expected: FAIL (no `S3Store`).
- [ ] **Step 3: Implement** with boto3 calls run synchronously (callers already use threads).
  - `open` returns the `StreamingBody`.
  - `put_file` uses `upload_file` for `if_absent=False`. For `if_absent=True` it uses `put_object(Body=f, IfNoneMatch="*")`, because `upload_file` cannot set it; `.sum` files and claims are small.
  - `delete` on an object-locked key raises. `chain.prune` catches `PermissionError`, which `S3Store` maps from `AccessDenied`. It then stops at that file and logs `archive_prune_locked`.
- [ ] **Step 4: Run** the Stubber tests. Expected: 7 passed. The integration test is skipped locally and runs in CI.
- [ ] **Step 5: Commit** `feat(archive): S3 backend with conditional puts and optional object lock`.

### Task 5: writer lock across hosts and lease keepalives

**Files:**
- Modify: `worker/worker/singleton.py`, `worker/worker/archive/lock.py`
- Test: `tests/worker/test_singleton.py`, `tests/worker/test_archive_lock.py`

**Interfaces:**
- Consumes: `LeaseConnection.try_acquire/release` (phase 0) and Task 3's `archive_lock(store, chain)`.
- Produces:
  - `singleton.hold(name: str, *, timeout: float | None, lease=None, poll: float = 1.0)`, an async context manager. It raises `TimeoutError` when `timeout` passes, and releases the lock on exit.
  - `archive_lock` takes the in-process `asyncio.Lock` first. In one session, advisory locks are re-entrant, so this lock is what keeps two tasks of one process apart. It then takes `flock` for `LocalStore`, or `hold(f"archive:{chain}")` otherwise. `LockTimeout` is raised for both.
  - The lease connect passes `server_settings={"tcp_keepalives_idle": "15", "tcp_keepalives_interval": "5", "tcp_keepalives_count": "3"}`. This is phase 0 review finding M1.

- [ ] **Step 1: Write the failing tests** (the FakeServer from `test_singleton.py`)

```python
async def test_hold_waits_until_free(): ...       # grant [False, False, True], poll=0.01: enters on 3rd try
async def test_hold_timeout_raises(): ...          # grant False, timeout=0.05 -> TimeoutError, no unlock sent
async def test_hold_releases_on_exit(): ...        # pg_advisory_unlock sent with lease_key(name)
async def test_lease_connect_sets_keepalives(): ...# FakeServer.connect records kwargs["server_settings"]
async def test_s3_archive_lock_uses_lease(monkeypatch):  # in test_archive_lock.py: non-local fake store,
    # hold() patched to record names: archive_lock(store, "logs") enters hold("archive:logs");
    # two tasks of one process still run one after the other
```

- [ ] **Step 2: Run** `pytest tests/worker/test_singleton.py tests/worker/test_archive_lock.py -v`. Expected: the 5 new tests FAIL.
- [ ] **Step 3: Implement.** `FakeServer.connect` gains `**kwargs`. Add a `test_singleton_pg.int.py` case: two `hold` calls on separate connections, where the second waits until the first exits.
- [ ] **Step 4: Run** the full worker suite. Expected: all pass.
- [ ] **Step 5: Commit** `feat(archive): one writer per chain across hosts on the s3 backend`.

### Task 6: server-api reads through the store and streams downloads

**Files:**
- Create: `server-api/app/services/archive_store.py`, a read-only mirror of Task 1 and Task 4 (`usable`, `sum_keys`, `read_bytes`, `open`, `size`, `exists`, `from_settings()`). The images share no code, as `log_archive.py` already notes.
- Modify:
  - `server-api/app/services/log_archive.py` (`scan`, `listing`, `resolve`, `verify` take `store | Path`)
  - `server-api/app/api/routes/log_archive.py` (`_root()` becomes `_store()`; `download` returns a `StreamingResponse` with `Content-Length` from `size`)
  - `server-api/app/core/config.py` (the same variable names)
  - `server-api/requirements.txt` (`boto3>=1.35`)
- Test: `tests/server-api/test_log_archive.py` (the parity test stays green and gains a duplicate-seq parity case), `tests/server-api/test_log_archive_route.py`.

**Interfaces:**
- Consumes: the key layout and claim format from Task 2. `resolve` returns a key, not a `Path`.

- [ ] **Step 1: Write the failing tests**

```python
async def test_download_streams_in_chunks(...):
    # fake store whose open() yields a 5 MiB body that counts reads; response body equals it,
    # Content-Length == size, more than one read happened (not one .read()), audit row written
async def test_listing_from_s3_like_store(...):  # fake non-local store: listing() bytes from size()
def test_verify_reports_duplicate_seq_like_worker(tmp_path): ...  # parity with chain.verify
```

- [ ] **Step 2: Run** `pytest tests/server-api/test_log_archive.py tests/server-api/test_log_archive_route.py -v`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement.** Streaming reads 1 MiB chunks from `store.open(key)` in `asyncio.to_thread`. On `local`, keep `FileResponse`: it is what runs today, and it supports range requests.
- [ ] **Step 4: Run** `pytest tests/server-api -q`. Expected: no new failures against the base run.
- [ ] **Step 5: Commit** `feat(archive): Log Archive page lists, verifies and streams from either backend`.

### Task 7: compose wiring and operator notes

**Files:**
- Modify: `docker-compose.yml`. Pass the `ARCHIVE_*` variables through to `worker` and `server-api` with `${VAR:-}` defaults, and `ARCHIVE_BACKEND: ${ARCHIVE_BACKEND:-local}`. The `/archive` mounts stay.
- Modify: `.env.example` (the variables, commented, with no values) and `docs/` operator page on the log archive (if one exists; otherwise the README archive section). Cover `local` vs `s3`, the bucket needing object lock enabled at creation for `ARCHIVE_S3_OBJECT_LOCK_DAYS`, and that switching backends does not move existing files.
- Test: `tests/server-api/test_compose_archive_env.py`. It parses the compose file and asserts that both services carry every `ARCHIVE_*` name, and that `ARCHIVE_BACKEND` defaults to `local`.

- [ ] **Step 1: Write the test.** **Step 2: Run** it; expected FAIL. **Step 3:** Wire the variables. **Step 4: Run** it; expected PASS. **Step 5: Commit** `chore(archive): pass archive backend settings through compose`.

## Verification after the plan (spec, phase 1 "How we know it works")

This belongs to the `scale` test on 3 VMs in plan 1c. It is listed here so it is not lost:
- Run workers on both app nodes with `ARCHIVE_BACKEND=s3` against bundled MinIO.
- Kill one app node during ingest.
- `python -m worker.archive verify` then reports `ok` for both chains, with no duplicate seq.
