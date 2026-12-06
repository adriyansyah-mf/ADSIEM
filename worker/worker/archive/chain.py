"""Chained daily gzip files: the storage layer of the log archive.

Layout, as Store keys: `YYYY/Mon/<chain>-DD[.P].ndjson.gz` plus a
`<chain>-DD[.P].sum` beside it. Two chains exist, `logs` and `alerts`. Each
`.sum` carries the file's sha256, its `seq` (write order, which differs from
date order when a late part of an old day is written), and the sha256 of the
`.sum` with `seq - 1`, so an edited, removed or reordered file breaks the chain.

A writer builds both files in the store's spool, then claims its seq:
`.seq/<chain>-<seq:010d>`, created only if absent, holding
`"<nonce> <sum key> <unix seconds>\\n"`. A claim whose `.sum` exists is a
finished seq, so two writers (on different hosts too) never both complete one.
A claim without its `.sum` belongs to a dead writer and is taken over: on a
LocalStore at once (the archive flock rules out a live one), on any other
store only once older than CLAIM_STALE_SECONDS; a younger one there is a
conflict, and the next run retries. A writer whose claim was taken over sees its nonce gone and
aborts. After the claim the `.gz` is put, then the `.sum` (create-if-absent).
A conflict never deletes the `.gz`: it may be the winner's. A `.gz` without
a `.sum` does not exist as far as readers go, and the next write replaces it. The
blocking work (serialize, compress, hash, upload) runs in threads: the worker
shares one event loop with ingest. This module knows nothing about
Elasticsearch or Postgres."""
from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import AsyncIterator, BinaryIO, Callable, Iterator

import structlog

from worker.archive.store import Exists, LocalStore, Store, as_store

CHAINS = ("logs", "alerts")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_FIELDS = ("file", "day", "seq", "records", "first", "last", "sha256", "previous", "previous_sha256")
_CHUNK = 1 << 20
log = structlog.get_logger()
CLAIM_STALE_SECONDS = 900  # off a LocalStore, a claim without its .sum is a dead writer's only once this old


class ChainConflict(Exception):
    """Another writer completed, or took over, the seq this write claimed."""


@dataclass(frozen=True)
class Sum:
    chain: str
    day: date
    part: int
    seq: int
    file: str
    records: int
    first: str | None
    last: str | None
    sha256: str
    previous: str | None
    previous_sha256: str | None
    key: str  # the .sum
    root: Path | None = field(default=None, compare=False, repr=False)  # set for a LocalStore only

    @property
    def gz_key(self) -> str:
        d = self.key.rpartition("/")[0]
        return f"{d}/{self.file}" if d else self.file

    @property
    def path(self) -> Path:
        """The .sum on disk, for a LocalStore only."""
        if self.root is None:
            raise ValueError(f"{self.key} is not on a local disk")
        return self.root.joinpath(*self.key.split("/"))

    @property
    def gz(self) -> Path:
        return self.path.parent / self.file


@dataclass
class Verdict:
    anchor: Sum | None
    problems: list[str]
    missing_days: list[date]


def _stem(chain: str, day: date, part: int) -> str:
    return f"{chain}-{day.day:02d}" + (f".{part}" if part > 1 else "")


def _dir_key(day: date) -> str:
    return f"{day.year:04d}/{_MONTHS[day.month - 1]}"


def _name(key: str) -> str:
    return key.rpartition("/")[2]


def _claim_key(chain: str, seq: int) -> str:
    return f".seq/{chain}-{seq:010d}"


def _root(store: Store) -> Path | None:
    return store.root if isinstance(store, LocalStore) else None


def _digest(f: BinaryIO) -> str:
    h = hashlib.sha256()
    while chunk := f.read(_CHUNK):
        h.update(chunk)
    return h.hexdigest()


def _sha256(store: Store, key: str) -> str:
    with store.open(key) as f:
        return _digest(f)


def _sha256_local(p: Path) -> str:
    with open(p, "rb") as f:
        return _digest(f)


def _parse(store: Store, key: str, chain: str) -> Sum | None:
    try:
        kv = {}
        for line in store.read_bytes(key).decode("utf-8").splitlines():
            k, _, v = line.partition(":")
            kv[k.strip()] = v.strip()
        stem = _name(key)[:-len(".sum")]
        if kv["file"] != stem + ".ndjson.gz":
            raise ValueError("file does not name this .sum's own data file")
        part_s = stem.rsplit(".", 1)[1] if "." in stem else "1"
        return Sum(
            chain=chain, day=date.fromisoformat(kv["day"]), part=int(part_s), seq=int(kv["seq"]),
            file=kv["file"], records=int(kv["records"]), first=kv.get("first") or None,
            last=kv.get("last") or None, sha256=kv["sha256"], previous=kv.get("previous") or None,
            previous_sha256=kv.get("previous_sha256") or None, key=key, root=_root(store),
        )
    except (OSError, KeyError, ValueError, IndexError):
        return None  # unreadable .sum: treated as absent; verify reports the gap


def _scan(store: Store | Path, chain: str) -> tuple[list[Sum], list[str]]:
    store = as_store(store)
    good, bad = [], []
    for k in store.sum_keys(chain):
        s = _parse(store, k, chain)
        if s:
            good.append(s)
        else:
            bad.append(k)
    return sorted(good, key=lambda s: (s.seq, s.key)), sorted(bad)


def sums(store: Store | Path, chain: str) -> list[Sum]:
    return _scan(store, chain)[0]


def day_sums(store: Store | Path, chain: str, day: date) -> list[Sum]:
    return [s for s in sums(store, chain) if s.day == day]


def day_records(store: Store | Path, chain: str, day: date) -> int:
    return sum(s.records for s in day_sums(store, chain, day))


def encode_lines(objs: list) -> bytes:
    """NDJSON, one object per line, in UTF-8. A string that is not valid Unicode (a lone
    surrogate, which a JSON escape of one decodes to) cannot be UTF-8: such a batch is
    written with ASCII escapes instead, which json.loads reads back to the same value."""
    if not objs:
        return b""
    try:
        return ("\n".join(json.dumps(o, separators=(",", ":"), ensure_ascii=False) for o in objs) + "\n").encode("utf-8")
    except UnicodeEncodeError:
        return ("\n".join(json.dumps(o, separators=(",", ":")) for o in objs) + "\n").encode("ascii")


def _write_batch(gz, batch: list[dict], time_key) -> tuple[int, list[str]]:
    times = []
    for r in batch:
        t = time_key(r)
        if t is not None:
            times.append(t)
    if batch:
        gz.write(encode_lines(batch))
    return len(batch), times


def _sum_text(vals: dict) -> str:
    out = ""
    for k in _FIELDS:
        v = "" if vals[k] is None else vals[k]
        out += f"{k}: {v}\n"
    return out


def _drop_stale_spools(store: LocalStore, chain: str, day: date) -> None:
    d = store.root.joinpath(*_dir_key(day).split("/"))
    for p in d.glob(f"{chain}-*.partial"):
        p.unlink(missing_ok=True)


def _now() -> int:
    return int(time.time())


def _read_claim(store: Store, claim: str) -> tuple[str | None, str | None, int | None]:
    """(nonce, sum key, unix seconds) of a claim; None for each part it lacks."""
    try:
        body = store.read_bytes(claim).decode("utf-8")
    except FileNotFoundError:
        return None, None, None
    parts = body.rstrip("\n").split(" ")
    nonce = parts[0] or None
    named = parts[1] if len(parts) > 1 and parts[1] else None
    try:
        at = int(parts[2]) if len(parts) > 2 else None
    except ValueError:
        at = None  # unreadable time: as stale as none
    return nonce, named, at


def _claim_seq(store: Store, claim: str, nonce: str, sum_key: str) -> None:
    body = f"{nonce} {sum_key} {_now()}\n".encode("utf-8")
    try:
        store.put_bytes(claim, body, if_absent=True)
        return
    except Exists:
        pass
    _, named, at = _read_claim(store, claim)
    if named and store.exists(named):
        raise ChainConflict(f"{claim} is already written as {named}")
    # A LocalStore runs under the archive flock, so a claim without its .sum is always a
    # dead writer's. A shared store may hold a live writer's: wait until it is stale.
    if not isinstance(store, LocalStore) and at is not None and _now() - at <= CLAIM_STALE_SECONDS:
        raise ChainConflict(f"{claim} is held by a writer still within {CLAIM_STALE_SECONDS}s")
    store.put_bytes(claim, body, if_absent=False)  # its writer died before its .sum landed


def _release_own_claim(store: Store, claim: str, nonce: str) -> None:
    if _read_claim(store, claim)[0] == nonce:
        store.delete(claim)


async def write(store: Store | Path, chain: str, day: date, batches: AsyncIterator[list[dict]],
                time_key: Callable[[dict], str | None]) -> Sum:
    """Write the next part of `day` and link it to the current chain head."""
    store = as_store(store)
    if isinstance(store, LocalStore):
        await asyncio.to_thread(_drop_stale_spools, store, chain, day)
    existing, bad = await asyncio.to_thread(_scan, store, chain)
    if bad:
        # Writing on would reuse its part or seq and could overwrite archived evidence.
        raise ValueError(f"unparseable .sum file, refusing to write: {bad[0]}")
    part = max((s.part for s in existing if s.day == day), default=0) + 1
    head = existing[-1] if existing else None
    seq = (head.seq if head else 0) + 1
    base = f"{_dir_key(day)}/{_stem(chain, day, part)}"
    gz_key, sum_key = f"{base}.ndjson.gz", f"{base}.sum"
    claim, nonce = _claim_key(chain, seq), uuid.uuid4().hex
    gz_tmp = sum_tmp = None
    records, first, last = 0, None, None
    raw = gz = None
    try:
        gz_tmp = await asyncio.to_thread(store.spool, gz_key)
        sum_tmp = await asyncio.to_thread(store.spool, sum_key)
        raw = await asyncio.to_thread(open, gz_tmp, "wb")
        gz = gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=6, mtime=0)
        async for batch in batches:
            n, times = await asyncio.to_thread(_write_batch, gz, batch, time_key)
            records += n
            if times:
                lo, hi = min(times), max(times)
                first = lo if first is None or lo < first else first
                last = hi if last is None or hi > last else last
        await asyncio.to_thread(gz.close)
        await asyncio.to_thread(raw.close)
        digest = await asyncio.to_thread(_sha256_local, gz_tmp)
        prev_sha = await asyncio.to_thread(_sha256, store, head.key) if head else None
        vals = {
            "file": _name(gz_key), "day": day.isoformat(), "seq": seq,
            "records": records, "first": first, "last": last, "sha256": digest,
            "previous": _name(head.key) if head else None, "previous_sha256": prev_sha,
        }
        await asyncio.to_thread(sum_tmp.write_text, _sum_text(vals), encoding="utf-8", newline="\n")
        # Everything is built: claim only now, so claim to .sum spans just the uploads.
        await asyncio.to_thread(_claim_seq, store, claim, nonce, sum_key)
        await asyncio.to_thread(store.put_file, gz_key, gz_tmp, if_absent=False)
        # On a conflict the .gz stays: it may be the winner's, and without a .sum it does not exist.
        if (await asyncio.to_thread(_read_claim, store, claim))[0] != nonce:
            raise ChainConflict(f"{claim} was taken over while writing {sum_key}")
        try:
            await asyncio.to_thread(store.put_file, sum_key, sum_tmp, if_absent=True)  # lands last
        except Exists:
            raise ChainConflict(f"{sum_key} already exists") from None
    except BaseException:
        for f in (gz, raw):
            try:
                if f is not None:
                    f.close()
            except Exception:
                pass
        for p in (gz_tmp, sum_tmp):
            if p is not None:
                p.unlink(missing_ok=True)
        try:
            await asyncio.to_thread(_release_own_claim, store, claim, nonce)
        except Exception:
            pass
        raise
    return Sum(chain, day, part, seq, vals["file"], records, first, last, digest,
               vals["previous"], prev_sha, sum_key, _root(store))


def discard(store: Store | Path, s: Sum) -> None:
    """Remove the chain head `s`, a write its caller rejected, and release its seq.
    Blocking on a remote store: async callers run it through asyncio.to_thread."""
    store = as_store(store)
    store.delete(s.key)  # .sum first: without it the file does not exist
    store.delete(s.gz_key)
    claim = _claim_key(s.chain, s.seq)
    if _read_claim(store, claim)[1] == s.key:
        store.delete(claim)


def read(store: Store | Path | Sum, s: Sum | None = None) -> Iterator[dict]:
    """The records of `s`. The one-argument form `read(s)` takes a Sum from a LocalStore
    and stays only until its callers pass the store."""
    if s is None:
        if not isinstance(store, Sum) or store.root is None:
            raise TypeError("read(s) needs a Sum from a LocalStore; call read(store, s)")
        store, s = store.root, store
    st = as_store(store)
    with st.open(s.gz_key) as raw, gzip.open(raw, "rt", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def verify(store: Store | Path, chain: str, *, hashes: bool, until: date | None = None) -> Verdict:
    """Walk the chain in seq order. `hashes=False` checks the links only."""
    store = as_store(store)
    all_sums, bad = _scan(store, chain)
    problems: list[str] = [f"{_name(k)}: unparseable .sum" for k in bad]
    if not all_sums:
        return Verdict(None, problems, [])
    by_seq: dict[int, Sum] = {}
    for s in all_sums:
        by_seq.setdefault(s.seq, s)
    anchor = all_sums[0]
    for s in all_sums:
        name = _name(s.key)
        if s is not anchor:
            prev = by_seq.get(s.seq - 1)
            if prev is None:
                problems.append(f"{name} (seq {s.seq}): previous (seq {s.seq - 1}) is missing, chain broken")
            elif s.previous_sha256 != _sha256(store, prev.key):
                problems.append(f"{name} (seq {s.seq}): previous_sha256 does not match {_name(prev.key)}")
        if hashes:
            if not store.exists(s.gz_key):
                problems.append(f"{name} (seq {s.seq}): data file {s.file} is missing")
            elif _sha256(store, s.gz_key) != s.sha256:
                problems.append(f"{name} (seq {s.seq}): sha256 of {s.file} does not match the .sum")
    for n, k in sorted(Counter(s.seq for s in all_sums).items()):
        if k > 1:
            problems.append(f"seq {n} is claimed by {k} files")
    missing: list[date] = []
    if chain == "logs":
        end = until or (datetime.now(timezone.utc).date() - timedelta(days=1))
        have = {s.day for s in all_sums}
        d = anchor.day
        while d <= end:
            if d not in have:
                missing.append(d)
            d += timedelta(days=1)
    return Verdict(anchor, problems, missing)


def prune(store: Store | Path, chain: str, before: date) -> int:
    """Delete files from the anchor forward while their day is older than `before`.
    Stops at the first young file so a late part never leaves a hole. Claims below
    the new anchor go too."""
    store = as_store(store)
    all_sums = sums(store, chain)
    removed = 0
    pruned: list[Sum] = []
    for s in all_sums:
        if s.day >= before:
            break
        try:
            store.delete(s.key)  # .sum first: without it the file does not exist
        except PermissionError:
            log.warning("archive_prune_locked", chain=chain, key=s.key)
            break
        try:
            store.delete(s.gz_key)
        except PermissionError:
            log.warning("archive_prune_locked", chain=chain, key=s.gz_key)
            removed += 1  # the .sum is gone, so the file no longer exists: the anchor moves on
            pruned.append(s)
            break
        pruned.append(s)
        removed += 2
    if pruned:
        rest = all_sums[len(pruned):]
        stop = rest[0].seq if rest else pruned[-1].seq + 1
        for n in range(pruned[0].seq, stop):
            try:
                store.delete(_claim_key(chain, n))
            except PermissionError:
                log.warning("archive_prune_locked", chain=chain, key=_claim_key(chain, n))
                break
    return removed
