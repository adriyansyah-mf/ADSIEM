"""Chained daily gzip files: the filesystem layer of the log archive.

Layout: `<root>/YYYY/Mon/<chain>-DD[.P].ndjson.gz` plus a `<chain>-DD[.P].sum`
beside it. Two chains exist, `logs` and `alerts`. Each `.sum` carries the
file's sha256, its `seq` (write order, which differs from date order when a
late part of an old day is written), and the sha256 of the `.sum` with
`seq - 1`, so an edited, removed or reordered file breaks the chain.

Files are written as `*.partial` and renamed, the `.gz` first and the `.sum`
last. A `.gz` without a `.sum` does not exist as far as readers go. The
blocking work (serialize, compress, hash) runs in threads: the worker shares
one event loop with ingest. This module knows nothing about Elasticsearch or
Postgres."""
from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import os
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import AsyncIterator, Callable, Iterator

CHAINS = ("logs", "alerts")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_FIELDS = ("file", "day", "seq", "records", "first", "last", "sha256", "previous", "previous_sha256")
_CHUNK = 1 << 20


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
    path: Path  # the .sum file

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


def _dir(root: Path, day: date) -> Path:
    return root / f"{day.year:04d}" / _MONTHS[day.month - 1]


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _parse(path: Path, chain: str) -> Sum | None:
    try:
        kv = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            k, _, v = line.partition(":")
            kv[k.strip()] = v.strip()
        if kv["file"] != path.name[:-len(".sum")] + ".ndjson.gz":
            raise ValueError("file does not name this .sum's own data file")
        part_s = path.stem.rsplit(".", 1)[1] if "." in path.stem else "1"
        return Sum(
            chain=chain, day=date.fromisoformat(kv["day"]), part=int(part_s), seq=int(kv["seq"]),
            file=kv["file"], records=int(kv["records"]), first=kv.get("first") or None,
            last=kv.get("last") or None, sha256=kv["sha256"], previous=kv.get("previous") or None,
            previous_sha256=kv.get("previous_sha256") or None, path=path,
        )
    except (OSError, KeyError, ValueError, IndexError):
        return None  # unreadable .sum: treated as absent; verify reports the gap


def _scan(root: Path, chain: str) -> tuple[list[Sum], list[Path]]:
    good, bad = [], []
    for p in Path(root).glob(f"*/*/{chain}-*.sum"):
        s = _parse(p, chain)
        if s:
            good.append(s)
        else:
            bad.append(p)
    return sorted(good, key=lambda s: s.seq), sorted(bad)


def sums(root: Path, chain: str) -> list[Sum]:
    return _scan(root, chain)[0]


def day_sums(root: Path, chain: str, day: date) -> list[Sum]:
    return [s for s in sums(root, chain) if s.day == day]


def day_records(root: Path, chain: str, day: date) -> int:
    return sum(s.records for s in day_sums(root, chain, day))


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


async def write(root: Path, chain: str, day: date, batches: AsyncIterator[list[dict]],
                time_key: Callable[[dict], str | None]) -> Sum:
    """Write the next part of `day` and link it to the current chain head."""
    root = Path(root)
    d = _dir(root, day)
    await asyncio.to_thread(d.mkdir, parents=True, exist_ok=True)
    for p in d.glob(f"{chain}-*.partial"):
        p.unlink(missing_ok=True)
    existing, bad = await asyncio.to_thread(_scan, root, chain)
    if bad:
        # Writing on would reuse its part or seq and could overwrite archived evidence.
        raise ValueError(f"unparseable .sum file, refusing to write: {bad[0]}")
    part = max((s.part for s in existing if s.day == day), default=0) + 1
    head = existing[-1] if existing else None
    stem = _stem(chain, day, part)
    gz_path, sum_path = d / f"{stem}.ndjson.gz", d / f"{stem}.sum"
    gz_tmp, sum_tmp = Path(f"{gz_path}.partial"), Path(f"{sum_path}.partial")
    records, first, last = 0, None, None
    raw = gz = None
    try:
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
        digest = await asyncio.to_thread(_sha256_file, gz_tmp)
        prev_sha = await asyncio.to_thread(_sha256_file, head.path) if head else None
        vals = {
            "file": gz_path.name, "day": day.isoformat(), "seq": (head.seq if head else 0) + 1,
            "records": records, "first": first, "last": last, "sha256": digest,
            "previous": head.path.name if head else None, "previous_sha256": prev_sha,
        }
        sum_tmp.write_text(_sum_text(vals), encoding="utf-8", newline="\n")
        os.replace(gz_tmp, gz_path)
        os.replace(sum_tmp, sum_path)  # the .sum lands last: the file exists only now
    except BaseException:
        for f in (gz, raw):
            try:
                if f is not None:
                    f.close()
            except Exception:
                pass
        gz_tmp.unlink(missing_ok=True)
        sum_tmp.unlink(missing_ok=True)
        raise
    return Sum(chain, day, part, vals["seq"], gz_path.name, records, first, last, digest,
               vals["previous"], prev_sha, sum_path)


def read(s: Sum) -> Iterator[dict]:
    with gzip.open(s.gz, "rt", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def verify(root: Path, chain: str, *, hashes: bool, until: date | None = None) -> Verdict:
    """Walk the chain in seq order. `hashes=False` checks the links only."""
    root = Path(root)
    all_sums, bad = _scan(root, chain)
    problems: list[str] = [f"{p.name}: unparseable .sum" for p in bad]
    if not all_sums:
        return Verdict(None, problems, [])
    by_seq = {s.seq: s for s in all_sums}
    anchor = all_sums[0]
    for s in all_sums:
        if s is not anchor:
            prev = by_seq.get(s.seq - 1)
            if prev is None:
                problems.append(f"{s.path.name} (seq {s.seq}): previous (seq {s.seq - 1}) is missing, chain broken")
            elif s.previous_sha256 != _sha256_file(prev.path):
                problems.append(f"{s.path.name} (seq {s.seq}): previous_sha256 does not match {prev.path.name}")
        if hashes:
            if not s.gz.exists():
                problems.append(f"{s.path.name} (seq {s.seq}): data file {s.file} is missing")
            elif _sha256_file(s.gz) != s.sha256:
                problems.append(f"{s.path.name} (seq {s.seq}): sha256 of {s.file} does not match the .sum")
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


def prune(root: Path, chain: str, before: date) -> int:
    """Delete files from the anchor forward while their day is older than `before`.
    Stops at the first young file so a late part never leaves a hole."""
    removed = 0
    for s in sums(Path(root), chain):
        if s.day >= before:
            break
        s.path.unlink(missing_ok=True)  # .sum first: without it the file does not exist
        s.gz.unlink(missing_ok=True)
        removed += 2
    return removed
