"""Read-only view of the log archive the worker writes (worker/worker/archive/chain.py).

Layout, as store keys: `YYYY/Mon/<chain>-DD[.P].ndjson.gz` with a `<chain>-DD[.P].sum` beside it, in two
chains, `logs` and `alerts`. Each `.sum` holds the file's sha256 and the sha256 of the `.sum` of the
file written before it, so an edited, removed or reordered file breaks the chain. This module only
reads, through services/archive_store.py (a read-only mount, or a bucket). The parsing and the walk mirror
chain.py on purpose (the worker image and this one do not share code); tests/server-api/
test_log_archive.py checks both read the same files the same way."""
from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from app.services.archive_store import ArchiveReader, LocalReader

CHAINS = ("logs", "alerts")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_NAME = re.compile(r"^(logs|alerts)-(\d{2})(?:\.(\d+))?\.(ndjson\.gz|sum)$")
_CHUNK = 1 << 20


@dataclass(frozen=True)
class Entry:
    chain: str
    day: date
    part: int
    seq: int
    file: str
    records: int
    first: str | None
    last: str | None
    sha256: str
    previous_sha256: str | None
    key: str  # the .sum

    @property
    def name(self) -> str:
        return _name(self.key)

    @property
    def gz_key(self) -> str:
        d = self.key.rpartition("/")[0]
        return f"{d}/{self.file}" if d else self.file


def _name(key: str) -> str:
    return key.rpartition("/")[2]


def _as_store(x: ArchiveReader | Path | str) -> ArchiveReader:
    return LocalReader(Path(x)) if isinstance(x, (Path, str)) else x


def _sha256(store: ArchiveReader, key: str) -> str:
    h = hashlib.sha256()
    with store.open(key) as f:
        while chunk := f.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _parse(store: ArchiveReader, key: str, chain: str) -> Entry | None:
    try:
        kv = {}
        for line in store.read_bytes(key).decode("utf-8").splitlines():
            k, _, v = line.partition(":")
            kv[k.strip()] = v.strip()
        stem = _name(key)[: -len(".sum")]
        if kv["file"] != stem + ".ndjson.gz":
            raise ValueError("file does not name this .sum's own data file")
        part = stem.rsplit(".", 1)[1] if "." in stem else "1"
        return Entry(chain, date.fromisoformat(kv["day"]), int(part), int(kv["seq"]), kv["file"],
                     int(kv["records"]), kv.get("first") or None, kv.get("last") or None, kv["sha256"],
                     kv.get("previous_sha256") or None, key)
    except (OSError, KeyError, ValueError, IndexError):
        return None


def scan(store: ArchiveReader | Path, chain: str) -> tuple[list[Entry], list[str]]:
    """Parsable .sum files in write order, and the keys of the ones that could not be read."""
    store = _as_store(store)
    good, bad = [], []
    for k in store.sum_keys(chain):
        e = _parse(store, k, chain)
        if e:
            good.append(e)
        else:
            bad.append(k)
    return sorted(good, key=lambda e: (e.seq, e.key)), sorted(bad)


def missing_days(entries: list[Entry], until: date | None = None) -> list[date]:
    """Days with no file between the first archived day and `until` (default: yesterday, UTC)."""
    if not entries:
        return []
    end = until or (datetime.now(timezone.utc).date() - timedelta(days=1))
    have = {e.day for e in entries}
    out, d = [], min(e.day for e in entries)
    while d <= end:
        if d not in have:
            out.append(d)
        d += timedelta(days=1)
    return out


def listing(store: ArchiveReader | Path) -> dict:
    """What the archive holds, from the .sum files alone: no data file is opened."""
    store = _as_store(store)
    chains = {}
    for chain in CHAINS:
        entries, bad = scan(store, chain)
        files = []
        for e in sorted(entries, key=lambda e: (e.day, e.part), reverse=True):
            try:
                size = store.size(e.gz_key)  # None: the .sum exists but its data file does not; verify reports it
            except OSError:
                size = None
            files.append({"day": e.day.isoformat(), "part": e.part, "seq": e.seq, "file": e.file,
                          "records": e.records, "bytes": size, "first": e.first, "last": e.last,
                          "sha256": e.sha256})
        chains[chain] = {
            "files": files,
            "unreadable": [_name(k) for k in bad],
            "missing_days": [d.isoformat() for d in missing_days(entries)] if chain == "logs" else [],
        }
    return {"available": store.usable(), "chains": chains}


def resolve(store: ArchiveReader | Path, chain: str, name: str) -> str | None:
    """The key of one archived file, or None. The name must match the archive's own pattern and
    belong to a parsable .sum, so nothing outside the archive's files can be named."""
    store = _as_store(store)
    m = _NAME.match(name or "")
    if chain not in CHAINS or not m or m.group(1) != chain:
        return None
    stem = name[: -len(".sum")] if name.endswith(".sum") else name[: -len(".ndjson.gz")]
    for e in scan(store, chain)[0]:
        if e.name == stem + ".sum":
            if name.endswith(".sum"):
                return e.key
            return e.gz_key if store.exists(e.gz_key) else None
    return None


def verify(store: ArchiveReader | Path, *, hashes: bool, progress=None) -> dict:
    """Walk both chains in write order. `hashes=False` checks the links between .sum files only;
    `hashes=True` also recomputes every data file's sha256 (reads the whole archive)."""
    store = _as_store(store)
    out = {}
    for chain in CHAINS:
        entries, bad = scan(store, chain)
        problems = [f"{_name(k)}: unreadable .sum" for k in bad]
        by_seq: dict[int, Entry] = {}
        for e in entries:
            by_seq.setdefault(e.seq, e)
        for i, e in enumerate(entries):
            if progress:
                progress(chain, i, len(entries))
            if i:
                prev = by_seq.get(e.seq - 1)
                if prev is None:
                    problems.append(f"{e.name} (seq {e.seq}): previous (seq {e.seq - 1}) is missing, chain broken")
                elif e.previous_sha256 != _sha256(store, prev.key):
                    problems.append(f"{e.name} (seq {e.seq}): previous_sha256 does not match {prev.name}")
            if hashes:
                if not store.exists(e.gz_key):
                    problems.append(f"{e.name} (seq {e.seq}): data file {e.file} is missing")
                elif _sha256(store, e.gz_key) != e.sha256:
                    problems.append(f"{e.name} (seq {e.seq}): sha256 of {e.file} does not match the .sum")
        for n, k in sorted(Counter(e.seq for e in entries).items()):
            if k > 1:
                problems.append(f"seq {n} is claimed by {k} files")
        gaps = [d.isoformat() for d in missing_days(entries)] if chain == "logs" else []
        out[chain] = {"files": len(entries), "problems": problems, "missing_days": gaps,
                      "ok": not problems and not gaps}
    out["ok"] = all(out[c]["ok"] for c in CHAINS)
    return out
