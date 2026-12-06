"""Read-only view of the log archive the worker writes (worker/worker/archive/chain.py).

Layout: `<root>/YYYY/Mon/<chain>-DD[.P].ndjson.gz` with a `<chain>-DD[.P].sum` beside it, in two
chains, `logs` and `alerts`. Each `.sum` holds the file's sha256 and the sha256 of the `.sum` of the
file written before it, so an edited, removed or reordered file breaks the chain. This module only
reads: the server-api container mounts the archive read-only. The parsing and the walk mirror
chain.py on purpose (the worker image and this one do not share code); tests/server-api/
test_log_archive.py checks both read the same files the same way."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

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
    path: Path  # the .sum

    @property
    def gz(self) -> Path:
        return self.path.parent / self.file


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(_CHUNK):
            h.update(chunk)
    return h.hexdigest()


def _parse(path: Path, chain: str) -> Entry | None:
    try:
        kv = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            k, _, v = line.partition(":")
            kv[k.strip()] = v.strip()
        if kv["file"] != path.name[: -len(".sum")] + ".ndjson.gz":
            raise ValueError("file does not name this .sum's own data file")
        part = path.stem.rsplit(".", 1)[1] if "." in path.stem else "1"
        return Entry(chain, date.fromisoformat(kv["day"]), int(part), int(kv["seq"]), kv["file"],
                     int(kv["records"]), kv.get("first") or None, kv.get("last") or None, kv["sha256"],
                     kv.get("previous_sha256") or None, path)
    except (OSError, KeyError, ValueError, IndexError):
        return None


def scan(root: Path, chain: str) -> tuple[list[Entry], list[Path]]:
    """Parsable .sum files in write order, and the ones that could not be read."""
    good, bad = [], []
    for p in Path(root).glob(f"*/*/{chain}-*.sum"):
        e = _parse(p, chain)
        if e:
            good.append(e)
        else:
            bad.append(p)
    return sorted(good, key=lambda e: e.seq), sorted(bad)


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


def listing(root: Path) -> dict:
    """What the archive holds, from the .sum files alone: no data file is opened."""
    root = Path(root)
    chains = {}
    for chain in CHAINS:
        entries, bad = scan(root, chain)
        files = []
        for e in sorted(entries, key=lambda e: (e.day, e.part), reverse=True):
            try:
                size = e.gz.stat().st_size
            except OSError:
                size = None  # the .sum exists but its data file does not: verify reports it
            files.append({"day": e.day.isoformat(), "part": e.part, "seq": e.seq, "file": e.file,
                          "records": e.records, "bytes": size, "first": e.first, "last": e.last,
                          "sha256": e.sha256})
        chains[chain] = {
            "files": files,
            "unreadable": [p.name for p in bad],
            "missing_days": [d.isoformat() for d in missing_days(entries)] if chain == "logs" else [],
        }
    return {"available": root.is_dir(), "chains": chains}


def resolve(root: Path, chain: str, name: str) -> Path | None:
    """The path of one archived file, or None. The name must match the archive's own pattern and
    belong to a parsable .sum, so nothing outside the archive's files can be named."""
    m = _NAME.match(name or "")
    if chain not in CHAINS or not m or m.group(1) != chain:
        return None
    stem = name[: -len(".sum")] if name.endswith(".sum") else name[: -len(".ndjson.gz")]
    for e in scan(root, chain)[0]:
        if e.path.name == stem + ".sum":
            return e.path if name.endswith(".sum") else (e.gz if e.gz.is_file() else None)
    return None


def verify(root: Path, *, hashes: bool, progress=None) -> dict:
    """Walk both chains in write order. `hashes=False` checks the links between .sum files only;
    `hashes=True` also recomputes every data file's sha256 (reads the whole archive)."""
    root = Path(root)
    out = {}
    for chain in CHAINS:
        entries, bad = scan(root, chain)
        problems = [f"{p.name}: unreadable .sum" for p in bad]
        by_seq = {e.seq: e for e in entries}
        for i, e in enumerate(entries):
            if progress:
                progress(chain, i, len(entries))
            if i:
                prev = by_seq.get(e.seq - 1)
                if prev is None:
                    problems.append(f"{e.path.name} (seq {e.seq}): previous (seq {e.seq - 1}) is missing, chain broken")
                elif e.previous_sha256 != _sha256_file(prev.path):
                    problems.append(f"{e.path.name} (seq {e.seq}): previous_sha256 does not match {prev.path.name}")
            if hashes:
                if not e.gz.is_file():
                    problems.append(f"{e.path.name} (seq {e.seq}): data file {e.file} is missing")
                elif _sha256_file(e.gz) != e.sha256:
                    problems.append(f"{e.path.name} (seq {e.seq}): sha256 of {e.file} does not match the .sum")
        gaps = [d.isoformat() for d in missing_days(entries)] if chain == "logs" else []
        out[chain] = {"files": len(entries), "problems": problems, "missing_days": gaps,
                      "ok": not problems and not gaps}
    out["ok"] = all(out[c]["ok"] for c in CHAINS)
    return out
