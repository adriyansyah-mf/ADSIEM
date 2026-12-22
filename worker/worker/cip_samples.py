# worker/worker/cip_samples.py
"""Malware samples for Central Intel (CIP): which stored files may be offered.

collect_candidates picks the samples whose bytes may leave. A sample qualifies only
when every rule below holds:

  * its row is stored and the file is really on disk under the samples root;
  * it is at most MAX_SAMPLE_BYTES;
  * a public engine named it: a known_malware sighting (a hash from a public feed),
    or a yara_match sighting whose rule identifier is defined by a rule of an origin
    in SHAREABLE_YARA_ORIGINS and by no other rule. A local rule that reuses a
    bundled identifier makes the match ambiguous, so the sample stays local;
    ML detections alone never qualify;
  * no trust list of any group covers its hash (cip_collect._load_trust);
  * it was never offered before (a cip_sent_samples row).

A Candidate holds the hash, size, file type, an optional public family label, the
engine and the first-seen time. File name, path, host, group and the rule text are
never read into it. Samples and sightings are read in one query each per page."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import text

from worker.cip_collect import _load_trust, _rfc3339, local_rule_names, safe_family

MAX_SAMPLE_BYTES = 104_857_600
SHAREABLE_YARA_ORIGINS = ("builtin", "cip")
PAGE = 500
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def sample_file(root: str, sha256: str) -> Path | None:
    """<root>/<ab>/<cd>/<sha256>.bin when sha256 is 64 lower-case hex and that real
    path is a file inside root (a symlink out of it does not count); else None."""
    if not isinstance(sha256, str) or not _SHA256.match(sha256):
        return None
    try:
        base = Path(root).resolve()
        path = base / sha256[:2] / sha256[2:4] / f"{sha256}.bin"
        real = path.resolve(strict=True)
        if not real.is_file() or not real.is_relative_to(base):
            return None
    except (OSError, ValueError, RuntimeError):
        return None
    return path


@dataclass(frozen=True)
class Candidate:
    sha256: str
    size: int
    file_type: str
    label: str | None
    engine: str
    first_seen: datetime

    def to_json(self) -> dict:
        return {"sha256": self.sha256, "size": self.size, "file_type": self.file_type, "label": self.label,
                "engine": self.engine, "first_seen": _rfc3339(self.first_seen)}


_SAMPLES = """
    SELECT s.sha256, s.size, s.file_type, s.first_seen
    FROM malware_samples s
    WHERE s.stored AND s.size <= :max_size
      AND (s.first_seen, s.sha256) > (:after_seen, :after_sha)
      AND NOT EXISTS (SELECT 1 FROM cip_sent_samples c WHERE c.sha256 = s.sha256)
      AND EXISTS (SELECT 1 FROM malware_sample_sightings g WHERE g.sha256 = s.sha256
                  AND g.source IN ('known_malware', 'yara_match'))
    ORDER BY s.first_seen, s.sha256 LIMIT :n"""
_SIGHTINGS = """
    SELECT DISTINCT sha256, source, rule FROM malware_sample_sightings
    WHERE sha256 = ANY(:shas) AND source IN ('known_malware', 'yara_match')"""


async def _shareable_rules(db) -> frozenset[str]:
    """Rule identifiers only shareable-origin rules define."""
    rows = (await db.execute(text("SELECT name, content, origin FROM yara_rules"))).all()
    shareable = local_rule_names((r.name, r.content) for r in rows if r.origin in SHAREABLE_YARA_ORIGINS)
    other = local_rule_names((r.name, r.content) for r in rows if r.origin not in SHAREABLE_YARA_ORIGINS)
    return shareable - other


async def collect_candidates(db, limit: int, root: str) -> list[Candidate]:
    """Up to `limit` samples that may be offered, oldest first. Writes nothing."""
    if limit < 1:
        return []
    trust = await _load_trust(db)
    rules = await _shareable_rules(db)
    found: list[Candidate] = []
    after = (datetime(1, 1, 1, tzinfo=timezone.utc), "")
    while len(found) < limit:
        samples = (await db.execute(text(_SAMPLES), {"max_size": MAX_SAMPLE_BYTES, "after_seen": after[0],
                                                     "after_sha": after[1], "n": PAGE})).all()
        if not samples:
            break
        sightings: dict[str, list] = {}
        for row in (await db.execute(text(_SIGHTINGS), {"shas": [s.sha256 for s in samples]})).all():
            sightings.setdefault(row.sha256, []).append(row)
        for s in samples:
            after = (s.first_seen, s.sha256)
            if not _SHA256.match(s.sha256) or trust.sha256(s.sha256) or sample_file(root, s.sha256) is None:
                continue
            known = [g.rule for g in sightings.get(s.sha256, ()) if g.source == "known_malware"]
            yara = [g.rule for g in sightings.get(s.sha256, ())
                    if g.source == "yara_match" and (g.rule or "").lower() in rules]
            if not known and not yara:
                continue
            label = next((f for f in (safe_family(r, trust.public_families) for r in known + yara) if f), None)
            found.append(Candidate(s.sha256, int(s.size), s.file_type or "", label,
                                   "known_malware" if known else "yara_builtin", s.first_seen))
            if len(found) >= limit:
                break
        if len(samples) < PAGE:
            break
    return found
