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
never read into it. Samples and sightings are read in one query each per page.

upload_samples offers candidates to CIP (check), then sends only the files CIP asks for
(PUT, streamed in 1 MiB chunks, never whole in memory). One cip_sent_samples row per
sha256 is written after CIP answered: uploaded, known (CIP already had it) or skipped
(CIP refused it, `reason` is its code). Nothing is written when CIP says its sample
storage is unavailable (503 samples_unavailable), is busy (429 busy on PUT) or when the file
vanished: all are tried again next cycle."""
from __future__ import annotations

import asyncio
import os
import re
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import httpx
import structlog
from sqlalchemy import text

from worker import config
from worker.cip_client import CipError, retriable, signed_post, signed_put_stream
from worker.cip_collect import _load_trust, _rfc3339, local_rule_names, safe_family

log = structlog.get_logger()

CHECK_PATH = "/api/v1/sync/samples/check"
PUT_PATH = "/api/v1/sync/samples/"
CHECK_BATCH = 200
MAX_CHECKS_PER_CYCLE = 2
MAX_UPLOADS_PER_CYCLE = 20
CHUNK = 1_048_576
RETRY_DELAY_SECONDS = 2.0
BUDGET_SECONDS = 240.0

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
            found.append(Candidate(s.sha256, int(s.size), s.file_type or "data", label,
                                   "known_malware" if known else "yara_builtin", s.first_seen))
            if len(found) >= limit:
                break
        if len(samples) < PAGE:
            break
    return found


_missing_logged = False


async def _retry(call, retry_delay: float):
    """Run call() with one retry when cip_client.retriable says so (connection error or 5xx;
    each attempt takes a new counter). Transport errors become CipError(0, transport_error)."""
    for attempt in (1, 2):
        try:
            return await call()
        except Exception as exc:
            if _unavailable(exc) or not retriable(exc) or attempt == 2:
                if isinstance(exc, httpx.HTTPError):
                    raise CipError(0, "transport_error", exc.__class__.__name__) from exc
                raise
        await asyncio.sleep(retry_delay)
    raise AssertionError("unreachable")


def _unavailable(exc: Exception) -> bool:
    return isinstance(exc, CipError) and exc.status == 503 and exc.code == "samples_unavailable"


async def _record(db, c: Candidate, state: str, reason: str | None = None) -> None:
    await db.execute(text(
        "INSERT INTO cip_sent_samples (sha256, state, reason, size, file_type, engine, label, sent_at) "
        "VALUES (:sha, :state, :reason, :size, :ft, :engine, :label, now()) ON CONFLICT (sha256) DO NOTHING"),
        {"sha": c.sha256, "state": state, "reason": reason, "size": c.size, "ft": c.file_type,
         "engine": c.engine, "label": c.label})
    await db.commit()


async def _chunks(fh) -> AsyncIterator[bytes]:
    try:
        while True:
            data = await asyncio.to_thread(fh.read, CHUNK)
            if not data:
                return
            yield data
    finally:
        fh.close()


async def _put_once(db, root: str, c: Candidate, client) -> httpx.Response | None:
    """One PUT attempt with a freshly opened file. None when the file is gone."""
    path = sample_file(root, c.sha256)
    if path is None:
        return None
    try:
        fh = await asyncio.to_thread(open, path, "rb")
    except OSError:
        return None
    try:
        size = os.fstat(fh.fileno()).st_size
        return await signed_put_stream(db, PUT_PATH + c.sha256, c.sha256, _chunks(fh), size, client=client)
    finally:
        fh.close()


async def _check(db, batch: list[Candidate], client, retry_delay: float) -> tuple[set[str], dict[int, str]]:
    resp = await _retry(lambda: signed_post(db, CHECK_PATH, {"items": [c.to_json() for c in batch]},
                                            client=client), retry_delay)
    try:
        body = resp.json()
        need = {s for s in body["need"] if isinstance(s, str)}
        rejected = {int(r["index"]): str(r["code"])[:40] for r in body.get("rejected", [])}
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        # An answer we cannot read must not mark the batch known: retry next cycle.
        raise CipError(200, "bad_response") from exc
    return need, rejected


async def upload_samples(db, *, client: httpx.AsyncClient | None = None,
                         retry_delay: float = RETRY_DELAY_SECONDS, root: str | None = None,
                         budget_seconds: float = BUDGET_SECONDS) -> int:
    """One cycle of sample upload; returns how many samples were uploaded. At most
    MAX_CHECKS_PER_CYCLE check requests of CHECK_BATCH candidates and MAX_UPLOADS_PER_CYCLE
    uploads; no new upload starts once budget_seconds have passed."""
    global _missing_logged
    root = root if root is not None else config.MALWARE_SAMPLES_DIR
    if not os.path.isdir(root):
        if not _missing_logged:
            log.warning("cip_samples_dir_missing")
            _missing_logged = True
        return 0
    started = time.monotonic()
    candidates = await collect_candidates(db, CHECK_BATCH * MAX_CHECKS_PER_CYCLE, root)
    wanted: list[Candidate] = []
    for first in range(0, len(candidates), CHECK_BATCH):
        batch = candidates[first:first + CHECK_BATCH]
        try:
            need, rejected = await _check(db, batch, client, retry_delay)
        except CipError as exc:
            if _unavailable(exc):
                return 0
            raise
        for i, c in enumerate(batch):
            if i in rejected:
                await _record(db, c, "skipped", rejected[i])
            elif c.sha256 in need:
                wanted.append(c)
            else:
                await _record(db, c, "known")
    uploaded = 0
    for c in wanted:
        if uploaded >= MAX_UPLOADS_PER_CYCLE or time.monotonic() - started >= budget_seconds:
            break
        try:
            resp = await _retry(lambda: _put_once(db, root, c, client), retry_delay)
        except CipError as exc:
            if _unavailable(exc):
                return uploaded
            if exc.status == 429 and exc.code == "busy":
                # CIP is already taking its maximum of uploads: stop for this cycle, nothing is written.
                log.info("cip_samples_busy")
                return uploaded
            if exc.status == 413 and exc.code == "sample_too_large":
                await _record(db, c, "skipped", "sample_too_large")
            elif exc.status == 422 and exc.code == "sha256_mismatch":
                await _record(db, c, "skipped", "sha256_mismatch")
            elif exc.status == 409 and exc.code == "check_first":
                log.info("cip_samples_check_first")
            else:
                raise
            continue
        except OSError:
            log.info("cip_samples_read_failed")
            continue
        if resp is None:  # the file vanished after check: tried again if it comes back
            continue
        await _record(db, c, "uploaded")
        uploaded += 1
    return uploaded
