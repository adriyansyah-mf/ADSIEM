# worker/worker/cip_upload.py
"""Upload shareable IOCs and false-positive feedback to Central Intel (CIP).

upload_iocs runs up to MAX_BATCHES_PER_CYCLE batches of at most BATCH_SIZE reports
(cip_collect.collect). Every cycle posts at least one batch, even an empty one, so
CIP sees the installation is alive and the cursors move past rows that are not
shareable. A batch is committed in one transaction: the sent log (cip_sent_iocs,
what the "Dikirim" page shows), the upload cursors and last_upload_ok_at. Only
reports CIP accepted are logged; the ones it rejected by index are not, but the
cursor still moves past them (they would be rejected again).

Failures. A connection error or a 5xx (cip_client.retriable; not a read timeout) is retried once, with the same
batch_id (CIP dedupes by batch_id, so a request that did arrive is not counted
twice). If the retry fails too the CipError goes up, the cursor stays and nothing
is logged: the next cycle collects the same rows again. A 4xx is never retried.
429 is not retried either: the limit is per time window, so a second request a
moment later would only be refused again; the error goes up and the next cycle
(minutes later) is the retry.
"""
import asyncio
import uuid
from datetime import datetime, timezone

import httpx
from sqlalchemy import text

from worker.cip_client import CipError, retriable, signed_post
from worker.cip_collect import collect

MAX_BATCHES_PER_CYCLE = 5
BATCH_SIZE = 5000
FEEDBACK_BATCH = 5000
IOCS_PATH = "/api/v1/sync/iocs"
FEEDBACK_PATH = "/api/v1/sync/feedback"
RETRY_DELAY_SECONDS = 2


async def _post(db, path: str, payload: dict, client, retry_delay: float) -> httpx.Response:
    """POST with one retry (same payload, so the same batch_id, new counter) only when
    cip_client.retriable says so: a connection error or 5xx. A read timeout or any other
    error is raised at once; the next cycle sends a new batch (CIP dedupes per org)."""
    for attempt in (1, 2):
        try:
            return await signed_post(db, path, payload, client=client)
        except Exception as exc:
            if not retriable(exc) or attempt == 2:
                if isinstance(exc, httpx.HTTPError):
                    raise CipError(0, "transport_error", exc.__class__.__name__) from exc
                raise
        await asyncio.sleep(retry_delay)
    raise AssertionError("unreachable")


def _rejected_indexes(resp: httpx.Response, size: int) -> set[int]:
    try:
        rejected = resp.json()["rejected"]
        return {item["index"] for item in rejected
                if isinstance(item["index"], int) and 0 <= item["index"] < size}
    except (ValueError, KeyError, TypeError):
        raise CipError(resp.status_code, "bad_response", "answer to the IOC upload cannot be read") from None


async def upload_iocs(db, *, client: httpx.AsyncClient | None = None,
                      retry_delay: float = RETRY_DELAY_SECONDS) -> int:
    """Run one upload cycle and return how many reports CIP accepted."""
    accepted_total = 0
    for _ in range(MAX_BATCHES_PER_CYCLE):
        reports, positions = await collect(db, BATCH_SIZE)
        batch_id = uuid.uuid4()
        payload = {"batch_id": str(batch_id), "items": [r.to_json() for r in reports]}
        resp = await _post(db, IOCS_PATH, payload, client, retry_delay)
        rejected = _rejected_indexes(resp, len(reports))
        sent = [r for i, r in enumerate(reports) if i not in rejected]
        now = datetime.now(timezone.utc)

        if sent:
            await db.execute(text(
                "INSERT INTO cip_sent_iocs (batch_id, ioc_type, value, kind, category, sent_at) "
                "SELECT :batch_id, t, v, k, c, :now FROM unnest("
                "CAST(:types AS text[]), CAST(:values AS text[]), CAST(:kinds AS text[]), CAST(:categories AS text[])"
                ") AS u(t, v, k, c)"),
                {"batch_id": batch_id, "now": now, "types": [r.type for r in sent],
                 "values": [r.value for r in sent], "kinds": [r.kind for r in sent],
                 "categories": [r.category for r in sent]})
        for source, position in positions.items():
            await db.execute(text(
                "INSERT INTO cip_upload_cursors (source, position, updated_at) VALUES (:source, :position, :now) "
                "ON CONFLICT (source) DO UPDATE SET position = EXCLUDED.position, updated_at = EXCLUDED.updated_at"),
                {"source": source, "position": position, "now": now})
        await db.execute(text("UPDATE cip_connection SET last_upload_ok_at = :now WHERE id = 1"), {"now": now})
        await db.commit()

        accepted_total += len(sent)
        if len(reports) < BATCH_SIZE:
            break
    return accepted_total


async def upload_feedback(db, *, client: httpx.AsyncClient | None = None,
                          retry_delay: float = RETRY_DELAY_SECONDS) -> int:
    """Send the queued false-positive verdicts (at most 5000) and mark them sent. Returns
    how many were sent. Nothing is requested when the queue is empty. CIP keeps one vote
    per organization and indicator, so a resend after a failed answer is harmless."""
    rows = (await db.execute(text(
        "SELECT id, ioc_type, value FROM cip_pending_feedback WHERE sent_at IS NULL ORDER BY id LIMIT :n"),
        {"n": FEEDBACK_BATCH})).all()
    if not rows:
        return 0
    payload = {"items": [{"type": r.ioc_type, "value": r.value, "reason": "false_positive"} for r in rows]}
    await _post(db, FEEDBACK_PATH, payload, client, retry_delay)
    await db.execute(text("UPDATE cip_pending_feedback SET sent_at = :now WHERE id = ANY(:ids)"),
                     {"now": datetime.now(timezone.utc), "ids": [r.id for r in rows]})
    await db.commit()
    return len(rows)
