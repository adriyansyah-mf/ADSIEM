# worker/worker/cip_sync.py
"""Periodic signed sync with Central Intel (CIP): status, IOC upload, feedback, community pull.

Runs as a 'once' loop (one sender in the cluster), so the signed counter never races.
Only status 'connected' syncs. CIP errors never raise out of the loop.
"""
import asyncio
import time
from datetime import datetime, timezone

import httpx
import structlog
from sqlalchemy import select, text, update

from worker.cip_client import CipError, retriable, signed_post
from worker.cip_community import pull_community
from worker.cip_content import apply_staged, sync_content_step
from worker.cip_samples import upload_samples
from worker.cip_upload import upload_feedback, upload_iocs
from worker.models import CipConnection
from worker.redis_client import get_redis

log = structlog.get_logger()

CLIENT_VERSION = "1.0.0"  # same literal as server-api's central_intel.CLIENT_VERSION
SYNC_PATH = "/api/v1/sync/status"
CIP_SYNC_LOCK = 0x43495053594E43  # pg_try_advisory_lock key: one runner of the whole cycle
SYNC_NOW_KEY = "siem:cip_sync:now"
CONTENT_APPLY_KEY = "siem:cip_content:apply"  # set by the API when an admin applies the held package
POLL_SECONDS = 10
INTERVAL_SECONDS = 300
RETRY_DELAY_SECONDS = 30
CLOCK_SKEW_MESSAGE = "Jam server berbeda lebih dari 5 menit dengan Central Intel"
CONFLICT_MESSAGE = "Identitas dipakai ganda, enroll ulang"


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def _update(db, **values) -> None:
    await db.execute(update(CipConnection).where(CipConnection.id == 1).values(**values))
    await db.commit()


_retriable = retriable


def _message(exc: Exception) -> str:
    return str(exc) or exc.__class__.__name__


async def _stop_cycle(db, exc: CipError) -> bool:
    """The mapping shared by every step. True when the cycle must stop: the state is
    already written (revoked, frozen, clock skew) or there is no identity to sign with."""
    if exc.status == 0 and exc.code == "not_connected":
        log.info("cip_sync_not_connected")
        return True
    if exc.status == 401 and exc.code in ("revoked", "unknown_installation"):
        await _update(db, status="revoked", last_error=exc.message or exc.code)
        return True
    if exc.status == 409 and exc.code == "identity_conflict":
        await _update(db, status="frozen", last_error=CONFLICT_MESSAGE)
        return True
    if exc.status == 401 and exc.code == "clock_skew":
        # last_sync_at moves too, so the loop does not resend every 10 seconds
        await _update(db, last_sync_at=_now(), last_error=CLOCK_SKEW_MESSAGE)
        return True
    return False


async def _record_failure(db, failure: Exception) -> bool:
    """Write last_error for an unmapped or transient failure. Returns True when it is
    worth retrying (connection error or 5xx)."""
    unmapped = isinstance(failure, CipError) and failure.status < 500
    if unmapped:
        log.warning("cip_sync_unmapped_error", status=failure.status, code=failure.code)
    await _update(db, last_sync_at=_now(), last_error=_message(failure))
    return not unmapped and _retriable(failure)


async def _status_step(db, client, retry_delay: float) -> bool:
    """Heartbeat with one cycle-level retry (new counter). True when the IOC steps may run."""
    row = (await db.execute(select(CipConnection.last_error).where(CipConnection.id == 1))).one()
    payload = {"client_version": CLIENT_VERSION, "last_error": row.last_error}
    for attempt in (1, 2):
        try:
            await signed_post(db, SYNC_PATH, payload, client=client)
        except CipError as exc:
            if await _stop_cycle(db, exc):
                return False
            failure: Exception = exc
        except httpx.HTTPError as exc:
            failure = exc
        else:
            now = _now()
            await _update(db, last_sync_at=now, last_ok_at=now, last_error=None)
            return True
        if await _record_failure(db, failure) and attempt == 1:
            await asyncio.sleep(retry_delay)
            continue
        return False
    return False


async def _ioc_step(db, name: str, step) -> bool:
    """One IOC step. The step does its own in-cycle retry (same batch_id, new counter), so
    there is no second retry here. A failure is recorded and the cycle goes on (CIP keeps
    serving while the last good upload is under 7 days old); only revoked, frozen, clock
    skew or a missing identity stop it. 403 sharing_stale is a flag, not an error."""
    try:
        await step()
    except CipError as exc:
        if await _stop_cycle(db, exc):
            return False
        if exc.status == 403 and exc.code == "sharing_stale":
            await _update(db, sharing_stale=True)
            return True
        failure: Exception = exc
    except httpx.HTTPError as exc:
        failure = exc
    else:
        return True
    log.warning("cip_sync_step_failed", step=name)
    await _record_failure(db, failure)
    return True


async def _cycle(db, client, retry_delay: float) -> None:
    status = (await db.execute(select(CipConnection.status).where(CipConnection.id == 1))).scalar_one_or_none()
    if status != "connected":
        return
    if not await _status_step(db, client, retry_delay):
        return
    steps = (
        ("upload_iocs", lambda: upload_iocs(db, client=client, retry_delay=retry_delay)),
        ("upload_feedback", lambda: upload_feedback(db, client=client, retry_delay=retry_delay)),
        ("pull_community", lambda: pull_community(db, client=client)),
        ("upload_samples", lambda: upload_samples(db, client=client, retry_delay=min(retry_delay, 2.0))),
        ("sync_content", lambda: sync_content_step(db, client=client)),
    )
    for name, step in steps:
        if not await _ioc_step(db, name, step):
            return


async def sync_once(db, *, client: httpx.AsyncClient | None = None,
                    retry_delay: float = RETRY_DELAY_SECONDS) -> None:
    """One cycle: status, upload_iocs, upload_feedback, pull_community, upload_samples, sync_content. Any status failure
    stops the cycle (the IOC steps do not run). Exactly one runner at a time (a second one
    skips quietly): two overlapping pull_community runs could both meet a reset and
    overwrite the stored reset start. The lock is session level, so it lives on its own
    connection, which _unlock invalidates if the lock cannot be released."""
    await _locked(db, lambda: _cycle(db, client, retry_delay))


async def _locked(db, work) -> bool:
    """Run work() while holding the cycle's advisory lock. False when another runner has it."""
    async with db.bind.connect() as lock_conn:
        # AUTOCOMMIT: the lock connection must not sit idle in a transaction for the whole cycle
        await lock_conn.execution_options(isolation_level="AUTOCOMMIT")
        got = (await lock_conn.execute(text("SELECT pg_try_advisory_lock(:k)"),
                                       {"k": CIP_SYNC_LOCK})).scalar_one()
        if not got:
            log.info("cip_sync_skipped_locked")
            return False
        try:
            await work()
            return True
        finally:
            await _unlock(lock_conn)


async def apply_content_now(db) -> bool:
    """An admin applied the held content package: same lock as the cycle. False: not run (lock busy)."""
    return await _locked(db, lambda: apply_staged(db))


async def _unlock(lock_conn) -> None:
    """Release the session lock. If that fails, returns false or is cancelled, the connection
    still holds it, and a pool reset (a rollback) does not free session advisory locks, so
    the connection is invalidated: closed for real instead of going back to the pool."""
    released = False
    try:
        released = (await lock_conn.execute(text("SELECT pg_advisory_unlock(:k)"),
                                            {"k": CIP_SYNC_LOCK})).scalar_one() is True
    except Exception as exc:
        log.warning("cip_sync_unlock_failed", error=str(exc))
    except BaseException:  # cancelled mid-unlock: do not pool a connection that may hold it
        await asyncio.shield(lock_conn.invalidate())
        raise
    if not released:
        log.warning("cip_sync_unlock_not_released")
        await lock_conn.invalidate()


async def _due(db, flag: bool) -> bool:
    if flag:
        return True
    last = (await db.execute(select(CipConnection.last_sync_at)
                             .where(CipConnection.id == 1))).scalar_one_or_none()
    return last is None or time.time() - last.timestamp() >= INTERVAL_SECONDS


async def _apply_or_rearm(db, redis) -> None:
    """Apply the held package; when the lock is busy or the apply raises, put the admin's request
    back so the next pass tries again."""
    try:
        ran = await apply_content_now(db)
    except BaseException:
        await redis.set(CONTENT_APPLY_KEY, "1", ex=600)
        raise
    if not ran:
        await redis.set(CONTENT_APPLY_KEY, "1", ex=600)


async def cip_sync_loop() -> None:
    from worker.database import AsyncSessionLocal
    while True:
        try:
            redis = await get_redis()
            flag = await redis.getdel(SYNC_NOW_KEY) is not None
            apply_flag = await redis.getdel(CONTENT_APPLY_KEY) is not None
            async with AsyncSessionLocal() as db:
                if apply_flag:
                    await _apply_or_rearm(db, redis)
                if await _due(db, flag):
                    await sync_once(db)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.error("cip_sync_failed", error=str(exc))
        await asyncio.sleep(POLL_SECONDS)
