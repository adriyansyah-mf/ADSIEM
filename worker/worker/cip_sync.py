# worker/worker/cip_sync.py
"""Periodic signed status sync to Central Intel (CIP).

Runs as a 'once' loop (one sender in the cluster), so the signed counter never races.
Only status 'connected' syncs. CIP errors never raise out of the loop.
"""
import asyncio
import time
from datetime import datetime, timezone

import httpx
import structlog
from sqlalchemy import select, update

from worker.cip_client import CipError, signed_post
from worker.models import CipConnection
from worker.redis_client import get_redis

log = structlog.get_logger()

CLIENT_VERSION = "1.0.0"  # same literal as server-api's central_intel.CLIENT_VERSION
SYNC_PATH = "/api/v1/sync/status"
SYNC_NOW_KEY = "siem:cip_sync:now"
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


def _retriable(exc: Exception) -> bool:
    """Connection errors and 5xx only. A read timeout is never retried: the first request
    may still reach CIP, and a second counter could then look like a duplicate identity."""
    if isinstance(exc, CipError):
        return exc.status >= 500
    if isinstance(exc, httpx.TimeoutException):
        return isinstance(exc, (httpx.ConnectTimeout, httpx.PoolTimeout))
    return isinstance(exc, httpx.TransportError)


def _message(exc: Exception) -> str:
    return str(exc) or exc.__class__.__name__


async def sync_once(db, *, client: httpx.AsyncClient | None = None,
                    retry_delay: float = RETRY_DELAY_SECONDS) -> None:
    row = (await db.execute(select(CipConnection.status, CipConnection.last_error)
                            .where(CipConnection.id == 1))).one_or_none()
    if row is None or row.status != "connected":
        return
    payload = {"client_version": CLIENT_VERSION, "last_error": row.last_error}

    for attempt in (1, 2):
        try:
            await signed_post(db, SYNC_PATH, payload, client=client)
        except CipError as exc:
            if exc.status == 0 and exc.code == "not_connected":
                log.info("cip_sync_not_connected")
                return
            if exc.status == 401 and exc.code in ("revoked", "unknown_installation"):
                await _update(db, status="revoked", last_error=exc.message or exc.code)
                return
            if exc.status == 409 and exc.code == "identity_conflict":
                await _update(db, status="frozen", last_error=CONFLICT_MESSAGE)
                return
            if exc.status == 401 and exc.code == "clock_skew":
                # last_sync_at moves too, so the loop does not resend every 10 seconds
                await _update(db, last_sync_at=_now(), last_error=CLOCK_SKEW_MESSAGE)
                return
            failure: Exception = exc
        except httpx.HTTPError as exc:
            failure = exc
        else:
            now = _now()
            await _update(db, last_sync_at=now, last_ok_at=now, last_error=None)
            return

        if not isinstance(failure, CipError) or failure.status >= 500:
            await _update(db, last_sync_at=_now(), last_error=_message(failure))
        else:
            log.warning("cip_sync_unmapped_error", status=failure.status, code=failure.code)
            await _update(db, last_sync_at=_now(), last_error=_message(failure))
            return
        if attempt == 1 and _retriable(failure):
            await asyncio.sleep(retry_delay)
            continue
        return


async def _due(db, flag: bool) -> bool:
    if flag:
        return True
    last = (await db.execute(select(CipConnection.last_sync_at)
                             .where(CipConnection.id == 1))).scalar_one_or_none()
    return last is None or time.time() - last.timestamp() >= INTERVAL_SECONDS


async def cip_sync_loop() -> None:
    from worker.database import AsyncSessionLocal
    while True:
        try:
            redis = await get_redis()
            flag = await redis.getdel(SYNC_NOW_KEY) is not None
            async with AsyncSessionLocal() as db:
                if await _due(db, flag):
                    await sync_once(db)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.error("cip_sync_failed", error=str(exc))
        await asyncio.sleep(POLL_SECONDS)
