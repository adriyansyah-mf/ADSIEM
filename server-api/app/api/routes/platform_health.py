# server-api/app/api/routes/platform_health.py
"""One page for "is the platform healthy": Postgres, Redis and its queues, Elasticsearch and the
worker replicas. The worker side of the restart button is worker/worker/control.py."""
import json
import time
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import es_client
from app.core.config import settings
from app.core.database import get_db
from app.core.deps import require_permission
from app.core.redis_client import get_redis
from app.models.models import User
from app.services.audit import audit_log

router = APIRouter(tags=["platform"])
Perm = require_permission("settings:manage")

HEARTBEAT_PREFIX = "siem:worker:hb:"
RESTART_KEY = "siem:control:worker-restart"
RESTART_COOLDOWN = 30  # seconds between two restart requests
# the worker's own alarm levels (HEALTH_DLQ_WARN, HEALTH_PENDING_WARN)
DLQ_WARN, PENDING_WARN, REDIS_MEMORY_WARN = 1000, 50_000, 0.9


def _c(id_: str, name: str, status: str, detail: str, **metrics) -> dict:
    return {"id": id_, "name": name, "status": status, "detail": detail, "metrics": metrics}


def grade_queue(pending, stream_length, dlq) -> dict:
    if pending is None:
        return _c("queue", "Log queue", "error", "The log stream could not be read")
    status, detail = "ok", f"{pending} waiting, {dlq} in the dead-letter queue"
    if dlq > DLQ_WARN:
        status, detail = "warn", f"{dlq} lines in the dead-letter queue: they failed to process and are being retried"
    if pending > PENDING_WARN:
        status, detail = "warn", f"{pending} lines waiting: the workers are behind"
    return _c("queue", "Log queue", status, detail, pending=pending, stream_length=stream_length, dlq=dlq)


def grade_workers(beats: list[dict], now: float) -> dict:
    replicas = sorted(({"hostname": b["hostname"], "uptime_seconds": int(now - b["started_at"])} for b in beats),
                      key=lambda r: r["hostname"])
    if not replicas:
        return _c("workers", "Workers", "error", "No worker has reported in the last 45 seconds: logs are not processed",
                  replicas=[])
    return _c("workers", "Workers", "ok", f"{len(replicas)} running", replicas=replicas)


async def _postgres(db: AsyncSession) -> dict:
    started = time.monotonic()
    try:
        await db.execute(text("SELECT 1"))
    except Exception as exc:  # noqa: BLE001
        return _c("postgres", "Postgres", "error", f"Not answering: {type(exc).__name__}")
    ms = round((time.monotonic() - started) * 1000)
    return _c("postgres", "Postgres", "ok", f"Answers in {ms} ms", latency_ms=ms)


async def _redis(redis) -> tuple[dict, dict]:
    try:
        await redis.ping()
    except Exception as exc:  # noqa: BLE001
        return (_c("redis", "Redis", "error", f"Not answering: {type(exc).__name__}"),
                grade_queue(None, None, None))
    ratio = None
    try:
        mem = await redis.info("memory")
        cap = int(mem.get("maxmemory") or 0)
        ratio = round(int(mem.get("used_memory") or 0) / cap, 3) if cap else None
    except Exception:  # noqa: BLE001
        pass
    if ratio is not None and ratio >= REDIS_MEMORY_WARN:
        node = _c("redis", "Redis", "warn", f"Memory {ratio:.0%} full: Redis refuses writes when it is full", memory=ratio)
    else:
        node = _c("redis", "Redis", "ok", "Answers" + (f", memory {ratio:.0%}" if ratio is not None else ""), memory=ratio)
    try:
        groups = await redis.xinfo_groups(settings.REDIS_STREAM_KEY)
        pending = sum(int(g.get("pending", 0)) for g in groups)
        length = int(await redis.xlen(settings.REDIS_STREAM_KEY))
        dlq = int(await redis.xlen(f"{settings.REDIS_STREAM_KEY}:failed"))
        queue = grade_queue(pending, length, dlq)
    except Exception:  # noqa: BLE001 — no stream or group yet on a fresh Redis
        queue = grade_queue(None, None, None)
    return node, queue


async def _elasticsearch() -> dict:
    try:
        resp = await es_client._get_client().get("/_cluster/health")
        status = resp.json().get("status")
    except Exception as exc:  # noqa: BLE001
        return _c("elasticsearch", "Elasticsearch", "error", f"Not answering: {type(exc).__name__}")
    if status == "red":
        return _c("elasticsearch", "Elasticsearch", "error", "Cluster is red: some data is unavailable", cluster=status)
    if status == "yellow":  # normal on one node: replica shards have nowhere to go; nothing is missing
        return _c("elasticsearch", "Elasticsearch", "ok", "Cluster is yellow (normal on a single node: no replicas)",
                  cluster=status)
    return _c("elasticsearch", "Elasticsearch", "ok", f"Cluster is {status}", cluster=status)


async def _beats(redis) -> list[dict]:
    beats = []
    try:
        async for key in redis.scan_iter(match=HEARTBEAT_PREFIX + "*", count=100):
            raw = await redis.get(key)
            try:
                beats.append(json.loads(raw))
            except (TypeError, ValueError):
                continue
    except Exception:  # noqa: BLE001
        pass
    return beats


def overall(components: list[dict]) -> str:
    states = {c["status"] for c in components}
    return "error" if "error" in states else "warn" if "warn" in states else "ok"


@router.get("/api/platform/health")
async def platform_health(db: Annotated[AsyncSession, Depends(get_db)], _: Annotated[User, Depends(Perm)]):
    redis = await get_redis()
    redis_node, queue = await _redis(redis)
    now = time.time()
    components = [await _postgres(db), redis_node, await _elasticsearch(), grade_workers(await _beats(redis), now), queue]
    return {"status": overall(components), "checked_at": now, "components": components}


@router.post("/api/platform/restart-worker")
async def restart_worker(background: BackgroundTasks, current_user: Annotated[User, Depends(Perm)]):
    """Ask every worker replica to exit; Docker starts them again. Logs wait in the Redis queue meanwhile."""
    redis = await get_redis()
    seconds, micros = await redis.time()
    now = int(seconds) + int(micros) / 1_000_000
    last = await redis.get(RESTART_KEY)
    try:
        if last is not None and now - float(last) < RESTART_COOLDOWN:
            raise HTTPException(status_code=409, detail="A restart was requested a moment ago")
    except ValueError:
        pass
    await redis.set(RESTART_KEY, repr(now), ex=3600)
    background.add_task(audit_log, None, current_user.id, "worker_restart_requested", "platform", "worker", {})
    return {"requested_at": now, "workers": len(await _beats(redis))}
