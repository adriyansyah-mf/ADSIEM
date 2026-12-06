"""Log archive: list, verify and download the daily files the worker writes
(worker/worker/archive, services/log_archive.py). Read-only: the archive is mounted `:ro` here (or read from a bucket), and
there is deliberately no route that restores, edits or deletes anything. A file holds a whole day of
raw logs, so every download and every verify run is audited."""
import asyncio
import json
from datetime import datetime, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from app.core.config import settings
from app.core.deps import require_permission
from app.core.redis_client import get_redis
from app.models.models import User
from app.services import archive_store, log_archive
from app.services.archive_store import ArchiveReader, LocalReader
from app.services.audit import audit_log

router = APIRouter(prefix="/api/archive", tags=["log-archive"])
Admin = require_permission("settings:manage")
LOCK_KEY, STATUS_KEY = "archive:verify:lock", "archive:verify:status"
LOCK_TTL = 300  # renewed on every file the run finishes, so a crashed run frees it within minutes
_tasks: set[asyncio.Task] = set()
CHUNK = 1 << 20


def _store() -> ArchiveReader:
    return archive_store.from_settings(settings)


class VerifyIn(BaseModel):
    mode: Literal["links", "full"] = "links"


async def _status() -> dict | None:
    redis = await get_redis()
    raw = await redis.get(STATUS_KEY)
    status = json.loads(raw) if raw else None
    if status and status.get("state") == "running" and not await redis.exists(LOCK_KEY):
        status = {**status, "state": "error", "error": "the run was interrupted (server restarted)"}
    return status


@router.get("")
async def archive_listing(_: Annotated[User, Depends(Admin)]):
    data = await asyncio.to_thread(log_archive.listing, _store())
    data["verify"] = await _status()
    return data


@router.post("/verify", status_code=202)
async def start_verify(body: VerifyIn, user: Annotated[User, Depends(Admin)], background: BackgroundTasks):
    redis = await get_redis()
    if not await redis.set(LOCK_KEY, str(user.id), nx=True, ex=LOCK_TTL):
        raise HTTPException(409, "A verification is already running")
    started = datetime.now(timezone.utc).isoformat()
    state = {"state": "running", "mode": body.mode, "started_at": started, "progress": "starting"}
    await redis.set(STATUS_KEY, json.dumps(state))
    task = asyncio.create_task(_run_verify(body.mode, started, user.username))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    background.add_task(audit_log, None, user.id, "archive_verify_started", "log_archive", None, {"mode": body.mode})
    return state


async def _run_verify(mode: str, started: str, by: str) -> None:
    redis = await get_redis()
    loop = asyncio.get_running_loop()
    base = {"mode": mode, "started_at": started, "by": by}

    def progress(chain: str, i: int, n: int) -> None:
        async def write():
            await redis.set(STATUS_KEY, json.dumps({**base, "state": "running", "progress": f"{chain} {i + 1}/{n}"}))
            await redis.expire(LOCK_KEY, LOCK_TTL)
        asyncio.run_coroutine_threadsafe(write(), loop)

    try:
        result = await asyncio.to_thread(log_archive.verify, _store(), hashes=mode == "full", progress=progress)
        final = {**base, "state": "done", "finished_at": datetime.now(timezone.utc).isoformat(), "result": result}
    except Exception as exc:  # the page shows it; the lock below must not outlive the run
        final = {**base, "state": "error", "finished_at": datetime.now(timezone.utc).isoformat(), "error": str(exc)[:300]}
    await redis.set(STATUS_KEY, json.dumps(final))
    await redis.delete(LOCK_KEY)
    await audit_log(None, None, "archive_verify_finished", "log_archive", None,
                    {"mode": mode, "ok": final.get("result", {}).get("ok"), "state": final["state"]},
                    outcome="success" if final["state"] == "done" else "failure", actor_name=by)


async def _chunks(body):
    """Read the object in CHUNK-sized pieces off the event loop, and close it however the stream ends."""
    try:
        while chunk := await asyncio.to_thread(body.read, CHUNK):
            yield chunk
    finally:
        await asyncio.to_thread(body.close)


@router.get("/files/{chain}/{name}")
async def download(chain: str, name: str, user: Annotated[User, Depends(Admin)], background: BackgroundTasks):
    store = _store()
    key = await asyncio.to_thread(log_archive.resolve, store, chain, name)
    size = await asyncio.to_thread(store.size, key) if key else None
    if key is None or size is None:
        raise HTTPException(404, "Archive file not found")
    media = "text/plain" if name.endswith(".sum") else "application/gzip"
    if isinstance(store, LocalReader):  # FileResponse also answers range requests
        response = FileResponse(path=str(store.path(key)), media_type=media, filename=name)
    else:
        try:
            body = await asyncio.to_thread(store.open, key)
        except FileNotFoundError:
            raise HTTPException(404, "Archive file not found")
        response = StreamingResponse(_chunks(body), media_type=media, headers={
            "Content-Length": str(size), "Content-Disposition": f'attachment; filename="{name}"'})
    background.add_task(audit_log, None, user.id, "archive_downloaded", "log_archive", name,
                        {"chain": chain, "bytes": size})
    return response
