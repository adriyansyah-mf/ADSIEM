"""Keep Elasticsearch out of its flood stage.

Age-based retention (maintenance.py) assumes the disk is big enough for the
retention window. When it is not, Elasticsearch reaches its flood-stage
watermark (95% by default), marks the logs index read-only, and ingest
stops without an error anyone sees. Hourly, this guard checks disk usage on
the data nodes. Above `es_disk_guard_percent`, it deletes the oldest day of
logs and expunges the deleted documents (a delete only marks them; the disk
is freed when segments merge). It repeats, a few days per run at most, but
never inside the newest `es_disk_guard_keep_days`. Each step is reported as
a siem_agent health event, so it shows up as an alert.

Long operations run as Elasticsearch tasks (wait_for_completion=false) and
are polled: deleting a day of logs takes far longer than an HTTP timeout."""
from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from datetime import date, datetime, timedelta, timezone

import httpx
import structlog

from worker import es_client
from worker.settings_cache import get_setting

log = structlog.get_logger()

RUN_INTERVAL = 3600
MAX_DAYS_PER_RUN = 3
TASK_POLL_SECONDS = 5.0
TASK_MAX_SECONDS = 3600.0


async def run_task(client: httpx.AsyncClient, path: str, *, params: dict | None = None, json: dict | None = None,
                   poll: float | None = None, max_wait: float | None = None) -> dict:
    """POST path as a background Elasticsearch task and wait for its response."""
    poll = TASK_POLL_SECONDS if poll is None else poll
    max_wait = TASK_MAX_SECONDS if max_wait is None else max_wait
    resp = await client.post(path, params={**(params or {}), "wait_for_completion": "false"}, json=json)
    resp.raise_for_status()
    body = resp.json()
    task = body.get("task")
    if not task:  # an operation that finished at once
        return body
    deadline = time.monotonic() + max_wait
    while time.monotonic() < deadline:
        await asyncio.sleep(poll)
        status = await client.get(f"/_tasks/{task}")
        status.raise_for_status()
        data = status.json()
        if data.get("completed"):
            if data.get("error"):
                raise RuntimeError(f"elasticsearch task {task} failed: {data['error']}")
            return data.get("response") or {}
    raise TimeoutError(f"elasticsearch task {task} still running after {max_wait:.0f}s")


def _num(value) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


async def disk_usage(client: httpx.AsyncClient) -> dict | None:
    """The fullest data node's disk: percent, and in bytes what Elasticsearch's
    indices take (es_bytes) of what is used and of the disk (None when the
    cluster does not say). The disk is often shared with other data."""
    resp = await client.get("/_cat/allocation", params={
        "format": "json", "bytes": "b", "h": "node,disk.indices,disk.used,disk.total,disk.percent"})
    resp.raise_for_status()
    rows = [r for r in resp.json() if _num(r.get("disk.percent")) is not None]  # UNASSIGNED has no disk
    if not rows:
        return None
    row = max(rows, key=lambda r: _num(r.get("disk.percent")))
    return {"percent": _num(row.get("disk.percent")), "es_bytes": _num(row.get("disk.indices")),
            "used_bytes": _num(row.get("disk.used")), "total_bytes": _num(row.get("disk.total"))}


async def disk_percent(client: httpx.AsyncClient) -> float | None:
    """The fullest data node's disk usage in percent (None when unknown)."""
    usage = await disk_usage(client)
    return usage["percent"] if usage else None


def _cause(usage: dict | None) -> str | None:
    """logs when Elasticsearch's indices are most of the used disk, other_data
    when something else fills it (deleting logs cannot help), None when the
    cluster reports no byte counts."""
    if not usage or usage["es_bytes"] is None or not usage["used_bytes"]:
        return None
    return "logs" if usage["es_bytes"] >= usage["used_bytes"] / 2 else "other_data"


async def oldest_log(client: httpx.AsyncClient) -> datetime | None:
    resp = await client.post(f"/{es_client.LOGS_INDEX}/_search",
                             json={"size": 0, "query": {"bool": {"must_not": [{"exists": {"field": "restored_at"}}]}},
                                   "aggs": {"oldest": {"min": {"field": "created_at"}}}})
    resp.raise_for_status()
    value = resp.json().get("aggregations", {}).get("oldest", {}).get("value")
    return datetime.fromtimestamp(value / 1000, tz=timezone.utc) if value is not None else None


async def delete_before(client: httpx.AsyncClient, cutoff: datetime, *, keep_restored: bool = False) -> int:
    """Delete logs created before cutoff; returns how many were deleted.
    keep_restored spares documents restored from the archive (they carry restored_at)."""
    query: dict = {"range": {"created_at": {"lt": cutoff.isoformat()}}}
    if keep_restored:
        query = {"bool": {"filter": [query], "must_not": [{"exists": {"field": "restored_at"}}]}}
    out = await run_task(client, f"/{es_client.LOGS_INDEX}/_delete_by_query",
                         params={"conflicts": "proceed", "slices": "auto"},
                         json={"query": query})
    return int(out.get("deleted", 0))


async def expunge(client: httpx.AsyncClient) -> None:
    await run_task(client, f"/{es_client.LOGS_INDEX}/_forcemerge", params={"only_expunge_deletes": "true"})


async def guard(client: httpx.AsyncClient, threshold: float, keep_days: int, *,
                max_days: int = MAX_DAYS_PER_RUN, now: datetime | None = None,
                before_delete: Callable[[date], Awaitable[None]] | None = None) -> dict:
    """Free disk by deleting the oldest days of logs while usage is at or above threshold.
    before_delete(day) is awaited before each day goes; its errors are logged, never stop the delete."""
    now = now or datetime.now(timezone.utc)
    keep_from = now - timedelta(days=max(keep_days, 0))
    before = await disk_percent(client)
    result = {"status": "ok", "percent_before": before, "percent_after": before, "days_deleted": 0,
              "documents_deleted": 0, "deleted_before": None}
    if before is None or before < threshold:
        return result
    for _ in range(max_days):
        oldest = await oldest_log(client)
        if oldest is None:  # no logs left to delete: something else fills the disk
            result["status"] = "blocked"
            break
        day_end = datetime(oldest.year, oldest.month, oldest.day, tzinfo=timezone.utc) + timedelta(days=1)
        if day_end > keep_from:
            result["status"] = "blocked"  # only the protected newest days are left
            break
        if before_delete is not None:
            try:
                await before_delete(day_end.date() - timedelta(days=1))
            except Exception as exc:  # noqa: BLE001
                log.error("es_disk_guard_hook_failed", error=str(exc))
        result["documents_deleted"] += await delete_before(client, day_end)
        await expunge(client)
        result["days_deleted"] += 1
        result["deleted_before"] = day_end.isoformat()
        result["percent_after"] = await disk_percent(client)
        if result["percent_after"] is None or result["percent_after"] < threshold:
            result["status"] = "freed"
            break
    else:
        result["status"] = "still_full"  # the per-run limit was reached: the next run continues
    usage = await disk_usage(client)
    if usage and usage["es_bytes"] is not None:
        result.update(es_bytes=int(usage["es_bytes"]), disk_used_bytes=int(usage["used_bytes"] or 0),
                      disk_total_bytes=int(usage["total_bytes"] or 0), cause=_cause(usage))
    return result


# One alert per episode: the disk stays over the threshold for days, the guard
# runs hourly and after every worker start, and each run raised a critical
# alert (2026-12-28). Redis keeps the percent last reported, shared by all
# workers, so a restart does not report it again.
REPORT_KEY = "es_disk_guard:full_reported"
REPORT_AGAIN_POINTS = 3.0      # reported again when usage climbs this much toward the 95% flood stage
REPORT_AGAIN_SECONDS = 86400   # and once a day while it lasts


async def report_needed(redis, result: dict) -> bool:
    """Whether this run's result raises an alert. Deleting logs early is always
    reported; a disk that stays full is reported when the episode starts, when
    it climbs REPORT_AGAIN_POINTS more, and once a day."""
    if result["status"] == "ok":
        await redis.delete(REPORT_KEY)
        return False
    if result.get("days_deleted"):
        return True
    percent = result.get("percent_before") or 0.0
    last = await redis.get(REPORT_KEY)
    if last is not None and percent < float(last) + REPORT_AGAIN_POINTS:
        return False
    await redis.set(REPORT_KEY, percent, ex=REPORT_AGAIN_SECONDS)
    return True


async def _report(result: dict, threshold: float) -> None:
    from worker.agent_health import health_event
    from worker.config import REDIS_STREAM_KEY
    from worker.redis_client import get_redis
    event = "es_disk_pressure" if result["days_deleted"] else "es_disk_full"
    redis = await get_redis()
    await redis.xadd(REDIS_STREAM_KEY, health_event(
        event, agent_id=None, group_id="default", hostname="elasticsearch",
        status=result["status"], threshold=threshold, percent_before=result["percent_before"],
        percent_after=result["percent_after"], days_deleted=result["days_deleted"],
        documents_deleted=result["documents_deleted"], deleted_before=result["deleted_before"],
        cause=result.get("cause"), es_size=_size(result.get("es_bytes")),
        disk_used=_size(result.get("disk_used_bytes")), disk_total=_size(result.get("disk_total_bytes"))))


def _size(n: int | None) -> str | None:
    return None if n is None else f"{n / 2**30:.1f}GB"


async def _archive_hook() -> Callable[[date], Awaitable[None]] | None:
    """The archive hook when the archive is on; None on any failure: disk protection comes first."""
    try:
        from worker.archive import run as archive_run  # lazy: archive imports this module
        return archive_run.archive_before_delete if await archive_run.enabled() else None
    except Exception as exc:  # noqa: BLE001
        log.error("es_disk_guard_archive_hook_unavailable", error=str(exc))
        return None


async def es_disk_guard_loop() -> None:
    await asyncio.sleep(600)  # after startup and the first retention run
    while True:
        try:
            threshold = float(await get_setting("es_disk_guard_percent", "85") or 0)
            keep_days = int(await get_setting("es_disk_guard_keep_days", "3") or 3)
            if threshold > 0:
                hook = await _archive_hook()
                result = await guard(es_client._get_client(), threshold, keep_days, before_delete=hook)
                if result["status"] != "ok":
                    log.warning("es_disk_guard", **result)
                from worker.redis_client import get_redis
                if await report_needed(await get_redis(), result):
                    await _report(result, threshold)
        except Exception as exc:  # noqa: BLE001
            log.error("es_disk_guard_failed", error=str(exc))
        await asyncio.sleep(RUN_INTERVAL)
