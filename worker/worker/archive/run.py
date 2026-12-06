"""The archive step of the daily maintenance run.

Order: export every finished UTC day that has no file, then purge logs through
a gate that lets a day go only when the archive holds every document ES
counted for it. Every writer of a chain holds archive_lock(store, chain), across
worker replicas, so two of them never pick the same seq."""
from __future__ import annotations

import asyncio
from datetime import date, datetime, timedelta
from pathlib import Path

import httpx
import structlog

from worker import config, es_client
from worker.archive import chain
from worker.archive import store as archive_store
from worker.archive.es import day_bounds, day_count, delete_day, export_day, export_late
from worker.archive.lock import LockTimeout, archive_lock
from worker.archive.store import Store, as_store
from worker.es_disk_guard import oldest_log
from worker.settings_cache import get_setting

log = structlog.get_logger()

FINISH_DELAY = timedelta(hours=2)  # a day is finished once DLQ retries have landed
LOCK_TIMEOUT = 300                 # seconds the disk guard waits for the logs lock


async def enabled() -> bool:
    """Anything but an explicit "false" counts as on."""
    return str(await get_setting("archive_enabled", "true")).strip().lower() != "false"


def root_usable(store: Store | Path) -> bool:
    return as_store(store).usable()


async def report(event: str, **fields) -> None:
    """Raise a SIEM alert through the log stream, like es_disk_guard._report. Never raises."""
    try:
        from worker.agent_health import health_event
        from worker.redis_client import get_redis
        redis = await get_redis()
        await redis.xadd(config.REDIS_STREAM_KEY, health_event(
            event, agent_id=None, group_id="default", hostname="archive", **fields))
    except Exception as exc:  # noqa: BLE001
        log.error("archive_report_failed", health_event=event, error=str(exc))


async def _failed(**fields) -> None:
    log.error("archive_failed", **fields)
    await report("archive_failed", **fields)


ROOM_MARGIN = 1 << 30  # the backup disk keeps this much free beyond the estimate
GZIP_RATIO = 8         # NDJSON gzips to about an eighth of its size in ES


async def _estimate_bytes(client: httpx.AsyncClient, day: date) -> int:
    """About what the day's file will weigh: its share of the logs index, over GZIP_RATIO."""
    resp = await client.get(f"/{es_client.LOGS_INDEX}/_stats/store")
    resp.raise_for_status()
    store = int(resp.json()["_all"]["primaries"]["store"]["size_in_bytes"])
    resp = await client.post(f"/{es_client.LOGS_INDEX}/_count", json={
        "query": {"bool": {"must_not": [{"exists": {"field": "restored_at"}}]}}})
    resp.raise_for_status()
    total = int(resp.json()["count"])
    if total == 0:
        return 0
    return int(store * await day_count(client, day) / total / GZIP_RATIO)


async def _room(store: Store | Path, client: httpx.AsyncClient, day: date) -> tuple[bool, int, int]:
    """Whether the backup disk can take the day's file: (room, estimate, free bytes).
    The archive may share its disk with Elasticsearch, so it keeps ROOM_MARGIN spare.
    A store with no disk limit (free_bytes() is None) always has room: free is -1."""
    estimate = await _estimate_bytes(client, day)
    free = await asyncio.to_thread(as_store(store).free_bytes)
    if free is None:
        return True, estimate, -1
    return free >= estimate + ROOM_MARGIN, estimate, free


async def archive_before_delete(day: date) -> None:
    """Disk-guard hook: put the day in the archive before the guard frees it, or say
    why it could not. Never raises: under disk pressure the delete happens regardless."""
    iso = day.isoformat()
    try:
        root = archive_store.from_config()
        if not root_usable(root):
            await _failed(reason="archive_dir_unavailable", day=iso)
            return
        client = es_client._get_client()
        async with archive_lock(root, "logs", timeout=LOCK_TIMEOUT):
            if await _day_sums(root, day):
                await export_late(root, client, day)  # ids, not counts: only what the archive lacks
            elif await day_count(client, day) > 0:
                room, estimate, free = await _room(root, client, day)
                if not room:
                    log.warning("archive_skipped_disk_full", day=iso, estimate_bytes=estimate, free_bytes=free)
                    await report("archive_skipped_disk_full", day=iso, estimate_bytes=estimate)
                    return
                await export_day(root, client, day)
    except LockTimeout:  # another replica is writing the chain; the delete cannot wait for it
        await _failed(reason="lock_timeout", day=iso)
    except Exception as exc:  # noqa: BLE001
        await _failed(day=iso, reason=str(exc) or type(exc).__name__)


async def _day_sums(root: Store | Path, day) -> list:
    return await asyncio.to_thread(chain.day_sums, root, "logs", day)


async def archive_finished_days(root: Store | Path, client: httpx.AsyncClient, now: datetime) -> int:
    """Export, oldest first, every finished day that has no file yet. A failure
    is reported and ends the run: the purge gate then keeps the days that follow.
    So does a backup disk without room for the next day (the first-run backfill
    could otherwise fill a disk it shares with ES).
    The lock is taken per day, so the disk guard is never kept waiting for a backfill."""
    oldest = await oldest_log(client)
    if oldest is None:
        return 0
    written = 0
    day = oldest.date()
    while day_bounds(day)[1] <= now - FINISH_DELAY:
        async with archive_lock(root, "logs"):
            try:
                if not await _day_sums(root, day) and await day_count(client, day) > 0:
                    room, estimate, free = await _room(root, client, day)
                    if not room:
                        await _failed(day=day.isoformat(), reason="backup_disk_low", estimate_bytes=estimate)
                        return written
                    s = await export_day(root, client, day)
                    written += 1
                    log.info("archive_day_written", day=day.isoformat(), records=s.records)
            except Exception as exc:  # noqa: BLE001 (ArchiveError, ES or disk errors alike)
                await _failed(day=day.isoformat(), reason=str(exc) or type(exc).__name__)
                return written
        day += timedelta(days=1)
    return written


async def purge_logs_archived(root: Store | Path, client: httpx.AsyncClient, cutoff: datetime) -> int:
    """Delete whole days up to `cutoff`, oldest first, each only once the archive
    holds every document it has. A day with a file always gets export_late first
    (it compares ids, not counts: a late document can land in a day already purged).
    The first day it cannot vouch for stops the purge."""
    oldest = await oldest_log(client)
    if oldest is None:
        return 0
    deleted = 0
    day = oldest.date()
    while day_bounds(day)[1] <= cutoff:
        async with archive_lock(root, "logs"):
            try:
                count = await day_count(client, day)
                if count > 0:
                    if not await _day_sums(root, day):
                        log.warning("archive_gate_closed", day=day.isoformat(), in_es=count)
                        return deleted
                    await export_late(root, client, day)  # writes only ids the archive lacks
                    gone = await delete_day(client, day)
                    deleted += gone
                    if gone > count:  # more went than ES held when the gate was checked
                        await _failed(day=day.isoformat(), reason="deleted_more_than_archived",
                                      shortfall=gone - count)
                        return deleted
            except Exception as exc:  # noqa: BLE001
                await _failed(day=day.isoformat(), reason=str(exc) or type(exc).__name__)
                return deleted
        day += timedelta(days=1)
    return deleted


async def _days(key: str, default: str) -> int:
    from worker.maintenance import _days as days  # lazy: maintenance imports this module
    return await days(key, default)


async def prune_archive(root: Store | Path, now: datetime, client: httpx.AsyncClient) -> int:
    """Delete archive files older than retention_archive_days (0 or a bad value keeps them all),
    but never a day that is still in Elasticsearch: the archive outlives the hot tier."""
    days = await _days("retention_archive_days", "365")
    if days <= 0:
        return 0
    before = now.date() - timedelta(days=days)
    try:
        oldest = await oldest_log(client)
    except Exception as exc:  # noqa: BLE001
        log.error("archive_prune_skipped", error=str(exc))
        return 0
    # only logs still in ES hold the logs chain back; alerts are pruned by age alone
    logs_before = before if oldest is None else min(before, oldest.date())
    async with archive_lock(root, "alerts"), archive_lock(root, "logs"):  # lock.CHAIN_ORDER: never deadlocks
        return await asyncio.to_thread(lambda: sum(
            chain.prune(root, c, logs_before if c == "logs" else before) for c in chain.CHAINS))


async def check_links(root: Store | Path, now: datetime) -> None:
    """Links only, no .gz hashing: each chain with problems raises one archive_chain_broken."""
    yesterday = now.date() - timedelta(days=1)
    for name in chain.CHAINS:
        try:
            verdict = await asyncio.to_thread(lambda n=name: chain.verify(root, n, hashes=False, until=yesterday))
        except Exception as exc:  # noqa: BLE001
            log.error("archive_verify_failed", chain=name, error=str(exc))
            continue
        if verdict.problems:
            log.error("archive_chain_broken", chain=name, problems=len(verdict.problems))
            await report("archive_chain_broken", chain=name, problem=verdict.problems[0])


def _late_parts(root: Store | Path) -> int:
    return sum(1 for s in chain.sums(root, "logs") if s.part > 1)


async def archive_and_purge(client: httpx.AsyncClient, now: datetime) -> dict:
    """Archive finished days, then purge logs past retention_logs_days through the gate.
    Locking is per day inside the two steps."""
    out = {"days_written": 0, "logs_deleted": 0, "late_parts": 0}
    root = archive_store.from_config()
    if not root_usable(root):
        await _failed(reason="archive_dir_unavailable")
        return out  # the gate stays closed: nothing is purged
    before = await asyncio.to_thread(_late_parts, root)
    out["days_written"] = await archive_finished_days(root, client, now)
    days = await _days("retention_logs_days", "90")
    if days > 0:
        out["logs_deleted"] = await purge_logs_archived(root, client, now - timedelta(days=days))
    out["late_parts"] = max(await asyncio.to_thread(_late_parts, root) - before, 0)
    return out
