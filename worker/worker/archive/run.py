"""The archive step of the daily maintenance run.

Order: export every finished UTC day that has no file, then purge logs through
a gate that lets a day go only when the archive holds every document ES
counted for it. All writers of the archive hold ARCHIVE_LOCK, so two of them
never pick the same seq."""
from __future__ import annotations

import asyncio
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import structlog

from worker import config
from worker.archive import chain
from worker.archive.es import day_bounds, day_count, export_day, export_late
from worker.es_disk_guard import delete_before, oldest_log
from worker.settings_cache import get_setting

log = structlog.get_logger()

FINISH_DELAY = timedelta(hours=2)  # a day is finished once DLQ retries have landed
ARCHIVE_LOCK = asyncio.Lock()      # held by every writer of the archive


async def enabled() -> bool:
    """Anything but an explicit "false" counts as on."""
    return str(await get_setting("archive_enabled", "true")).strip().lower() != "false"


def root_usable(root: Path) -> bool:
    return root.is_dir() and os.access(root, os.W_OK)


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


async def archive_finished_days(root: Path, client: httpx.AsyncClient, now: datetime) -> int:
    """Export, oldest first, every finished day that has no file yet. A failure
    is reported and ends the run: the purge gate then keeps the days that follow."""
    oldest = await oldest_log(client)
    if oldest is None:
        return 0
    written = 0
    day = oldest.date()
    while day_bounds(day)[1] <= now - FINISH_DELAY:
        if not chain.day_sums(root, "logs", day):
            try:
                if await day_count(client, day) > 0:
                    s = await export_day(root, client, day)
                    written += 1
                    log.info("archive_day_written", day=day.isoformat(), records=s.records)
            except Exception as exc:  # noqa: BLE001 (ArchiveError, ES or disk errors alike)
                await _failed(day=day.isoformat(), reason=str(exc) or type(exc).__name__)
                return written
        day += timedelta(days=1)
    return written


async def purge_logs_archived(root: Path, client: httpx.AsyncClient, cutoff: datetime) -> int:
    """Delete whole days up to `cutoff`, oldest first, each only once the archive
    holds all its documents. The first day it cannot vouch for stops the purge."""
    oldest = await oldest_log(client)
    if oldest is None:
        return 0
    deleted = 0
    day = oldest.date()
    while (day_end := day_bounds(day)[1]) <= cutoff:
        count = await day_count(client, day)
        if count > 0:
            have = chain.day_records(root, "logs", day)
            if chain.day_sums(root, "logs", day) and have < count:
                try:
                    await export_late(root, client, day)
                except Exception as exc:  # noqa: BLE001
                    await _failed(day=day.isoformat(), reason=str(exc) or type(exc).__name__)
                    return deleted
                have = chain.day_records(root, "logs", day)
            if not chain.day_sums(root, "logs", day) or have < count:
                log.warning("archive_gate_closed", day=day.isoformat(), archived=have, in_es=count)
                return deleted
            deleted += await delete_before(client, day_end, keep_restored=True)
        day += timedelta(days=1)
    return deleted


async def _int_setting(key: str, default: str) -> int:
    try:
        return int(await get_setting(key, default))
    except (TypeError, ValueError):
        log.warning("retention_setting_invalid", setting=key)
        return 0  # a broken value keeps data rather than guessing


async def prune_archive(root: Path, now: datetime) -> int:
    """Delete archive files older than retention_archive_days (0 or a bad value keeps them all)."""
    days = await _int_setting("retention_archive_days", "365")
    if days <= 0:
        return 0
    before = now.date() - timedelta(days=days)
    return await asyncio.to_thread(lambda: sum(chain.prune(root, c, before) for c in chain.CHAINS))


async def check_links(root: Path) -> None:
    """Links only, no .gz hashing: each chain with problems raises one archive_chain_broken."""
    yesterday = datetime.now(timezone.utc).date() - timedelta(days=1)
    for name in chain.CHAINS:
        try:
            verdict = await asyncio.to_thread(lambda n=name: chain.verify(root, n, hashes=False, until=yesterday))
        except Exception as exc:  # noqa: BLE001
            log.error("archive_verify_failed", chain=name, error=str(exc))
            continue
        if verdict.problems:
            log.error("archive_chain_broken", chain=name, problems=len(verdict.problems))
            await report("archive_chain_broken", chain=name, problem=verdict.problems[0])


async def archive_and_purge(client: httpx.AsyncClient, now: datetime) -> dict:
    """Archive finished days, then purge logs past retention_logs_days through the gate."""
    out = {"days_written": 0, "logs_deleted": 0, "late_parts": 0}
    root = Path(config.ARCHIVE_DIR)
    if not root_usable(root):
        await _failed(reason="archive_dir_unavailable")
        return out  # the gate stays closed: nothing is purged
    async with ARCHIVE_LOCK:
        before = len(chain.sums(root, "logs"))
        out["days_written"] = await archive_finished_days(root, client, now)
        days = await _int_setting("retention_logs_days", "90")
        if days > 0:
            out["logs_deleted"] = await purge_logs_archived(root, client, now - timedelta(days=days))
        out["late_parts"] = max(len(chain.sums(root, "logs")) - before - out["days_written"], 0)
    return out
