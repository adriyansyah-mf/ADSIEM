# worker/worker/maintenance.py
"""Data retention, once a day: logs in Elasticsearch, alerts, and the Postgres
tables that grow with activity (RETENTION). audit_logs is never deleted.

Alerts are deleted only when closed/resolved and not part of a case that is
still being worked (open, in_review, escalated). Cases themselves, and what
cascades from them (investigations, notes, tasks), are kept."""
import asyncio
import json
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from pathlib import Path
from uuid import UUID

import structlog
from sqlalchemy import text

from worker import alert_iocs, es_client, es_snapshots
from worker import config
from worker.archive import chain
from worker.archive import store as archive_store
from worker.archive import run as archive_run
from worker.archive.es import purge_restored
from worker.archive.lock import archive_lock
from worker.archive.store import LocalStore, Store
from worker.database import AsyncSessionLocal
from worker.settings_cache import get_setting

log = structlog.get_logger()

RUN_INTERVAL = 86400  # once per day
BATCH = 5000          # rows per DELETE, so one run never holds a long lock

# A case in one of these statuses is finished: its alerts may age out.
CLOSED_CASE = "('resolved', 'closed')"


@dataclass(frozen=True)
class Retention:
    table: str
    setting: str   # platform setting holding the age in days (0 = keep forever)
    default: str
    where: str     # rows that may go; :cutoff is now - days


RETENTION: tuple[Retention, ...] = (
    # host telemetry and detections
    Retention("fim_events", "retention_telemetry_days", "90", "created_at < :cutoff"),
    Retention("lateral_edges", "retention_telemetry_days", "90", "last_seen < :cutoff"),
    Retention("host_vulnerabilities", "retention_telemetry_days", "90",
              "resolved_at IS NOT NULL AND resolved_at < :cutoff"),
    # the newest snapshot of every agent stays: hygiene and the vuln scan read it
    Retention("hygiene_snapshots", "retention_telemetry_days", "90",
              "collected_at < :cutoff AND id NOT IN ("
              "SELECT DISTINCT ON (agent_id) id FROM hygiene_snapshots ORDER BY agent_id, collected_at DESC)"),
    Retention("ueba_anomalies", "retention_telemetry_days", "90",
              "detected_at < :cutoff AND (case_id IS NULL OR case_id IN ("
              f"SELECT id FROM cases WHERE status IN {CLOSED_CASE}))"),
    # finished jobs and their output (steps, rows and logs cascade)
    Retention("agent_tasks", "retention_jobs_days", "30", "completed_at < :cutoff"),
    Retention("flows", "retention_jobs_days", "30", "completed_at < :cutoff"),
    Retention("soar_playbook_runs", "retention_jobs_days", "30", "finished_at < :cutoff"),
    Retention("soar_case_events", "retention_jobs_days", "30", "processed_at < :cutoff"),
    Retention("retro_hunts", "retention_jobs_days", "30", "finished_at < :cutoff"),
    Retention("webhook_deliveries", "retention_jobs_days", "30",
              "status IN ('delivered', 'failed') AND created_at < :cutoff"),
)

# Alerts tied to a case that is still being worked are kept, whatever their age.
ALERT_WHERE = (
    "status IN ('closed', 'resolved') AND created_at < :cutoff"
    " AND NOT EXISTS (SELECT 1 FROM case_alerts ca JOIN cases c ON c.id = ca.case_id"
    f"  WHERE ca.alert_id = alerts.id AND c.status NOT IN {CLOSED_CASE})"
    " AND NOT EXISTS (SELECT 1 FROM cases c"
    f"  WHERE c.alert_id = alerts.id AND c.status NOT IN {CLOSED_CASE})"
)


def _cutoff(days: int) -> datetime:
    return datetime.now(timezone.utc) - timedelta(days=days)


async def _days(setting: str, default: str) -> int:
    try:
        return int(await get_setting(setting, default))
    except (TypeError, ValueError):
        log.warning("retention_setting_invalid", setting=setting)
        return 0  # a broken value keeps data rather than guessing


async def _purge_logs(days: int) -> int:
    """Delete logs older than `days`. Runs as an Elasticsearch task: a day of logs
    takes far longer to delete than the client's 15-second timeout."""
    if days <= 0:
        return 0
    from worker.es_disk_guard import delete_before
    return await delete_before(es_client._get_client(), _cutoff(days))


ALERT_DOC = (
    "to_jsonb(alerts) || jsonb_build_object('notes', COALESCE(("
    "SELECT jsonb_agg(to_jsonb(n) ORDER BY n.created_at) FROM alert_notes n"
    " WHERE n.alert_id = alerts.id), '[]'::jsonb))"
)


def _docs(rows) -> list[dict]:
    return [json.loads(r[1]) for r in rows]


async def _purge_alerts(days: int, *, archive_root: Store | Path | None) -> int:
    """Closed/resolved alerts older than `days` outside active cases, with their
    alert_iocs documents. With `archive_root` (a Store, or a Path to a local archive), they are first written (with their
    notes) to today's `alerts` archive file; if that fails nothing is deleted."""
    if days <= 0:
        return 0
    cutoff = _cutoff(days)
    if archive_root is None:
        deleted = await _delete_alerts(cutoff, None)
    else:
        selected: list[str] = []

        async def pages():
            after = None
            while True:
                clause = "" if after is None else " AND alerts.id > CAST(:after AS uuid)"
                async with AsyncSessionLocal() as db:
                    rows = (await db.execute(text(
                        f"SELECT id::text, ({ALERT_DOC})::text FROM alerts"
                        f" WHERE {ALERT_WHERE}{clause} ORDER BY alerts.id LIMIT :n"),
                        {"cutoff": cutoff, "n": BATCH, **({} if after is None else {"after": after})}
                    )).all()
                if not rows:
                    return
                selected.extend(r[0] for r in rows)
                after = rows[-1][0]
                yield await asyncio.to_thread(_docs, rows)  # a page of alerts and notes is big: off the loop
                if len(rows) < BATCH:
                    return

        # a first empty page yields nothing, and chain.write is only for real work
        gen = pages()
        first = await anext(gen, None)
        if first is None:
            return 0

        async def with_first():
            yield first
            async for page in gen:
                yield page

        await chain.write(archive_root, "alerts", datetime.now(timezone.utc).date(),
                          with_first(), lambda r: r["created_at"])
        deleted = await _delete_alerts(cutoff, selected)
    await alert_iocs.delete_for_alerts(deleted)
    return len(deleted)


async def _delete_alerts(cutoff: datetime, ids: list[str] | None) -> list[str]:
    """Delete alerts. `ids` None: any qualifying alert (no archive). Otherwise exactly
    those, still qualifying: an alert reopened since the select is kept."""
    deleted: list[str] = []
    if ids is None:
        while True:
            async with AsyncSessionLocal() as db:
                result = await db.execute(text(
                    "DELETE FROM alerts WHERE id IN ("
                    f"SELECT id FROM alerts WHERE {ALERT_WHERE} LIMIT :n) RETURNING id"),
                    {"cutoff": cutoff, "n": BATCH})
                got = [str(i) for i in result.scalars().all()]
                await db.commit()
            deleted += got
            if len(got) < BATCH:
                return deleted
    for i in range(0, len(ids), BATCH):
        async with AsyncSessionLocal() as db:
            result = await db.execute(text(
                f"DELETE FROM alerts WHERE id = ANY(CAST(:ids AS uuid[])) AND {ALERT_WHERE} RETURNING id"),
                {"ids": [UUID(x) for x in ids[i:i + BATCH]], "cutoff": cutoff})
            deleted += [str(x) for x in result.scalars().all()]
            await db.commit()
    return deleted


async def _purge_table(rule: Retention, days: int) -> int:
    if days <= 0:
        return 0
    total = 0
    while True:
        async with AsyncSessionLocal() as db:
            result = await db.execute(text(
                f"DELETE FROM {rule.table} WHERE ctid IN ("
                f"SELECT ctid FROM {rule.table} WHERE {rule.where} LIMIT :n)"),
                {"cutoff": _cutoff(days), "n": BATCH})
            await db.commit()
        total += result.rowcount or 0
        if (result.rowcount or 0) < BATCH:
            return total


async def purge_tables() -> dict[str, int]:
    """One pass over RETENTION; a failing table is logged and the rest still run."""
    out: dict[str, int] = {}
    for rule in RETENTION:
        try:
            out[rule.table] = await _purge_table(rule, await _days(rule.setting, rule.default))
        except Exception as exc:  # noqa: BLE001
            log.error("retention_table_failed", table=rule.table, error=str(exc))
    return out


async def _snapshot_status() -> dict:
    """Re-assert the snapshot repository/policy (a recreated cluster heals) and
    report how fresh the last snapshot is."""
    try:
        if await es_snapshots.ensure(es_client._get_client()):
            return await es_snapshots.last_status(es_client._get_client())
    except Exception as snap_exc:  # noqa: BLE001
        log.warning("es_snapshot_check_failed", error=str(snap_exc))
    return {}


async def _step(name: str, coro, default=0):
    """An archive housekeeping step that fails must not stop the table purges."""
    try:
        return await coro
    except Exception as exc:  # noqa: BLE001
        log.error("maintenance_step_failed", step=name, error=str(exc))
        return default


def _alert_target(store: Store) -> Store | Path:
    """A local archive is handed over as its directory, as before; any other store as itself."""
    return store.root if isinstance(store, LocalStore) else store


async def maintenance_run() -> dict:
    """One pass: archive and purge logs and alerts, expire restored logs and old
    archive files, check the chain, purge tables. With archive_enabled=false it is
    exactly the retention of #328: no files, no gate."""
    logs_days = await _days("retention_logs_days", "90")
    alerts_days = await _days("retention_alerts_days", "180")
    out: dict = {}
    if not await archive_run.enabled():
        out["logs_deleted"] = await _purge_logs(logs_days)
        out["alerts_deleted"] = await _purge_alerts(alerts_days, archive_root=None)
    else:
        now = datetime.now(timezone.utc)
        client = es_client._get_client()
        try:
            root = archive_store.from_config()
        except Exception as exc:  # noqa: BLE001 - a bad setting must not stop the table purges
            root = None
            await archive_run._failed(reason=f"archive_config_invalid: {exc}")
        # Without a usable archive, no log or alert is purged (as with an unavailable directory).
        out.update(logs_deleted=0, archive_days_written=0, archive_late_parts=0, alerts_deleted=0)
        usable = root is not None
        if usable:
            step = await _step("archive", archive_run.archive_and_purge(client, now),
                               {"days_written": 0, "logs_deleted": 0, "late_parts": 0})
            out.update(logs_deleted=step["logs_deleted"], archive_days_written=step["days_written"],
                       archive_late_parts=step["late_parts"])
            usable = archive_run.root_usable(root)
        if usable:  # closed alerts leave Postgres only after they are in the archive
            try:
                async with archive_lock(root, "alerts"):
                    out["alerts_deleted"] = await _purge_alerts(alerts_days, archive_root=_alert_target(root))
            except Exception as exc:  # noqa: BLE001 - nothing was deleted; the rest of the run goes on
                await archive_run._failed(chain="alerts", reason=str(exc) or type(exc).__name__)
        out["restored_deleted"] = await _step(
            "restored", purge_restored(client, await _days("retention_restored_days", "7")))
        if usable:
            out["archive_files_pruned"] = await _step("prune", archive_run.prune_archive(root, now, client))
            await _step("check_links", archive_run.check_links(root, now))
    out["rows_deleted"] = {k: v for k, v in (await purge_tables()).items() if v}
    snap = await _snapshot_status()
    out["snapshot_last_success"] = snap.get("last_success")
    out["snapshot_last_failure"] = snap.get("last_failure")
    return out


async def maintenance_loop() -> None:
    await asyncio.sleep(300)  # wait 5 min after startup before first run
    while True:
        try:
            log.info("maintenance_done", **await maintenance_run())
        except Exception as exc:
            log.error("maintenance_error", error=str(exc))

        await asyncio.sleep(RUN_INTERVAL)
