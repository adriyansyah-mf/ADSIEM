"""Scheduled period summaries.

A schedule runs daily, weekly or monthly at a local hour and generates the
report for the period that just ended (yesterday, the last 7 days, or last
calendar month), with the same code as the Generate button. The PDF lands in
the report history like any other.

Every server-api replica runs scheduler_loop. A run is claimed by moving the
schedule's next_run_at forward with a conditional UPDATE, so exactly one
replica generates it. A server that was down misses runs; when it comes back
it generates one catch-up report, not one per missed slot.
"""
from __future__ import annotations

import asyncio
import calendar
import hashlib
from datetime import date, datetime, time, timedelta, timezone

import structlog
from sqlalchemy import select, update

from app.models.models import PlatformSetting, ReportRun, ReportSchedule
from app.services import periodic_report as svc

log = structlog.get_logger()

CADENCES = ("daily", "weekly", "monthly")
POLL_SECONDS = 60


def next_run(cadence: str, hour: int, weekday: int, day_of_month: int, tz_name: str, after: datetime) -> datetime:
    """The first run time strictly after `after`, as UTC."""
    tz = svc.zone(tz_name)
    local = after.astimezone(tz)
    at = time(hour=hour)
    if cadence == "daily":
        candidate = datetime.combine(local.date(), at, tzinfo=tz)
        if candidate <= local:
            candidate = datetime.combine(local.date() + timedelta(days=1), at, tzinfo=tz)
    elif cadence == "weekly":
        day = local.date() + timedelta(days=(weekday - local.weekday()) % 7)
        candidate = datetime.combine(day, at, tzinfo=tz)
        if candidate <= local:
            candidate = datetime.combine(day + timedelta(days=7), at, tzinfo=tz)
    elif cadence == "monthly":
        candidate = datetime.combine(local.date().replace(day=day_of_month), at, tzinfo=tz)
        if candidate <= local:
            year, month = (local.year + 1, 1) if local.month == 12 else (local.year, local.month + 1)
            candidate = datetime.combine(date(year, month, day_of_month), at, tzinfo=tz)
    else:
        raise ValueError(f"unknown cadence {cadence!r}")
    return candidate.astimezone(timezone.utc)


def period_for(cadence: str, run_at: datetime, tz_name: str) -> tuple[date, date]:
    """The whole local days a run at `run_at` reports on (date_to inclusive)."""
    today = run_at.astimezone(svc.zone(tz_name)).date()
    yesterday = today - timedelta(days=1)
    if cadence == "daily":
        return yesterday, yesterday
    if cadence == "weekly":
        return today - timedelta(days=7), yesterday
    last_month_end = today.replace(day=1) - timedelta(days=1)
    return last_month_end.replace(day=1), last_month_end


def describe(cadence: str, hour: int, weekday: int, day_of_month: int) -> str:
    at = f"{hour:02d}:00"
    if cadence == "daily":
        return f"Every day at {at}, covering the day before"
    if cadence == "weekly":
        return f"Every {calendar.day_name[weekday]} at {at}, covering the 7 days before"
    return f"On day {day_of_month} of each month at {at}, covering the previous month"


async def _setting(db, key: str, default: str = "") -> str:
    row = (await db.execute(select(PlatformSetting).where(PlatformSetting.key == key))).scalar_one_or_none()
    return row.value if row and row.value else default


async def build_report(db, group: str | None, date_from: date, date_to: date, tz_name: str | None,
                       language: str | None, use_ai: bool, generated_by: str, user_id=None, llm=None) -> ReportRun:
    """Gather, narrate, render and store one period summary. Flushes the
    ReportRun; the caller commits. llm: the text generator (llm_client.generate_text)."""
    if llm is None:
        from app.core.llm_client import generate_text as llm

    zone = svc.zone(tz_name)
    lang = svc.lang_code(language)
    start, end = svc.window(date_from, date_to, zone)
    stats = await svc.gather(db, group, start, end, zone)
    narrative = ""
    if use_ai:
        api_key = await _setting(db, "ninerouter_api_key", "")
        model = await _setting(db, "ninerouter_model", "combo")
        narrative = (await llm(api_key, model, svc.narration_prompt(stats, lang), max_tokens=2000, db=db) or "").strip()
    pdf = svc.render_pdf(stats, narrative, await _setting(db, "org_name", ""), lang, generated_by, zone)
    run = ReportRun(group_id=group, period_from=start, period_to=end, language=lang, stats=stats,
                    narrative=narrative or None, pdf=pdf, pdf_sha256=hashlib.sha256(pdf).hexdigest(),
                    created_by=user_id, created_by_name=generated_by[:255])
    db.add(run)
    await db.flush()
    return run


async def run_schedule(db, schedule: ReportSchedule, now: datetime) -> ReportRun | None:
    """Generate the report a run at `now` is due, recording the outcome on the
    schedule. Commits. Errors are kept on the schedule, not raised."""
    date_from, date_to = period_for(schedule.cadence, now, schedule.tz)
    schedule_id = schedule.id  # the rollback below expires the instance
    try:
        run = await build_report(db, schedule.group_id, date_from, date_to, schedule.tz, schedule.language,
                                 schedule.use_ai, f"Schedule · {schedule.name}")
    except Exception as exc:  # noqa: BLE001 — a failing report must not stop the scheduler
        await db.rollback()
        log.warning("report_schedule_failed", schedule=str(schedule_id), error=str(exc))
        await db.execute(update(ReportSchedule).where(ReportSchedule.id == schedule_id)
                         .values(last_run_at=now, last_error=str(exc)[:1000]))
        await db.commit()
        await db.refresh(schedule)
        return None
    schedule.last_run_at, schedule.last_report_id, schedule.last_error = now, run.id, None
    await db.commit()
    return run


async def run_due(sessions, now: datetime | None = None) -> int:
    """Claim and run every schedule that is due. Returns how many ran."""
    now = now or datetime.now(timezone.utc)
    async with sessions() as db:
        due = (await db.execute(
            select(ReportSchedule.id, ReportSchedule.next_run_at)
            .where(ReportSchedule.is_enabled.is_(True), ReportSchedule.next_run_at <= now)
            .order_by(ReportSchedule.next_run_at).limit(10))).all()
    ran = 0
    for schedule_id, due_at in due:
        async with sessions() as db:
            schedule = await db.get(ReportSchedule, schedule_id)
            if schedule is None:
                continue
            following = next_run(schedule.cadence, schedule.hour, schedule.weekday, schedule.day_of_month, schedule.tz, now)
            claimed = await db.execute(update(ReportSchedule)
                                       .where(ReportSchedule.id == schedule_id, ReportSchedule.next_run_at == due_at)
                                       .values(next_run_at=following))
            await db.commit()
            if claimed.rowcount != 1:
                continue  # another replica took it
            await db.refresh(schedule)
            await run_schedule(db, schedule, now)
            ran += 1
    return ran


async def scheduler_loop() -> None:
    from app.core.database import AsyncSessionLocal
    while True:
        try:
            await run_due(AsyncSessionLocal)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            log.warning("report_scheduler_error", error=str(exc))
        await asyncio.sleep(POLL_SECONDS)
