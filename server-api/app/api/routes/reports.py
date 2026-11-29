# server-api/app/api/routes/reports.py
"""Period summary (services/periodic_report.py): preview the numbers on the
page, generate the PDF with an AI executive summary, and keep every generated
PDF so it can be downloaded again. Schedules (services/report_schedules.py)
generate the same report on a timetable."""
from datetime import date, datetime, timezone
from typing import Annotated, Literal, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_scoped_group, require_permission
from app.core.llm_client import generate_text
from app.models.models import PlatformSetting, ReportRun, ReportSchedule, User
from app.schemas.schemas import ReportGenerateRequest
from app.services import periodic_report as svc
from app.services import report_schedules as schedules
from app.services.audit import audit_log

router = APIRouter(prefix="/api/reports", tags=["reports"])
Perm = require_permission("alerts:read")
MAX_DAYS = 400


async def _get_setting(db: AsyncSession, key: str, default: str = "") -> str:
    row = (await db.execute(select(PlatformSetting).where(PlatformSetting.key == key))).scalar_one_or_none()
    return (row.value if row and row.value else default)


def _check_range(date_from: date, date_to: date) -> None:
    if date_from > date_to:
        raise HTTPException(422, "The start date must be on or before the end date")
    if (date_to - date_from).days > MAX_DAYS:
        raise HTTPException(422, f"A report covers at most {MAX_DAYS} days")


@router.get("/summary")
async def report_summary(
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    _=Depends(Perm),
    date_from: date = Query(...),
    date_to: date = Query(...),
    tz: Optional[str] = Query(None, max_length=64),
):
    """The numbers of the period, for the page; no AI, nothing stored."""
    _check_range(date_from, date_to)
    zone = svc.zone(tz)
    start, end = svc.window(date_from, date_to, zone)
    return await svc.gather(db, group_filter, start, end, zone)


@router.post("/generate")
async def generate_report(
    body: ReportGenerateRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    user: Annotated[User, Depends(Perm)],
):
    _check_range(body.date_from, body.date_to)
    run = await schedules.build_report(db, group_filter, body.date_from, body.date_to, body.tz, body.language,
                                       body.use_ai, user.username, user.id, llm=generate_text)
    pdf = run.pdf
    await db.commit()
    await audit_log(db, user.id, "periodic_report_generated", "report_run", str(run.id),
                    {"from": body.date_from.isoformat(), "to": body.date_to.isoformat(), "ai": bool(run.narrative)})

    filename = f"security-report-{body.date_from.isoformat()}-to-{body.date_to.isoformat()}.pdf"
    return Response(content=pdf, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{filename}"', "X-Report-Id": str(run.id)})


@router.get("/history")
async def report_history(
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    _=Depends(Perm),
    limit: int = Query(50, ge=1, le=200),
):
    q = select(ReportRun.id, ReportRun.period_from, ReportRun.period_to, ReportRun.language, ReportRun.narrative,
               ReportRun.created_by_name, ReportRun.created_at, ReportRun.pdf_sha256, ReportRun.stats)
    if group_filter is not None:
        q = q.where(ReportRun.group_id == group_filter)
    rows = (await db.execute(q.order_by(ReportRun.created_at.desc()).limit(limit))).all()
    return [{"id": str(r.id), "period_from": r.period_from.isoformat(), "period_to": r.period_to.isoformat(),
             "language": r.language, "ai": bool(r.narrative), "created_by_name": r.created_by_name,
             "created_at": r.created_at.isoformat(), "pdf_sha256": r.pdf_sha256,
             "alerts": (r.stats or {}).get("alerts", {}).get("total"),
             "cases": (r.stats or {}).get("cases", {}).get("opened")} for r in rows]


@router.get("/history/{run_id}/pdf")
async def report_history_pdf(
    run_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    _=Depends(Perm),
):
    run = await db.get(ReportRun, run_id)
    if run is None or (group_filter is not None and run.group_id != group_filter):
        raise HTTPException(404, "Report not found")
    name = f"security-report-{run.period_from:%Y-%m-%d}.pdf"
    return Response(content=run.pdf, media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


# ─── Schedules ───────────────────────────────────────────────────

Manage = require_permission("alerts:update")


class ScheduleIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    cadence: Literal["daily", "weekly", "monthly"]
    weekday: int = Field(0, ge=0, le=6)          # weekly: 0 = Monday
    day_of_month: int = Field(1, ge=1, le=28)    # monthly; 29-31 do not exist every month
    hour: int = Field(7, ge=0, le=23)
    tz: str = Field("UTC", max_length=64)
    language: str = Field("English", max_length=40)
    use_ai: bool = True
    is_enabled: bool = True

    @model_validator(mode="after")
    def _known_zone(self):
        if svc.zone(self.tz).key != self.tz and self.tz != "UTC":
            raise ValueError(f"unknown time zone {self.tz!r}")
        return self


class SchedulePatch(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=120)
    cadence: Optional[Literal["daily", "weekly", "monthly"]] = None
    weekday: Optional[int] = Field(None, ge=0, le=6)
    day_of_month: Optional[int] = Field(None, ge=1, le=28)
    hour: Optional[int] = Field(None, ge=0, le=23)
    tz: Optional[str] = Field(None, max_length=64)
    language: Optional[str] = Field(None, max_length=40)
    use_ai: Optional[bool] = None
    is_enabled: Optional[bool] = None


def _schedule_out(s: ReportSchedule) -> dict:
    return {"id": str(s.id), "name": s.name, "cadence": s.cadence, "weekday": s.weekday,
            "day_of_month": s.day_of_month, "hour": s.hour, "tz": s.tz, "language": s.language,
            "use_ai": s.use_ai, "is_enabled": s.is_enabled, "group_id": s.group_id,
            "description": schedules.describe(s.cadence, s.hour, s.weekday, s.day_of_month),
            "next_run_at": s.next_run_at.isoformat() if s.is_enabled and s.next_run_at else None,
            "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None,
            "last_report_id": str(s.last_report_id) if s.last_report_id else None,
            "last_error": s.last_error, "created_by_name": s.created_by_name}


def _reschedule(s: ReportSchedule) -> None:
    s.next_run_at = schedules.next_run(s.cadence, s.hour, s.weekday, s.day_of_month, s.tz, datetime.now(timezone.utc))


async def _scoped_schedule(db: AsyncSession, schedule_id: UUID, group_filter: str | None) -> ReportSchedule:
    s = await db.get(ReportSchedule, schedule_id)
    if s is None or (group_filter is not None and s.group_id != group_filter):
        raise HTTPException(404, "Schedule not found")
    return s


@router.get("/schedules")
async def list_schedules(
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    _=Depends(Perm),
):
    q = select(ReportSchedule).order_by(ReportSchedule.created_at)
    if group_filter is not None:
        q = q.where(ReportSchedule.group_id == group_filter)
    return [_schedule_out(s) for s in (await db.execute(q)).scalars().all()]


@router.post("/schedules", status_code=201)
async def create_schedule(
    body: ScheduleIn,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    user: Annotated[User, Depends(Manage)],
):
    s = ReportSchedule(**body.model_dump(), group_id=group_filter, created_by=user.id, created_by_name=user.username)
    _reschedule(s)
    db.add(s)
    await db.commit()
    await audit_log(db, user.id, "report_schedule_created", "report_schedule", str(s.id), {"cadence": s.cadence})
    return _schedule_out(s)


@router.patch("/schedules/{schedule_id}")
async def update_schedule(
    schedule_id: UUID,
    body: SchedulePatch,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    user: Annotated[User, Depends(Manage)],
):
    s = await _scoped_schedule(db, schedule_id, group_filter)
    changes = body.model_dump(exclude_unset=True)
    if "tz" in changes and svc.zone(changes["tz"]).key != changes["tz"] and changes["tz"] != "UTC":
        raise HTTPException(422, f"unknown time zone {changes['tz']!r}")
    for field, value in changes.items():
        setattr(s, field, value)
    _reschedule(s)  # a changed timetable, or one turned back on, counts from now
    await db.commit()
    await audit_log(db, user.id, "report_schedule_updated", "report_schedule", str(s.id), changes)
    return _schedule_out(s)


@router.delete("/schedules/{schedule_id}", status_code=204)
async def delete_schedule(
    schedule_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    user: Annotated[User, Depends(Manage)],
):
    s = await _scoped_schedule(db, schedule_id, group_filter)
    await db.delete(s)
    await db.commit()
    await audit_log(db, user.id, "report_schedule_deleted", "report_schedule", str(schedule_id))
    return Response(status_code=204)


@router.post("/schedules/{schedule_id}/run")
async def run_schedule_now(
    schedule_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    user: Annotated[User, Depends(Manage)],
):
    """Generate the schedule's report now, for the period a run now would cover.
    The timetable is unchanged."""
    s = await _scoped_schedule(db, schedule_id, group_filter)
    run = await schedules.run_schedule(db, s, datetime.now(timezone.utc))
    if run is None:
        raise HTTPException(502, s.last_error or "The report could not be generated")
    await audit_log(db, user.id, "report_schedule_run", "report_schedule", str(s.id), {"report_id": str(run.id)})
    return {**_schedule_out(s), "report_id": str(run.id)}
