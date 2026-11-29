# server-api/app/api/routes/shifts.py
"""Shifts: a group's shift hours and its weekly roster (worker/shifts.py has the
rules). With a roster, case auto-assignment only picks analysts on shift."""
from datetime import date, datetime, time
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_current_user, get_scoped_group, require_permission
from app.models.models import PlatformSetting, ShiftAssignment, ShiftDefinition, User
from app.services.audit import audit_log
from worker import case_assign, shifts

router = APIRouter(prefix="/api/shifts", tags=["shifts"])
Database = Annotated[AsyncSession, Depends(get_db)]
Manager = Annotated[User, Depends(require_permission("settings:manage"))]
Viewer = Annotated[User, Depends(get_current_user)]
Scope = Annotated[str | None, Depends(get_scoped_group)]


class ShiftIn(BaseModel):
    id: UUID | None = None
    name: str = Field(min_length=1, max_length=50)
    start: time
    end: time


class DefinitionsIn(BaseModel):
    timezone: str | None = None
    shifts: list[ShiftIn] = Field(max_length=12)


class WeeklyIn(BaseModel):
    user_id: UUID
    weekday: int = Field(ge=0, le=6)
    shift_id: UUID


class DateIn(BaseModel):
    user_id: UUID
    on_date: date
    shift_id: UUID | None = None  # none: the day off


class RosterIn(BaseModel):
    weekly: list[WeeklyIn] = Field(max_length=2000)
    dates: list[DateIn] = Field(max_length=2000)


def _group(user: User, scope: str | None, group: str | None) -> str:
    """The group a request is about: its own, or any named by a superadmin."""
    if scope is not None and group not in (None, scope):
        raise HTTPException(status_code=404, detail="Group not found")
    return group or scope or user.group_id or "default"


def _hhmm(value: time) -> str:
    return value.strftime("%H:%M")


async def _view(db: AsyncSession, group_id: str) -> dict:
    roster = await shifts.load(db, group_id)
    now = shifts.local_now(roster.timezone)
    members = await case_assign.workload(db, group_id)
    by_id = {s.id: s for s in roster.shifts}
    people = []
    for m in members:
        current = shifts.shift_now(roster, m.user_id, now) if roster.active else None
        upcoming = shifts.next_start(roster, m.user_id, now) if roster.active else None
        people.append({
            "user_id": str(m.user_id), "username": m.username, "available": m.available,
            "on_shift": m.on_shift, "current_shift": current.name if current else None,
            "next_shift": {"name": upcoming[0].name, "starts_at": upcoming[1].isoformat()} if upcoming else None,
        })
    return {
        "group_id": group_id,
        "timezone": roster.timezone,
        "now": now.isoformat(),
        "roster_active": roster.active,
        "shifts": [{"id": str(s.id), "name": s.name, "start": _hhmm(s.start), "end": _hhmm(s.end),
                    "overnight": s.end <= s.start} for s in roster.shifts],
        "people": people,
        "weekly": [{"user_id": str(e.user_id), "weekday": e.weekday, "shift_id": str(e.shift_id)}
                   for e in roster.entries if e.weekday is not None and e.shift_id in by_id],
        "dates": [{"user_id": str(e.user_id), "on_date": e.on_date.isoformat(),
                   "shift_id": str(e.shift_id) if e.shift_id else None}
                  for e in sorted(roster.entries, key=lambda e: (e.on_date or date.min)) if e.on_date is not None],
    }


@router.get("")
async def get_shifts(db: Database, user: Viewer, scope: Scope, group: str | None = None):
    return await _view(db, _group(user, scope, group))


@router.put("/definitions")
async def put_definitions(body: DefinitionsIn, background: BackgroundTasks, db: Database, user: Manager,
                          scope: Scope, group: str | None = None):
    """Replace the group's shift hours. A shift left out of the list is deleted
    together with its roster rows."""
    group_id = _group(user, scope, group)
    names = [s.name.strip().lower() for s in body.shifts]
    if len(set(names)) != len(names):
        raise HTTPException(status_code=422, detail="Shift names must be unique")
    if any(s.start == s.end for s in body.shifts):
        raise HTTPException(status_code=422, detail="A shift needs different start and end times")
    if body.timezone is not None and not shifts.valid_timezone(body.timezone.strip()):
        raise HTTPException(status_code=422, detail="Unknown timezone")

    existing = {r.id for r in (await db.execute(
        select(ShiftDefinition.id).where(ShiftDefinition.group_id == group_id))).all()}
    keep = {s.id for s in body.shifts if s.id}
    if keep - existing:
        raise HTTPException(status_code=404, detail="Shift not found")
    stale = existing - keep
    if stale:
        await db.execute(delete(ShiftDefinition).where(ShiftDefinition.id.in_(stale)))
    # park the kept names first so a rename or a swap never trips the unique name
    for s in body.shifts:
        if s.id:
            (await db.get(ShiftDefinition, s.id)).name = f"~{s.id}"
    await db.flush()
    for position, s in enumerate(body.shifts):
        if s.id:
            row = await db.get(ShiftDefinition, s.id)
            row.name, row.start_time, row.end_time, row.position = s.name.strip(), s.start, s.end, position
        else:
            db.add(ShiftDefinition(group_id=group_id, name=s.name.strip(), start_time=s.start,
                                   end_time=s.end, position=position))
    if body.timezone is not None:
        setting = await db.get(PlatformSetting, shifts.TZ_SETTING)
        if setting is None:
            db.add(PlatformSetting(key=shifts.TZ_SETTING, value=body.timezone.strip()))
        else:
            setting.value = body.timezone.strip()
    await db.commit()
    background.add_task(audit_log, db, user.id, "shift_definitions_updated", "shift", group_id,
                        {"shifts": [s.name for s in body.shifts], "timezone": body.timezone})
    return await _view(db, group_id)


@router.put("/roster")
async def put_roster(body: RosterIn, background: BackgroundTasks, db: Database, user: Manager,
                     scope: Scope, group: str | None = None):
    """Replace the group's roster: who works which shift each weekday, and the
    dates that differ (a different shift, or the day off)."""
    group_id = _group(user, scope, group)
    roster = await shifts.load(db, group_id)
    valid_shifts = {s.id for s in roster.shifts}
    valid_users = {m.user_id for m in await case_assign.workload(db, group_id)}
    for item in [*body.weekly, *body.dates]:
        if item.user_id not in valid_users:
            raise HTTPException(status_code=422, detail="Only the group's analysts can be rostered")
        if item.shift_id is not None and item.shift_id not in valid_shifts:
            raise HTTPException(status_code=422, detail="Unknown shift")
    if len({(w.user_id, w.weekday) for w in body.weekly}) != len(body.weekly):
        raise HTTPException(status_code=422, detail="One shift per person per weekday")
    if len({(d.user_id, d.on_date) for d in body.dates}) != len(body.dates):
        raise HTTPException(status_code=422, detail="One entry per person per date")

    await db.execute(delete(ShiftAssignment).where(ShiftAssignment.group_id == group_id))
    for w in body.weekly:
        db.add(ShiftAssignment(group_id=group_id, user_id=w.user_id, shift_id=w.shift_id, weekday=w.weekday))
    for d in body.dates:
        db.add(ShiftAssignment(group_id=group_id, user_id=d.user_id, shift_id=d.shift_id, on_date=d.on_date))
    await db.commit()
    background.add_task(audit_log, db, user.id, "shift_roster_updated", "shift", group_id,
                        {"weekly": len(body.weekly), "dates": len(body.dates)})
    return await _view(db, group_id)
