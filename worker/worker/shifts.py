# worker/worker/shifts.py
"""Shift roster: who of a group is on shift right now.

A group defines shifts (name, start, end as wall-clock times in the platform's
shift_timezone; an end at or before the start runs past midnight) and a roster:
a user works a shift every weekday, or on one date (a date row replaces that
user's weekly shift that day; no shift on it means a day off).

A group with no roster rows has no roster: nobody is filtered out by shift.
Once it has any, only users the roster puts on shift now are on shift.

Raw SQL, no models, like case_assign: server-api copies this module into its
image, and the worker's case assignment imports it."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone, tzinfo
from typing import Iterable
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import structlog
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

log = structlog.get_logger()

TZ_SETTING = "shift_timezone"
DEFAULT_TZ = "Asia/Jakarta"
_FALLBACK_OFFSETS = {"Asia/Jakarta": 7, "Asia/Makassar": 8, "Asia/Jayapura": 9, "UTC": 0}


@dataclass(frozen=True)
class Shift:
    id: UUID
    name: str
    start: time
    end: time

    def span(self, day: date) -> tuple[datetime, datetime]:
        """The wall-clock interval of this shift when it starts on `day`."""
        start = datetime.combine(day, self.start)
        end = datetime.combine(day if self.end > self.start else day + timedelta(days=1), self.end)
        return start, end


@dataclass(frozen=True)
class Entry:
    user_id: UUID
    shift_id: UUID | None
    weekday: int | None = None
    on_date: date | None = None


@dataclass(frozen=True)
class Roster:
    timezone: str
    shifts: list[Shift]
    entries: list[Entry]

    @property
    def active(self) -> bool:
        return bool(self.entries)


def zone(name: str) -> tzinfo:
    """The named zone; without tz data on the host, a fixed offset for the
    Indonesian zones (no daylight saving there), else UTC."""
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        if name not in _FALLBACK_OFFSETS:
            log.warning("shift_timezone_unknown", name=name)
        return timezone(timedelta(hours=_FALLBACK_OFFSETS.get(name, 0)))


def valid_timezone(name: str) -> bool:
    try:
        ZoneInfo(name)
        return True
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return name in _FALLBACK_OFFSETS


def local_now(tz_name: str, now: datetime | None = None) -> datetime:
    """Wall-clock time in the zone, naive: a roster is compared in local time."""
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(zone(tz_name)).replace(tzinfo=None)


def shifts_on(roster: Roster, user_id: UUID, day: date) -> list[Shift]:
    """The shifts the user starts on `day`: the date's own rows if there are
    any (an empty list for a day off), else their weekly ones."""
    by_id = {s.id: s for s in roster.shifts}
    mine = [e for e in roster.entries if e.user_id == user_id]
    dated = [e for e in mine if e.on_date == day]
    chosen = dated if dated else [e for e in mine if e.weekday == day.weekday()]
    return [by_id[e.shift_id] for e in chosen if e.shift_id in by_id]


def shift_now(roster: Roster, user_id: UUID, now_local: datetime) -> Shift | None:
    """The shift the user is on at `now_local`, counting a shift that began
    yesterday and runs past midnight."""
    for day in (now_local.date() - timedelta(days=1), now_local.date()):
        for shift in shifts_on(roster, user_id, day):
            start, end = shift.span(day)
            if start <= now_local < end:
                return shift
    return None


def on_shift(roster: Roster, now_local: datetime) -> set[UUID]:
    return {uid for uid in {e.user_id for e in roster.entries} if shift_now(roster, uid, now_local)}


def next_start(roster: Roster, user_id: UUID, now_local: datetime, days: int = 8) -> tuple[Shift, datetime] | None:
    """When the user's next shift begins after `now_local`."""
    best: tuple[Shift, datetime] | None = None
    for offset in range(days):
        day = now_local.date() + timedelta(days=offset)
        for shift in shifts_on(roster, user_id, day):
            start, _ = shift.span(day)
            if start > now_local and (best is None or start < best[1]):
                best = (shift, start)
        if best:
            return best
    return best


async def timezone_name(db: AsyncSession) -> str:
    value = (await db.execute(text("SELECT value FROM platform_settings WHERE key = :k"), {"k": TZ_SETTING})).scalar()
    return str(value).strip() if value and str(value).strip() else DEFAULT_TZ


async def load(db: AsyncSession, group_id: str) -> Roster:
    shifts = [Shift(r.id, r.name, r.start_time, r.end_time) for r in (await db.execute(text(
        "SELECT id, name, start_time, end_time FROM shift_definitions WHERE group_id = :g ORDER BY position, start_time, name"),
        {"g": group_id})).all()]
    entries = [Entry(r.user_id, r.shift_id, r.weekday, r.on_date) for r in (await db.execute(text(
        "SELECT user_id, shift_id, weekday, on_date FROM shift_assignments WHERE group_id = :g"), {"g": group_id})).all()]
    return Roster(await timezone_name(db), shifts, entries)


async def on_shift_ids(db: AsyncSession, group_id: str, now: datetime | None = None) -> set[UUID] | None:
    """Users of the group on shift now, or None when the group has no roster
    (nobody is excluded by shift)."""
    roster = await load(db, group_id)
    if not roster.active:
        return None
    return on_shift(roster, local_now(roster.timezone, now))

