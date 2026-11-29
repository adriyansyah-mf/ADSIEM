# worker/worker/case_assign.py
"""Case auto-assignment: with the case_auto_assign setting on, a new case goes
to the available analyst of its group who has the fewest open cases.

An analyst is an active user with `available` set (they turn it off while
away), and on shift when the group has a shift roster (shifts.py), whose role is superadmin or has cases:manage, in the case's group. Open
means open, in_review or escalated. A tie goes to the analyst whose newest open
case is oldest (no open case first), then by username.

Raw SQL, no models: the worker (ai_analyst, SOAR) and server-api (a case an
analyst opens) both call assign() with their own Case and CaseNote classes
(server-api copies this module into its image). Assignment never stops a case
being created: on any database error the case stays unassigned."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

import structlog
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from worker import shifts

log = structlog.get_logger()

SETTING = "case_auto_assign"
OPEN_STATUSES = ("open", "in_review", "escalated")

_WORKLOAD = """
    SELECT u.id, u.username, u.available, count(c.id) AS open_cases, max(c.created_at) AS last_case_at
    FROM users u
    JOIN roles r ON r.id = u.role_id
    LEFT JOIN cases c ON c.assignee_id = u.id AND c.status IN ('open', 'in_review', 'escalated')
    WHERE u.is_active AND u.group_id = :group
      AND (r.name = 'superadmin' OR EXISTS (
            SELECT 1 FROM role_permissions rp JOIN permissions p ON p.id = rp.permission_id
            WHERE rp.role_id = u.role_id AND p.name = 'cases:manage'))
    GROUP BY u.id, u.username, u.available
"""


@dataclass(frozen=True)
class Analyst:
    user_id: UUID
    username: str
    available: bool
    open_cases: int
    on_shift: bool = True  # False only for a group with a shift roster that does not have them on now

    @property
    def eligible(self) -> bool:
        return self.available and self.on_shift


async def enabled(db: AsyncSession) -> bool:
    value = (await db.execute(text("SELECT value FROM platform_settings WHERE key = :k"),
                              {"k": SETTING})).scalar()
    return str(value or "").strip().lower() == "true"


async def workload(db: AsyncSession, group_id: str, now: datetime | None = None) -> list[Analyst]:
    """The group's analysts (available or not, on shift or not), fewest open
    cases first. With a shift roster, on_shift says who it puts on now."""
    rows = (await db.execute(text(_WORKLOAD + " ORDER BY open_cases, last_case_at NULLS FIRST, u.username"),
                             {"group": group_id})).all()
    on_now = await shifts.on_shift_ids(db, group_id, now)
    return [Analyst(r.id, r.username, bool(r.available), int(r.open_cases), on_now is None or r.id in on_now)
            for r in rows]


async def pick(db: AsyncSession, group_id: str) -> Analyst | None:
    """The analyst a new case of the group goes to, or None (setting off, nobody
    available). Holds a per-group lock until the caller's transaction ends, so
    cases created at the same time do not all go to the same analyst."""
    if not await enabled(db):
        return None
    await db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"{SETTING}:{group_id}"})
    return next((a for a in await workload(db, group_id) if a.eligible), None)


def note_text(a: Analyst) -> str:
    load = "no other open cases" if a.open_cases == 0 else (
        f"{a.open_cases} other open case{'s' if a.open_cases != 1 else ''}")
    return (f"Auto-assigned to **{a.username}**: the available, on-shift analyst with the fewest open cases "
            f"({load}).")


async def assign(db: AsyncSession, case: Any, note_cls: Any) -> Analyst | None:
    """Assign a new, still unassigned case (flushed, so it has an id) and note
    why. Call it just before the commit: the lock is held until then."""
    if case.assignee_id is not None:
        return None
    try:
        async with db.begin_nested():
            chosen = await pick(db, case.group_id)
    except DBAPIError as exc:  # never lose the case over its assignment
        log.warning("case_auto_assign_failed", case_id=str(case.id), error=str(exc)[:300])
        return None
    if chosen is None:
        return None
    case.assignee_id = chosen.user_id
    db.add(note_cls(case_id=case.id, author_id=None, is_ai_generated=False, content=note_text(chosen)))
    log.info("case_auto_assigned", case_id=str(case.id), assignee=chosen.username, open_cases=chosen.open_cases)
    return chosen
