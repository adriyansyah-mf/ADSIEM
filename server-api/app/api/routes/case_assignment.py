# server-api/app/api/routes/case_assignment.py
"""Case auto-assignment (worker/case_assign.py): the analysts a group's new
cases go to, their open-case load, and an analyst's own availability."""
from typing import Annotated

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_scoped_group, require_permission
from app.models.models import User
from app.services.audit import audit_log
from worker import case_assign

router = APIRouter(prefix="/api/case-assignment", tags=["cases"])
Database = Annotated[AsyncSession, Depends(get_db)]
Analyst = Annotated[User, Depends(require_permission("cases:manage"))]


class AvailabilityIn(BaseModel):
    available: bool


@router.get("")
async def assignment(db: Database, current_user: Analyst,
                     scope: Annotated[str | None, Depends(get_scoped_group)], group: str | None = None):
    """Whether auto-assignment is on and the group's analysts, the next one to
    get a case first. A superadmin may name another group."""
    if scope is not None and group not in (None, scope):
        raise HTTPException(status_code=404, detail="Group not found")
    group_id = group or scope or current_user.group_id
    analysts = await case_assign.workload(db, group_id)
    next_up = next((a for a in analysts if a.eligible), None)
    return {
        "enabled": await case_assign.enabled(db),
        "group_id": group_id,
        "available": bool(current_user.available),
        "next_user_id": str(next_up.user_id) if next_up else None,
        "analysts": [{"user_id": str(a.user_id), "username": a.username, "available": a.available,
                      "on_shift": a.on_shift, "open_cases": a.open_cases} for a in analysts],
    }


@router.put("/me")
async def set_my_availability(body: AvailabilityIn, background: BackgroundTasks, db: Database,
                              current_user: Analyst):
    """Take new cases (available) or not, e.g. while off shift."""
    user = await db.get(User, current_user.id)
    user.available = body.available
    await db.commit()
    background.add_task(audit_log, db, current_user.id, "availability_updated", "user", str(current_user.id),
                        {"available": body.available})
    return {"available": body.available}
