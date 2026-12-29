# server-api/app/api/routes/benign_patterns.py
"""Benign path patterns learned from analysts' false positives (services/benign_learning.py).

The platform proposes; a person decides. Only an approved pattern changes anything,
and it never hides an alert: it gives the investigator a benign hint for the rule on
matching files and stops the autonomous gate from confirming such a case alone."""
from datetime import datetime, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import case as sql_case
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import assert_group_access, get_current_user, get_scoped_group, require_permission
from app.models.models import BenignPattern, User
from app.services import benign_learning
from app.services.audit import audit_log

router = APIRouter(prefix="/api/benign-patterns", tags=["ai-soc"])

STATUSES = ("proposed", "approved", "rejected", "revoked")
# decision → (status it applies to, status it leads to)
_TRANSITIONS = {"approve": ("proposed", "approved"), "reject": ("proposed", "rejected"),
                "revoke": ("approved", "revoked")}


def _out(r: BenignPattern) -> dict:
    return {
        "id": str(r.id), "group_id": r.group_id, "rule_id": str(r.rule_id), "rule_title": r.rule_title,
        "pattern": r.pattern, "status": r.status, "alert_count": r.alert_count, "host_count": r.host_count,
        "samples": r.samples or [], "unsafe_reason": benign_learning.unsafe_reason(r.pattern),
        "last_seen_at": r.last_seen_at.isoformat() if r.last_seen_at else None,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        "decided_by": r.decided_by_name, "decided_at": r.decided_at.isoformat() if r.decided_at else None,
        "decision_note": r.decision_note,
    }


@router.get("")
async def list_patterns(
    db: Annotated[AsyncSession, Depends(get_db)],
    _: Annotated[User, Depends(get_current_user)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    status: Annotated[str | None, Query(pattern="^(proposed|approved|rejected|revoked)$")] = None,
):
    q = select(BenignPattern)
    if group_filter:
        q = q.where(BenignPattern.group_id == group_filter)
    if status:
        q = q.where(BenignPattern.status == status)
    order = sql_case({s: i for i, s in enumerate(STATUSES)}, value=BenignPattern.status)
    rows = (await db.execute(q.order_by(order, BenignPattern.alert_count.desc(),
                                        BenignPattern.created_at.desc()).limit(500))).scalars().all()
    return {"items": [_out(r) for r in rows], "min_alerts": benign_learning.MIN_ALERTS,
            "lookback_days": benign_learning.LOOKBACK_DAYS}


@router.post("/learn")
async def learn_now(
    db: Annotated[AsyncSession, Depends(get_db)],
    user: Annotated[User, Depends(require_permission("cases:manage"))],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    """Read recent false-positive alerts now instead of waiting for the next scheduled pass."""
    result = await benign_learning.learn(db, group_id=group_filter)
    if result["busy"]:
        raise HTTPException(409, "Learning is already running: try again in a minute")
    await audit_log(db, user.id, "benign_patterns_learned", "benign_pattern", None,
                    {k: result[k] for k in ("alerts", "proposed", "updated")})
    return result


class DecisionIn(BaseModel):
    decision: Literal["approve", "reject", "revoke"]
    note: str = Field(default="", max_length=500)


@router.post("/{pattern_id}/decision")
async def decide(
    pattern_id: str,
    body: DecisionIn,
    db: Annotated[AsyncSession, Depends(get_db)],
    user: Annotated[User, Depends(require_permission("cases:manage"))],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    import uuid
    try:
        pid = uuid.UUID(pattern_id)
    except ValueError:
        raise HTTPException(404, "Not found")
    row = (await db.execute(select(BenignPattern).where(BenignPattern.id == pid).with_for_update())
           ).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "Not found")
    assert_group_access(row, group_filter)
    source, target = _TRANSITIONS[body.decision]
    if row.status != source:
        raise HTTPException(409, f"Only a {source} pattern can be {target}; this one is {row.status}")
    if body.decision == "approve":
        reason = benign_learning.unsafe_reason(row.pattern)
        if reason:  # the learner never proposes these; refuse anyway
            raise HTTPException(409, f"This pattern cannot be approved ({reason})")
    row.status = target
    row.decided_by = user.id
    row.decided_by_name = getattr(user, "email", None) or user.username
    row.decided_at = datetime.now(timezone.utc)
    row.decision_note = body.note.strip() or None
    await db.commit()
    await audit_log(db, user.id, f"benign_pattern_{target}", "benign_pattern", str(row.id),
                    {"pattern": row.pattern, "rule_id": str(row.rule_id), "group_id": row.group_id})
    return _out(row)
