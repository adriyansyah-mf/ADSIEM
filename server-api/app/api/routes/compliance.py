# server-api/app/api/routes/compliance.py
"""Compliance mapping: PCI DSS / ISO 27001 / NIST 800-53 posture from alerts and rules."""
from datetime import datetime, timezone, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.compliance.mapping import FRAMEWORKS
from app.core.database import get_db
from app.core.deps import get_current_user, get_scoped_group
from app.models.models import Alert, Rule
from app.services.compliance import AlertRow, RuleRow, control_detail, summarize

MAX_ALERTS = 200_000

router = APIRouter(prefix="/api/compliance", tags=["compliance"])


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


async def _load(
    db: AsyncSession, group_filter: str | None, days: int
) -> tuple[list[AlertRow], list[RuleRow], bool]:
    """Return (alerts, rules, truncated). Only alerts that can map to a control are fetched."""
    since = datetime.now(timezone.utc) - timedelta(days=days)
    alerts_q = (
        select(Alert.id, Alert.title, Alert.severity, Alert.created_at,
               Alert.mitre_techniques, Alert.rule_id)
        .where(Alert.created_at >= since,
               or_(Alert.mitre_techniques != [], Alert.rule_id.is_not(None)))
    )
    rules_q = select(Rule.id, Rule.title, Rule.source, Rule.is_enabled, Rule.tags, Rule.mitre_tags)
    if group_filter:
        alerts_q = alerts_q.where(Alert.group_id == group_filter)
        rules_q = rules_q.where(Rule.group_id == group_filter)
    alerts_q = alerts_q.order_by(Alert.created_at.desc()).limit(MAX_ALERTS)
    alerts = [
        AlertRow(id=str(a.id), title=a.title, severity=a.severity, created_at=_aware(a.created_at),
                 mitre_techniques=list(a.mitre_techniques or []),
                 rule_id=str(a.rule_id) if a.rule_id is not None else None)
        for a in (await db.execute(alerts_q)).all()
    ]
    rules = [
        RuleRow(id=str(r.id), title=r.title, source=r.source, is_enabled=bool(r.is_enabled),
                tags=list(r.tags or []), mitre_tags=list(r.mitre_tags or []))
        for r in (await db.execute(rules_q)).all()
    ]
    return alerts, rules, len(alerts) >= MAX_ALERTS


@router.get("/frameworks")
async def list_frameworks(_=Depends(get_current_user), __: Annotated[str | None, Depends(get_scoped_group)] = None):
    return [{"id": fid, "name": f["name"], "version": f["version"]} for fid, f in FRAMEWORKS.items()]


@router.get("/{framework}/summary")
async def framework_summary(
    framework: str,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    _=Depends(get_current_user),
    days: int = Query(default=30, ge=1, le=365),
):
    if framework not in FRAMEWORKS:
        raise HTTPException(404, "Unknown framework")
    alerts, rules, truncated = await _load(db, group_filter, days)
    return summarize(framework, alerts, rules, days, truncated)


@router.get("/{framework}/controls/{control_id}")
async def framework_control(
    framework: str,
    control_id: str,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    _=Depends(get_current_user),
    days: int = Query(default=30, ge=1, le=365),
):
    if framework not in FRAMEWORKS:
        raise HTTPException(404, "Unknown framework")
    alerts, rules, _truncated = await _load(db, group_filter, days)
    try:
        return control_detail(framework, control_id, alerts, rules)
    except KeyError:
        raise HTTPException(404, "Unknown control")
