# server-api/app/api/routes/alerts.py
import re
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal
from uuid import UUID
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.compliance.mapping import controls_for_alert
from app.core.config import settings
from app.core.database import get_db
from app.core.deps import get_current_user, get_scoped_group, require_permission, fetch_scoped
from app.core.es_client import get_log as es_get_log
from app.core.geoip import lookup_country
from app.core.mitre_names import technique_info
from app.models.models import Agent, AiFeedback, Alert, AlertNote, Rule, UebaAnomaly, User
from app.schemas.schemas import (
    AiFeedbackCreate, AiFeedbackOut, AlertAgentInfo, AlertDetailOut, AlertNoteCreate, AlertNoteOut,
    AlertOut, AlertRelatedOut, AlertRuleInfo, AlertSourceLogOut, AlertUebaInfo, AlertUpdate, EventOut,
    PaginatedResponse, RawLogOut,
)
from app.services.audit import audit_log
from app.services import process_tree

router = APIRouter(prefix="/api/alerts", tags=["alerts"])

FEEDBACK_REINDEX_QUEUE = "siem:rag:feedback-reindex"

async def _push_feedback_reindex(feedback_id: str) -> None:
    """Push feedback_id to Redis queue so the worker embeds it for RAG retrieval."""
    import structlog
    try:
        from app.core.redis_factory import get_client
        await (await get_client()).rpush(FEEDBACK_REINDEX_QUEUE, feedback_id)
    except Exception as exc:
        structlog.get_logger().warning("feedback_reindex_push_failed", feedback_id=feedback_id, error=str(exc))

_RESOLVED_STATUSES = {"resolved", "closed", "false_positive"}


_SEVERITY_ORDER = case(
    {"critical": 0, "high": 1, "medium": 2, "low": 3}, value=Alert.severity, else_=4)


def _csv(value: str | None) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()] if value else []


@router.get("", response_model=PaginatedResponse)
async def list_alerts(
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    _=Depends(require_permission("alerts:read")),
    page: int = 1, page_size: int = 25,
    status: str | None = None, severity: str | None = None,
    assignee_id: UUID | None = None, source_ip: str | None = None,
    hostname: str | None = None, search: str | None = None,
    start_time: datetime | None = None, end_time: datetime | None = None,
    unassigned: bool = False,
    q: Annotated[str | None, Query(max_length=200)] = None,
    sort: Literal["recent", "priority"] = "recent",
):
    # status and severity accept one value or a comma-separated list ("new,acknowledged")
    statuses = _csv(status)
    severities = _csv(severity)
    order = (_SEVERITY_ORDER, Alert.created_at.desc()) if sort == "priority" else (Alert.created_at.desc(),)
    query = select(Alert).options(selectinload(Alert.notes)).order_by(*order)
    if group_filter:
        query = query.where(Alert.group_id == group_filter)
    if statuses:
        query = query.where(Alert.status.in_(statuses))
    if severities:
        query = query.where(Alert.severity.in_(severities))
    if assignee_id:
        query = query.where(Alert.assignee_id == assignee_id)
    elif unassigned:
        query = query.where(Alert.assignee_id.is_(None))
    if q:
        like = f"%{q.strip()}%"
        query = query.where(or_(Alert.title.ilike(like), Alert.hostname.ilike(like), Alert.source_ip.ilike(like)))
    if source_ip:
        query = query.where(Alert.source_ip == source_ip)
    if hostname:
        query = query.where(Alert.hostname.ilike(f"%{hostname}%"))
    if search:
        query = query.where(Alert.title.ilike(f"%{search}%"))
    if start_time:
        query = query.where(Alert.created_at >= start_time)
    if end_time:
        query = query.where(Alert.created_at <= end_time)
    total = (await db.execute(select(func.count()).select_from(query.subquery()))).scalar()
    result = await db.execute(query.offset((page - 1) * page_size).limit(page_size))
    rows = result.scalars().all()
    # asset criticality comes from each alert's agent: one lookup for the page
    agent_ids = {a.agent_id for a in rows if a.agent_id}
    assets = {} if not agent_ids else {
        agent_id: (tier, role) for agent_id, tier, role in (await db.execute(
            select(Agent.id, Agent.asset_tier, Agent.asset_role).where(Agent.id.in_(agent_ids)))).all()}
    items = []
    for a in rows:
        out = AlertOut.model_validate(a)
        out.source_ip_country = lookup_country(a.source_ip)
        out.asset_tier, out.asset_role = assets.get(a.agent_id, (None, None))
        items.append(out)
    return PaginatedResponse(total=total, page=page, page_size=page_size, items=items)


RELATED_WINDOW = timedelta(hours=24)
_TITLE_SUFFIX = re.compile(r"\s+\[[^\]]*\]$")  # "[5x in 60s from 1.2.3.4]" added by thresholds


async def _alert_rule(db: AsyncSession, alert: Alert) -> Rule | None:
    if alert.rule_id:
        rule = await db.get(Rule, alert.rule_id)
        if rule:
            return rule
    # alerts created before rule_id was recorded: match the rule by its title
    base_title = _TITLE_SUFFIX.sub("", alert.title)
    return (await db.execute(select(Rule).where(Rule.title == base_title).limit(1))).scalar_one_or_none()


@router.get("/{alert_id}", response_model=AlertDetailOut)
async def get_alert(
    alert_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    _=Depends(require_permission("alerts:read")),
):
    result = await db.execute(
        select(Alert).options(selectinload(Alert.notes)).where(Alert.id == alert_id)
    )
    alert = result.scalar_one_or_none()
    if not alert or (group_filter and alert.group_id != group_filter):
        raise HTTPException(status_code=404, detail="Alert not found")
    out = AlertDetailOut.model_validate(alert)
    out.source_ip_country = lookup_country(alert.source_ip)

    rule = await _alert_rule(db, alert)
    if rule:
        out.rule = AlertRuleInfo(id=rule.id, title=rule.title, description=rule.description,
                                 level=rule.level, tags=list(rule.tags or []), content=rule.content)
    if alert.agent_id:
        agent = await db.get(Agent, alert.agent_id)
        if agent:
            out.agent = AlertAgentInfo.model_validate(agent, from_attributes=True)
    # UEBA alerts have no source log; the anomaly that raised them is the evidence
    anomaly = (await db.execute(
        select(UebaAnomaly).where(UebaAnomaly.alert_id == alert.id).order_by(UebaAnomaly.detected_at.desc()).limit(1)
    )).scalar_one_or_none()
    if anomaly:
        out.ueba = AlertUebaInfo.model_validate(anomaly)

    techniques = list(alert.mitre_techniques or [])
    if anomaly:
        techniques += [m.get("id") for m in (anomaly.mitre_techniques or []) if m.get("id")]
    seen: set[str] = set()
    for info in map(technique_info, techniques):
        if info["id"] not in seen:
            seen.add(info["id"])
            out.mitre.append(info)
    out.compliance = controls_for_alert(techniques, list(rule.tags or []) if rule else None)

    if rule or alert.rule_id:
        same_rule = Alert.rule_id == rule.id if rule else Alert.rule_id == alert.rule_id
        if rule:  # older alerts only match by title
            same_rule = or_(same_rule, Alert.title == rule.title, Alert.title.like(f"{rule.title} [%"))
        out.rule_fired_24h = int((await db.execute(
            select(func.coalesce(func.sum(Alert.duplicate_count + 1), 0))
            .where(same_rule, Alert.group_id == alert.group_id,
                   Alert.created_at >= datetime.now(timezone.utc) - RELATED_WINDOW)
        )).scalar() or 0)

    if alert.event_id:
        doc = await es_get_log(str(alert.event_id))
        if doc:
            out.event = {
                "id": doc.get("id"),
                "timestamp": doc.get("created_at"),
                "log_type": doc.get("log_type"),
                "location": doc.get("location"),
                "decoder": doc.get("decoder"),
                "full_log": doc.get("raw_message"),
                "data": doc.get("decoded_fields") or {},
            }

    entity_filters = []
    if alert.source_ip:
        entity_filters.append(Alert.source_ip == alert.source_ip)
    if alert.hostname:
        entity_filters.append(Alert.hostname == alert.hostname)
    if entity_filters and alert.created_at:
        related = (await db.execute(
            select(Alert)
            .where(Alert.id != alert.id, Alert.group_id == alert.group_id, or_(*entity_filters),
                   Alert.created_at.between(alert.created_at - RELATED_WINDOW, alert.created_at + RELATED_WINDOW))
            .order_by(Alert.created_at.desc())
            .limit(15)
        )).scalars().all()
        out.related = [AlertRelatedOut.model_validate(r) for r in related]
    return out


@router.get("/{alert_id}/process-tree")
async def get_alert_process_tree(
    alert_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    _=Depends(require_permission("alerts:read")),
):
    """The process the alert is about, its ancestors, its children and
    grandchildren, with each one's file, network and DNS events
    (services/process_tree.py), and the agent to act on."""
    alert = await db.get(Alert, alert_id)
    if not alert or (group_filter and alert.group_id != group_filter):
        raise HTTPException(status_code=404, detail="Alert not found")
    return await process_tree.for_alert(db, alert)


@router.get("/{alert_id}/source-log", response_model=AlertSourceLogOut)
async def get_alert_source_log(
    alert_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    _=Depends(require_permission("alerts:read")),
):
    """The raw log line (and decoded event) that triggered this alert, so an
    analyst can verify the detection against the original source data."""
    alert = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
    if not alert or (group_filter and alert.group_id != group_filter):
        raise HTTPException(status_code=404, detail="Alert not found")

    if not alert.event_id:
        return AlertSourceLogOut(event=None, raw_log=None)

    doc = await es_get_log(str(alert.event_id))
    if not doc:
        return AlertSourceLogOut(event=None, raw_log=None)

    return AlertSourceLogOut(
        event=EventOut(
            id=doc["id"],
            agent_id=doc.get("agent_id"),
            group_id=doc.get("group_id", "default"),
            decoded_fields=doc.get("decoded_fields") or {},
            event_category=doc.get("event_category"),
            event_action=doc.get("event_action"),
            source_ip=doc.get("source_ip"),
            user_name=doc.get("user_name"),
            created_at=doc["created_at"],
        ),
        raw_log=RawLogOut(
            id=doc["id"],
            agent_id=doc.get("agent_id"),
            log_type=doc.get("log_type"),
            raw_message=doc.get("raw_message", ""),
            received_at=doc["created_at"],
        ),
    )


@router.put("/{alert_id}")
async def update_alert(
    alert_id: UUID, body: AlertUpdate,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("alerts:update"))],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    alert = await fetch_scoped(
        db, Alert, alert_id, group_filter,
        options=[selectinload(Alert.notes)], detail="Alert not found",
    )

    now = datetime.now(timezone.utc)
    new_status = body.status

    # SLA timestamps
    if new_status and alert.status == "new" and new_status != "new":
        if alert.acknowledged_at is None:
            alert.acknowledged_at = now
    if new_status and new_status in _RESOLVED_STATUSES and alert.resolved_at is None:
        alert.resolved_at = now

    for field, value in body.model_dump(exclude_none=True).items():
        setattr(alert, field, value)

    await db.commit()
    await db.refresh(alert)
    background.add_task(audit_log, db, current_user.id, "alert_updated", "alert", str(alert_id),
                        {"status": body.status})

    out = AlertOut.model_validate(alert)
    response: dict = out.model_dump()

    # FP suggestion: if marking as false_positive, hint a suppression target
    if new_status == "false_positive":
        suggestion = None
        if alert.source_ip:
            suggestion = {"entity_type": "ip", "entity_value": alert.source_ip}
        elif alert.hostname:
            suggestion = {"entity_type": "hostname", "entity_value": alert.hostname}
        else:
            suggestion = {"entity_type": "rule_title", "entity_value": alert.title}
        response["fp_suppression_suggestion"] = suggestion

    return response


BULK_MAX = 200
BulkStatus = Literal["new", "acknowledged", "in_progress", "resolved", "false_positive", "closed"]


class AlertBulkUpdate(BaseModel):
    ids: list[UUID] = Field(min_length=1, max_length=BULK_MAX)
    status: BulkStatus


def _apply_status(alert: Alert, new_status: str, now: datetime) -> None:
    """The same SLA bookkeeping update_alert does for a single alert."""
    if alert.status == "new" and new_status != "new" and alert.acknowledged_at is None:
        alert.acknowledged_at = now
    if new_status in _RESOLVED_STATUSES and alert.resolved_at is None:
        alert.resolved_at = now
    alert.status = new_status


@router.post("/bulk-update")
async def bulk_update_alerts(
    body: AlertBulkUpdate,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("alerts:update"))],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    """Change the status of up to BULK_MAX alerts in one transaction. Alerts
    outside the caller's group are reported as not found, never touched."""
    ids = list(dict.fromkeys(body.ids))
    query = select(Alert).where(Alert.id.in_(ids))
    if group_filter is not None:
        query = query.where(Alert.group_id == group_filter)
    alerts = (await db.execute(query)).scalars().all()
    now = datetime.now(timezone.utc)
    for alert in alerts:
        _apply_status(alert, body.status, now)
    await db.commit()
    found = {alert.id for alert in alerts}
    background.add_task(audit_log, db, current_user.id, "alert_bulk_updated", "alert", None,
                        {"status": body.status, "count": len(found), "ids": [str(i) for i in found]})
    return {"updated": len(found), "not_found": [str(i) for i in ids if i not in found]}


@router.post("/{alert_id}/notes", response_model=AlertNoteOut, status_code=201)
async def add_note(
    alert_id: UUID, body: AlertNoteCreate,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("alerts:update"))],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    await fetch_scoped(db, Alert, alert_id, group_filter, detail="Alert not found")
    note = AlertNote(alert_id=alert_id, author_id=current_user.id, content=body.content)
    db.add(note)
    await db.commit()
    await db.refresh(note)
    return AlertNoteOut.model_validate(note)


@router.get("/{alert_id}/feedback", response_model=list[AiFeedbackOut])
async def list_alert_feedback(
    alert_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    _=Depends(require_permission("alerts:read")),
    group_filter: Annotated[str | None, Depends(get_scoped_group)] = None,
):
    await fetch_scoped(db, Alert, alert_id, group_filter, detail="Alert not found")
    result = await db.execute(
        select(AiFeedback)
        .where(AiFeedback.entity_type == "alert", AiFeedback.entity_id == alert_id)
        .order_by(AiFeedback.created_at.desc())
    )
    return [AiFeedbackOut.model_validate(f) for f in result.scalars().all()]


@router.post("/{alert_id}/feedback", response_model=AiFeedbackOut, status_code=201)
async def submit_alert_feedback(
    alert_id: UUID, body: AiFeedbackCreate,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(require_permission("alerts:update"))],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    alert = await fetch_scoped(db, Alert, alert_id, group_filter, detail="Alert not found")

    feedback = AiFeedback(
        entity_type="alert",
        entity_id=alert_id,
        context_text=alert.title,
        ai_verdict=alert.ai_verdict,
        rating=body.rating,
        correct_verdict=body.correct_verdict,
        note=body.note,
        group_id=alert.group_id,
        created_by=current_user.id,
    )
    db.add(feedback)
    await db.commit()
    await db.refresh(feedback)
    background.add_task(_push_feedback_reindex, str(feedback.id))
    return AiFeedbackOut.model_validate(feedback)
