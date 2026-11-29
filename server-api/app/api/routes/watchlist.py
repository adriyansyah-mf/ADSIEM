"""Entity watchlist: IPs, hosts, users and hashes an analyst keeps an eye on."""
from datetime import datetime, timedelta, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import fetch_scoped, get_scoped_group, require_permission
from app.models.models import Alert, EntityWatch, ThreatHunt, User
from app.schemas.schemas import EntityWatchCreate, EntityWatchOut
from app.services import hunt_workflow as workflow
from app.services.audit import audit_log

router = APIRouter(tags=["watchlist"])

HIT_WINDOW = timedelta(days=7)
Reader = Annotated[User, Depends(require_permission("alerts:read"))]
Analyst = Annotated[User, Depends(require_permission("alerts:update"))]


async def _alert_hits(db: AsyncSession, entries: list[EntityWatch]) -> dict[tuple[str, str, str], tuple[int, datetime]]:
    """(group, type, value) -> (alerts in the last 7 days, last alert time),
    for the types an alert row carries: source IPs and hostnames."""
    since = datetime.now(timezone.utc) - HIT_WINDOW
    hits: dict[tuple[str, str, str], tuple[int, datetime]] = {}
    for kind, column in (("ip", Alert.source_ip), ("hostname", func.lower(Alert.hostname))):
        values = {e.value for e in entries if e.entity_type == kind}
        groups = {e.group_id for e in entries if e.entity_type == kind}
        if not values:
            continue
        rows = await db.execute(
            select(Alert.group_id, column, func.count(), func.max(Alert.created_at))
            .where(column.in_(values), Alert.group_id.in_(groups), Alert.created_at >= since)
            .group_by(Alert.group_id, column))
        for group, value, count, last in rows.all():
            hits[(group, kind, value)] = (count, last)
    return hits


@router.get("/api/watchlist", response_model=list[EntityWatchOut])
async def list_watchlist(
    db: Annotated[AsyncSession, Depends(get_db)],
    _: Reader,
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    now = datetime.now(timezone.utc)
    q = (select(EntityWatch)
         .where(or_(EntityWatch.expires_at.is_(None), EntityWatch.expires_at > now))
         .order_by(EntityWatch.created_at.desc()).limit(500))
    if group_filter:
        q = q.where(EntityWatch.group_id == group_filter)
    entries = list((await db.execute(q)).scalars().all())
    hits = await _alert_hits(db, entries)
    out = []
    for entry in entries:
        item = EntityWatchOut.model_validate(entry)
        if entry.entity_type in ("ip", "hostname"):
            count, last = hits.get((entry.group_id, entry.entity_type, entry.value), (0, None))
            item.alert_count, item.last_seen = count, last
        out.append(item)
    return out


@router.post("/api/watchlist", response_model=EntityWatchOut, status_code=201)
async def add_to_watchlist(
    body: EntityWatchCreate,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Analyst,
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    try:
        kind, value = workflow.normalise_watch(body.entity_type, body.value)
        reason = workflow.clean_text(body.reason, "Reason", limit=1000)
    except workflow.WorkflowError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    group = current_user.group_id or "default"
    if body.hunt_id:
        hunt = await fetch_scoped(db, ThreatHunt, body.hunt_id, group_filter, detail="Hunt not found")
        group = hunt.group_id
    existing = await db.scalar(select(EntityWatch).where(
        EntityWatch.group_id == group, EntityWatch.entity_type == kind, EntityWatch.value == value))
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=body.expires_days) if body.expires_days else None
    if existing is not None:
        if existing.expires_at is None or existing.expires_at > now:
            raise HTTPException(status_code=409, detail="Already on the watchlist")
        # an expired entry is renewed in place: the unique key allows one row
        existing.reason, existing.hunt_id, existing.expires_at = reason, body.hunt_id, expires
        existing.created_by, existing.created_by_name, existing.created_at = current_user.id, current_user.username, now
        entry = existing
    else:
        entry = EntityWatch(group_id=group, entity_type=kind, value=value, reason=reason, hunt_id=body.hunt_id,
                            created_by=current_user.id, created_by_name=current_user.username, expires_at=expires)
        db.add(entry)
    await db.commit()
    await db.refresh(entry)
    await audit_log(db, current_user.id, "watchlist.add", "entity_watch", str(entry.id),
                    {"entity_type": kind, "value": value}, group_id=group)
    item = EntityWatchOut.model_validate(entry)
    if kind in ("ip", "hostname"):
        count, last = (await _alert_hits(db, [entry])).get((group, kind, value), (0, None))
        item.alert_count, item.last_seen = count, last
    return item


@router.delete("/api/watchlist/{entry_id}", status_code=204)
async def remove_from_watchlist(
    entry_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Analyst,
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    entry = await fetch_scoped(db, EntityWatch, entry_id, group_filter, detail="Watchlist entry not found")
    detail = {"entity_type": entry.entity_type, "value": entry.value}
    group = entry.group_id
    await db.delete(entry)
    await db.commit()
    await audit_log(db, current_user.id, "watchlist.remove", "entity_watch", str(entry_id), detail, group_id=group)
    return Response(status_code=204)
