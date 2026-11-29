from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_current_user, get_scoped_group, fetch_scoped, require_permission
from app.models.models import Alert, ThreatHunt, User
from app.schemas.schemas import HuntConclude, HuntFindingCreate, ThreatHuntCreate, ThreatHuntOut, ThreatHuntUpdate
from app.services import hunt_workflow as workflow
from app.services.audit import audit_log

router = APIRouter(tags=["hunts"])

_VALID_IOC_TYPES = {"ip", "hostname", "user", "hash"}


@router.post("/api/hunts", response_model=ThreatHuntOut, status_code=201)
async def create_hunt(
    body: ThreatHuntCreate,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
):
    ioc_type = body.ioc_type.lower()
    ioc_value = body.ioc_value.strip()

    # Auto-extract IoC from alert if alert_id given
    if body.alert_id and not ioc_value:
        result = await db.execute(select(Alert).where(Alert.id == body.alert_id))
        alert = result.scalar_one_or_none()
        if not alert:
            raise HTTPException(status_code=404, detail="Alert not found")
        if ioc_type == "ip" and alert.source_ip:
            ioc_value = alert.source_ip
        elif ioc_type == "hostname" and alert.hostname:
            ioc_value = alert.hostname
        else:
            raise HTTPException(status_code=422, detail=f"Alert has no {ioc_type} to hunt")

    if ioc_type not in _VALID_IOC_TYPES:
        raise HTTPException(status_code=422, detail=f"ioc_type must be one of {_VALID_IOC_TYPES}")
    if not ioc_value:
        raise HTTPException(status_code=422, detail="ioc_value is required")

    try:
        hypothesis = workflow.clean_text(body.hypothesis, "Hypothesis")
    except workflow.WorkflowError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    hunt = ThreatHunt(
        ioc_type=ioc_type,
        ioc_value=ioc_value,
        group_id=current_user.group_id,
        created_by=current_user.id,
        hypothesis=hypothesis,
    )
    db.add(hunt)
    await db.commit()
    await db.refresh(hunt)
    return hunt


@router.get("/api/hunts", response_model=list[ThreatHuntOut])
async def list_hunts(
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)] = None,
    limit: int = Query(default=50, le=200),
):
    q = select(ThreatHunt).order_by(desc(ThreatHunt.created_at)).limit(limit)
    if group_filter:
        q = q.where(ThreatHunt.group_id == group_filter)
    result = await db.execute(q)
    return result.scalars().all()


@router.get("/api/hunts/{hunt_id}", response_model=ThreatHuntOut)
async def get_hunt(
    hunt_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    return await fetch_scoped(db, ThreatHunt, hunt_id, group_filter, detail="Hunt not found")


Analyst = Annotated[User, Depends(require_permission("alerts:update"))]


async def _save(db: AsyncSession, hunt: ThreatHunt) -> ThreatHunt:
    await db.commit()
    await db.refresh(hunt)
    return hunt


@router.patch("/api/hunts/{hunt_id}", response_model=ThreatHuntOut)
async def update_hunt(
    hunt_id: UUID,
    body: ThreatHuntUpdate,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Analyst,
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    hunt = await fetch_scoped(db, ThreatHunt, hunt_id, group_filter, detail="Hunt not found")
    try:
        hunt.hypothesis = workflow.clean_text(body.hypothesis, "Hypothesis")
    except workflow.WorkflowError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return await _save(db, hunt)


@router.post("/api/hunts/{hunt_id}/findings", response_model=ThreatHuntOut, status_code=201)
async def add_hunt_finding(
    hunt_id: UUID,
    body: HuntFindingCreate,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Analyst,
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    hunt = await fetch_scoped(db, ThreatHunt, hunt_id, group_filter, detail="Hunt not found")
    try:
        finding = workflow.new_finding(body.text, current_user.username, ref_type=body.ref_type, ref_id=body.ref_id)
        hunt.findings = workflow.add_finding(hunt.findings, finding)
    except workflow.WorkflowError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return await _save(db, hunt)


@router.delete("/api/hunts/{hunt_id}/findings/{finding_id}", response_model=ThreatHuntOut)
async def delete_hunt_finding(
    hunt_id: UUID,
    finding_id: str,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Analyst,
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    hunt = await fetch_scoped(db, ThreatHunt, hunt_id, group_filter, detail="Hunt not found")
    try:
        hunt.findings = workflow.remove_finding(hunt.findings, finding_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return await _save(db, hunt)


@router.post("/api/hunts/{hunt_id}/conclude", response_model=ThreatHuntOut)
async def conclude_hunt(
    hunt_id: UUID,
    body: HuntConclude,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Analyst,
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    hunt = await fetch_scoped(db, ThreatHunt, hunt_id, group_filter, detail="Hunt not found")
    try:
        verdict, conclusion = workflow.check_conclude(hunt.status, body.verdict, body.conclusion)
    except workflow.WorkflowError as exc:
        status = 409 if hunt.status in ("pending", "running") else 422
        raise HTTPException(status_code=status, detail=str(exc)) from exc
    hunt.verdict, hunt.conclusion = verdict, conclusion
    hunt.concluded_by, hunt.concluded_at = current_user.id, datetime.now(timezone.utc)
    hunt = await _save(db, hunt)
    await audit_log(db, current_user.id, "hunt.conclude", "threat_hunt", str(hunt.id),
                    {"verdict": verdict, "ioc_type": hunt.ioc_type, "ioc_value": hunt.ioc_value},
                    group_id=hunt.group_id)
    return hunt


@router.post("/api/hunts/{hunt_id}/reopen", response_model=ThreatHuntOut)
async def reopen_hunt(
    hunt_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Analyst,
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    hunt = await fetch_scoped(db, ThreatHunt, hunt_id, group_filter, detail="Hunt not found")
    previous = hunt.verdict
    hunt.verdict = hunt.conclusion = hunt.concluded_by = hunt.concluded_at = None
    hunt = await _save(db, hunt)
    if previous:
        await audit_log(db, current_user.id, "hunt.reopen", "threat_hunt", str(hunt.id),
                        {"previous_verdict": previous}, group_id=hunt.group_id)
    return hunt
