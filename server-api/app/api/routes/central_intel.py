"""Central Intel (CIP) connection: consent preview, enroll, disconnect, sync now.
Superadmin only. The private key never leaves the database."""
from __future__ import annotations

from typing import Annotated, Literal, Optional

import httpx
import structlog
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_current_user
from app.core.redis_client import get_redis
from app.models.models import CipCommunityIoc, CipConnection, CipSentIoc, CipSentSample, User
from app.services import central_intel as svc
from app.services.audit import audit_safe

router = APIRouter(prefix="/api/central-intel", tags=["central-intel"])


async def require_superadmin(user: Annotated[User, Depends(get_current_user)]) -> User:
    if user.role.name != "superadmin":
        raise HTTPException(status_code=403, detail="Insufficient permissions")
    return user


def get_cip_transport() -> httpx.AsyncBaseTransport | None:
    """None = real network. Tests override this with a MockTransport."""
    return None


Superadmin = Annotated[User, Depends(require_superadmin)]
Transport = Annotated[Optional[httpx.AsyncBaseTransport], Depends(get_cip_transport)]


class ConsentIn(BaseModel):
    cip_url: str = Field(min_length=1, max_length=2048)
    token: str = Field(min_length=1, max_length=512)


class ConnectIn(ConsentIn):
    consent_version: int
    accept: Literal[True]


def _view(row: CipConnection | None) -> dict:
    def iso(v):
        return v.isoformat() if v else None
    r = row
    return {
        "status": r.status if r else "disconnected",
        "cip_url": r.cip_url if r else None,
        "installation_id": str(r.installation_id) if r and r.installation_id else None,
        "org_id": str(r.org_id) if r and r.org_id else None,
        "consent_version": r.consent_version if r else None,
        "enrolled_at": iso(r.enrolled_at) if r else None,
        "last_sync_at": iso(r.last_sync_at) if r else None,
        "last_ok_at": iso(r.last_ok_at) if r else None,
        "last_error": r.last_error if r else None,
        "sharing_stale": bool(r.sharing_stale) if r else False,
        "last_upload_ok_at": iso(r.last_upload_ok_at) if r else None,
        "community_cursor": r.community_cursor if r else 0,
    }


@router.get("")
async def get_connection(_: Superadmin, db: Annotated[AsyncSession, Depends(get_db)]):
    return _view(await db.get(CipConnection, 1))


@router.post("/consent")
async def consent(body: ConsentIn, _: Superadmin, transport: Transport):
    return await svc.fetch_consent(body.cip_url, body.token, transport)


@router.post("/connect")
async def connect(body: ConnectIn, user: Superadmin, db: Annotated[AsyncSession, Depends(get_db)],
                  redis=Depends(get_redis), transport: Transport = None):
    row = await svc.enroll(db, user, body.cip_url, body.token, body.consent_version, transport)
    await audit_safe(db, user.id, "central_intel.connect", "central_intel", None,
                     {"cip_url": row.cip_url, "org_id": str(row.org_id), "consent_version": row.consent_version})
    try:
        await redis.set(svc.SYNC_NOW_KEY, "1", ex=600)
    except Exception as exc:  # noqa: BLE001 - enrollment is committed; the periodic sync will pick it up
        structlog.get_logger().warning("central_intel_sync_flag_failed", error=type(exc).__name__)
    return _view(row)


@router.delete("")
async def disconnect(user: Superadmin, db: Annotated[AsyncSession, Depends(get_db)]):
    await svc.disconnect(db)
    await audit_safe(db, user.id, "central_intel.disconnect", "central_intel", None, {})
    return _view(await db.get(CipConnection, 1))


@router.post("/sync", status_code=202)
async def sync_now(_: Superadmin, redis=Depends(get_redis)):
    await redis.set(svc.SYNC_NOW_KEY, "1", ex=600)
    return {"queued": True}


def _iso(v):
    return v.isoformat() if v else None


@router.get("/sent")
async def sent(_: Superadmin, db: Annotated[AsyncSession, Depends(get_db)],
               limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    """What this installation sent to Central Intel, newest first (the Dikirim view)."""
    total = (await db.execute(select(func.count()).select_from(CipSentIoc))).scalar_one()
    rows = (await db.execute(select(CipSentIoc).order_by(CipSentIoc.sent_at.desc(), CipSentIoc.id.desc())
                             .limit(limit).offset(offset))).scalars().all()
    return {"total": total, "items": [
        {"batch_id": str(r.batch_id), "ioc_type": r.ioc_type, "value": r.value, "kind": r.kind,
         "category": r.category, "sent_at": _iso(r.sent_at)} for r in rows]}


@router.get("/sent-samples")
async def sent_samples(_: Superadmin, db: Annotated[AsyncSession, Depends(get_db)],
                       limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    """Samples offered to Central Intel, newest first. Only the hash and what CIP is told
    (size, type, engine, label); never the file name, path, host, group or rule."""
    total = (await db.execute(select(func.count()).select_from(CipSentSample))).scalar_one()
    rows = (await db.execute(select(CipSentSample).order_by(CipSentSample.sent_at.desc(), CipSentSample.sha256)
                             .limit(limit).offset(offset))).scalars().all()
    return {"total": total, "items": [
        {"sha256": r.sha256, "state": r.state, "reason": r.reason, "size": r.size, "file_type": r.file_type,
         "engine": r.engine, "label": r.label, "sent_at": _iso(r.sent_at)} for r in rows]}


@router.get("/received")
async def received(_: Superadmin, db: Annotated[AsyncSession, Depends(get_db)],
                   type: Optional[Literal["ip", "domain", "url", "sha256"]] = None,
                   state: Optional[Literal["active", "withdrawn"]] = None,
                   q: str = Query("", max_length=512),
                   limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
    """What Central Intel's community sent this installation (the Diterima view)."""
    query = select(CipCommunityIoc)
    if type:
        query = query.where(CipCommunityIoc.ioc_type == type)
    if state:
        query = query.where(CipCommunityIoc.state == state)
    if q.strip():
        term = q.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        query = query.where(CipCommunityIoc.value.ilike(f"%{term}%", escape="\\"))
    total = (await db.execute(select(func.count()).select_from(query.subquery()))).scalar_one()
    rows = (await db.execute(query.order_by(CipCommunityIoc.last_seen.desc().nulls_last(),
                                            CipCommunityIoc.received_at.desc(), CipCommunityIoc.value)
                             .limit(limit).offset(offset))).scalars().all()
    return {"total": total, "items": [
        {"ioc_type": r.ioc_type, "value": r.value, "state": r.state, "score": r.score,
         "org_count": r.org_count, "own": r.own, "category": r.category, "family": r.family,
         "severity": r.severity, "last_seen": _iso(r.last_seen), "expires_at": _iso(r.expires_at),
         "dismissed_reason": r.dismissed_reason} for r in rows]}
