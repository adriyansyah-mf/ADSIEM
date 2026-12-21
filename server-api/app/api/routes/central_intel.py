"""Central Intel (CIP) connection: consent preview, enroll, disconnect, sync now.
Superadmin only. The private key never leaves the database."""
from __future__ import annotations

from typing import Annotated, Literal, Optional

import httpx
import structlog
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_current_user
from app.core.redis_client import get_redis
from app.models.models import CipConnection, User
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
