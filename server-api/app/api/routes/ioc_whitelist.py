"""Trusted IoCs (worker/ioc_whitelist.py): an entry here is never blocked
automatically (mode protect) and, in mode silence, raises no alert either."""
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import or_, select, true
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_scoped_group, require_permission
from app.models.models import IocWhitelist, User
from app.services.audit import audit_log
from worker.ioc_whitelist import ALL_GROUPS, WhitelistError, normalize_entry

router = APIRouter(prefix="/api/ioc-whitelist", tags=["ioc-whitelist"])
Manage = Depends(require_permission("alerts:manage"))


class WhitelistCreate(BaseModel):
    ioc_type: Literal["ip", "cidr", "domain", "sha256"]
    value: str = Field(..., max_length=255)
    mode: Literal["protect", "silence"] = "protect"
    reason: str = Field("", max_length=500)
    group_id: Optional[str] = Field(None, max_length=100)
    expires_in_days: Optional[int] = Field(None, ge=1, le=3650)


class WhitelistPatch(BaseModel):
    mode: Optional[Literal["protect", "silence"]] = None
    reason: Optional[str] = Field(None, max_length=500)
    is_active: Optional[bool] = None
    # an exact time, or clear_expiry to make it permanent
    expires_at: Optional[datetime] = None
    clear_expiry: bool = False


class WhitelistOut(BaseModel):
    id: UUID
    ioc_type: str
    value: str
    mode: str
    reason: str
    group_id: str
    is_active: bool
    created_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    hit_count: int = 0
    last_hit_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


def _target_group(group_filter: Optional[str], requested: Optional[str], user: User) -> str:
    """The caller's own group; "*" (every group) or another group only for a superadmin."""
    if group_filter is not None:  # scoped caller
        if requested and requested != group_filter:
            raise HTTPException(status_code=403 if requested == ALL_GROUPS else 404,
                                detail="Only a superadmin can whitelist for every group"
                                if requested == ALL_GROUPS else "Group not found")
        return group_filter
    return requested or user.group_id or "default"


def _future(value: datetime) -> datetime:
    value = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if value <= datetime.now(timezone.utc):
        raise HTTPException(422, "expires_at is in the past")
    return value


@router.get("", response_model=list[WhitelistOut])
async def list_entries(
    db: Annotated[AsyncSession, Depends(get_db)],
    group_filter: Annotated[Optional[str], Depends(get_scoped_group)],
    include_expired: bool = False,
    _=Depends(require_permission("alerts:read")),
):
    q = select(IocWhitelist).where(IocWhitelist.is_active == True)  # noqa: E712
    if group_filter is not None:
        q = q.where(IocWhitelist.group_id.in_((group_filter, ALL_GROUPS)))
    if not include_expired:
        q = q.where(or_(IocWhitelist.expires_at.is_(None), IocWhitelist.expires_at > datetime.now(timezone.utc)))
    return (await db.execute(q.order_by(IocWhitelist.created_at.desc()))).scalars().all()


@router.post("", response_model=WhitelistOut, status_code=201)
async def create_entry(
    body: WhitelistCreate,
    db: Annotated[AsyncSession, Depends(get_db)],
    user: Annotated[User, Manage],
    group_filter: Annotated[Optional[str], Depends(get_scoped_group)] = None,
):
    try:
        ioc_type, value = normalize_entry(body.ioc_type, body.value)
    except WhitelistError as exc:
        raise HTTPException(422, str(exc))
    group = _target_group(group_filter, body.group_id, user)
    expires_at = datetime.now(timezone.utc) + timedelta(days=body.expires_in_days) if body.expires_in_days else None
    row = (await db.execute(select(IocWhitelist).where(
        IocWhitelist.group_id == group, IocWhitelist.ioc_type == ioc_type, IocWhitelist.value == value,
    ).limit(1))).scalars().first()
    live = row is not None and row.is_active and (row.expires_at is None or row.expires_at > datetime.now(timezone.utc))
    if live:  # an expired row is not shown, so adding it again revives it
        raise HTTPException(409, f"{value} is already whitelisted for {group}")
    if row is None:
        row = IocWhitelist(ioc_type=ioc_type, value=value, group_id=group, created_by=user.id)
        db.add(row)
    # a removed entry added again comes back with the new settings
    row.mode, row.reason, row.expires_at, row.is_active = body.mode, body.reason.strip(), expires_at, True
    try:
        await db.commit()
    except IntegrityError:  # a double click raced this request
        await db.rollback()
        raise HTTPException(409, f"{value} is already whitelisted for {group}")
    await db.refresh(row)
    await audit_log(db, user.id, "ioc_whitelist.add", "ioc_whitelist", str(row.id),
                    {"type": ioc_type, "value": value, "mode": row.mode, "group_id": group})
    return row


async def _entry(db: AsyncSession, entry_id: UUID, group_filter: Optional[str]) -> IocWhitelist:
    q = select(IocWhitelist).where(IocWhitelist.id == entry_id)
    if group_filter is not None:  # an entry for every group is a superadmin's to change
        q = q.where(IocWhitelist.group_id == group_filter)
    row = (await db.execute(q)).scalar_one_or_none()
    if row is None:
        raise HTTPException(404, "Entry not found")
    return row


@router.patch("/{entry_id}", response_model=WhitelistOut)
async def update_entry(
    entry_id: UUID, body: WhitelistPatch,
    db: Annotated[AsyncSession, Depends(get_db)],
    user: Annotated[User, Manage],
    group_filter: Annotated[Optional[str], Depends(get_scoped_group)] = None,
):
    row = await _entry(db, entry_id, group_filter)
    if body.mode is not None:
        row.mode = body.mode
    if body.reason is not None:
        row.reason = body.reason.strip()
    if body.is_active is not None:
        row.is_active = body.is_active
    if body.clear_expiry:
        row.expires_at = None
    elif body.expires_at is not None:
        row.expires_at = _future(body.expires_at)
    await db.commit()
    await db.refresh(row)
    await audit_log(db, user.id, "ioc_whitelist.update", "ioc_whitelist", str(row.id),
                    {"value": row.value, "mode": row.mode, "is_active": row.is_active})
    return row


@router.delete("/{entry_id}", status_code=204)
async def delete_entry(
    entry_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    user: Annotated[User, Manage],
    group_filter: Annotated[Optional[str], Depends(get_scoped_group)] = None,
):
    row = await _entry(db, entry_id, group_filter)
    row.is_active = False
    await db.commit()
    await audit_log(db, user.id, "ioc_whitelist.remove", "ioc_whitelist", str(row.id), {"value": row.value})
