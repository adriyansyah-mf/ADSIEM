# server-api/app/api/routes/agents.py
import hashlib
import hmac
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated
from uuid import UUID
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy import or_, select, update
from sqlalchemy.orm import selectinload
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.database import get_db
from app.core.deps import get_current_user, require_permission, get_scoped_group, fetch_scoped, assert_group_access
from app.core.security import generate_agent_token, hash_token
from app.models.models import (Agent, AgentFirewallRule, AgentLogSource, AgentTask,
                            EnrollmentToken, User)
from app.schemas.schemas import (
    AgentOut, AgentTaskOut, AgentUpdate, EnrollRequest, EnrollResponse,
    FirewallRuleIn, FirewallRuleOut, LogSourceIn, LogSourceOut, PaginatedResponse
)
from pydantic import BaseModel, Field
from typing import Literal
from app.services import agent_policy
from app.services.audit import audit_log

router = APIRouter(tags=["agents"])
Perm = require_permission("agents:manage")

PACKAGES_DIR = Path(os.environ.get("PACKAGES_DIR", "/app/packages"))

_MEDIA_TYPES = {
    ".deb": "application/vnd.debian.binary-package",
    ".rpm": "application/x-rpm",
    ".zip": "application/zip",
    ".msi": "application/x-msi",
}
# Names written by agent/packaging/build-{deb,rpm,windows}.sh and build-msi.ps1
_PACKAGE_NAMES = [
    ("deb", re.compile(r"^siem-agent_(?P<version>[^_]+)_(?P<arch>[^_.]+)\.deb$")),
    ("rpm", re.compile(r"^siem-agent-(?P<version>[^-]+)-[^.]+\.(?P<arch>[^.]+)\.rpm$")),
    ("windows", re.compile(r"^siem-agent-windows-(?P<arch>[^-]+)-(?P<version>.+)\.zip$")),
    ("msi", re.compile(r"^siem-agent-(?P<version>\d[\d.]*)-(?P<arch>x64)\.msi$")),  # build-msi.ps1
]


def _parse_package(name: str) -> dict | None:
    for pkg_type, rx in _PACKAGE_NAMES:
        if m := rx.match(name):
            return {"type": pkg_type, "version": m.group("version"), "arch": m.group("arch")}
    return None


def _list_packages() -> list[dict]:
    if not PACKAGES_DIR.exists():
        return []
    pkgs = []
    for f in sorted(PACKAGES_DIR.iterdir()):
        meta = _parse_package(f.name)
        if f.suffix not in _MEDIA_TYPES or meta is None:
            continue
        pkgs.append({"filename": f.name, **meta, "size_bytes": f.stat().st_size})
    return pkgs


@router.get("/api/agents/packages")
async def list_packages(
    current_user: Annotated[User, Depends(get_current_user)],
):
    return _list_packages()


@router.get("/api/agents/packages/{filename}")
async def download_package(
    filename: str,
):
    # Prevent path traversal
    if "/" in filename or "\\" in filename or ".." in filename:
        raise HTTPException(status_code=400, detail="Invalid filename")
    # serve a file the directory lists, never a path built from the request
    path = next((f for f in PACKAGES_DIR.iterdir() if f.name == filename), None) if PACKAGES_DIR.exists() else None
    if path is None or not path.is_file() or path.suffix not in _MEDIA_TYPES or _parse_package(path.name) is None:
        raise HTTPException(status_code=404, detail="Package not found")
    return FileResponse(
        path=str(path),
        media_type=_MEDIA_TYPES[path.suffix],
        filename=filename,
    )

async def _with_config_expected(db: AsyncSession, agent: Agent) -> AgentOut:
    """AgentOut with the agent config version its group's policy expects
    (agent_policy.effective caches it per group)."""
    out = AgentOut.model_validate(agent)
    out.config_expected = agent_policy.agent_effective(
        await agent_policy.effective(db, agent.group_id), getattr(agent, "update_ring", None))["config_version"]
    return out

@router.get("/api/agents", response_model=PaginatedResponse)
async def list_agents(
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    page: int = 1, page_size: int = 25,
    search: str | None = None,
    status: str | None = None,
):
    from sqlalchemy import func, or_
    q = select(Agent).options(selectinload(Agent.log_sources))
    if group_filter:
        q = q.where(Agent.group_id == group_filter)
    if search:
        like = f"%{search}%"
        q = q.where(or_(Agent.name.ilike(like), Agent.hostname.ilike(like)))
    if status:
        q = q.where(Agent.status == status)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar()
    result = await db.execute(q.offset((page - 1) * page_size).limit(page_size))
    agents = result.scalars().all()
    return PaginatedResponse(total=total, page=page, page_size=page_size,
                             items=[await _with_config_expected(db, a) for a in agents])

@router.post("/api/agent/enroll", response_model=EnrollResponse, status_code=201)
async def enroll_agent(
    body: EnrollRequest,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
):
    # Authorization: a per-token row (hashed, expirable, limited or unlimited
    # uses) first; the legacy global token is a fallback only when configured.
    group_id, token_row = await _resolve_enrollment_token(db, body.enrollment_token)
    needs_approval = bool(token_row and token_row.require_approval)

    raw_token = generate_agent_token()
    # Upsert: reuse the existing agent for the same hostname+group so a rebuilt
    # host doesn't leave a duplicate behind...
    result = await db.execute(
        select(Agent).options(selectinload(Agent.log_sources))
        .where(Agent.hostname == body.hostname, Agent.group_id == group_id)
        .order_by(Agent.enrolled_at.desc())
        .limit(1)
    )
    agent = result.scalar_one_or_none()
    now = datetime.now(timezone.utc)
    # ...but never while that agent is still connected: anyone holding a key
    # could otherwise claim a live agent's identity (and its live-response
    # tasks) just by reporting its hostname.
    if agent and agent.last_seen_at and now - agent.last_seen_at < REENROLL_AFTER:
        raise HTTPException(status_code=409, detail=(
            f"An agent named '{body.hostname}' is connected (last seen {int((now - agent.last_seen_at).total_seconds())}s ago). "
            f"Stop it, or remove it in the dashboard, to enroll this host in its place."))

    if token_row is not None:
        await _claim_enrollment_token(db, token_row)

    if agent:
        agent.name = body.name or agent.name
        agent.version = body.version
        agent.status = "online"
        agent.last_seen_at = now
        agent.token_hash = hash_token(raw_token)
        agent.token_issued_at, agent.token_rotate_requested = now, False
        agent.prev_token_hash = agent.prev_token_expires_at = None
        if needs_approval:
            agent.approved = False
        # Log sources are server-driven after enrollment, so without this a
        # re-enrolled agent (e.g. a rebuilt container) keeps its old list and
        # never tails paths added to its config. Add what's new; leave sources
        # an analyst added, disabled or retyped in the dashboard alone.
        known = {s.path for s in agent.log_sources}
        for src in body.log_sources:
            if src.path not in known:
                db.add(AgentLogSource(agent_id=agent.id, path=src.path, log_type=src.log_type,
                                      is_enabled=src.is_enabled))
    else:
        # last_seen_at must be set here: agent_monitor ages agents out by it, and
        # a NULL would leave an agent that never heartbeats "online" forever.
        agent = Agent(
            name=body.name or body.hostname, hostname=body.hostname,
            group_id=group_id, version=body.version,
            token_hash=hash_token(raw_token), token_issued_at=now, status="online",
            last_seen_at=now, approved=not needs_approval,
        )
        db.add(agent)
        await db.flush()
        for src in body.log_sources:
            db.add(AgentLogSource(agent_id=agent.id, path=src.path, log_type=src.log_type, is_enabled=src.is_enabled))

    if token_row is not None:
        token_row.used_by_agent_id = agent.id

    await db.commit()
    background.add_task(audit_log, db, None, "agent_enrolled", "agent", str(agent.id),
                        {"hostname": body.hostname, "pending_approval": needs_approval,
                         "enrollment_token": str(token_row.id) if token_row else "legacy"})
    return EnrollResponse(agent_id=str(agent.id), agent_token=raw_token)


# A host can re-enroll under an existing agent's name once that agent has been
# silent this long (heartbeats come every 30 s).
REENROLL_AFTER = timedelta(minutes=2)


async def _resolve_enrollment_token(db: AsyncSession, presented: str) -> tuple[str, EnrollmentToken | None]:
    """Return (group_id, token_row) for a valid enrollment token, else raise 401.

    Doesn't consume a use; _claim_enrollment_token does, once enrollment goes ahead."""
    presented = (presented or "").strip()
    if not presented:
        raise HTTPException(status_code=401, detail="Invalid enrollment token")

    token_hash = hashlib.sha256(presented.encode()).hexdigest()
    row = (await db.execute(
        select(EnrollmentToken).where(EnrollmentToken.token_hash == token_hash)
    )).scalar_one_or_none()
    if row is not None:
        if not row.is_active:
            raise HTTPException(status_code=401, detail="Enrollment token is no longer active")
        if row.max_uses is not None and (row.use_count or 0) >= row.max_uses:
            raise HTTPException(status_code=401, detail=_spent(row))
        if row.expires_at is not None and row.expires_at <= datetime.now(timezone.utc):
            raise HTTPException(status_code=401, detail="Enrollment token has expired")
        return row.group_id, row

    # Legacy global fallback — only when explicitly set (no insecure default).
    configured = (settings.AGENT_ENROLLMENT_TOKEN or "").strip()
    if configured and configured not in ("bootstrap-token",) and hmac.compare_digest(presented, configured):
        return "default", None

    raise HTTPException(status_code=401, detail="Invalid enrollment token")


def _spent(row: EnrollmentToken) -> str:
    return ("Enrollment token has already been used" if row.max_uses == 1
            else f"Enrollment token has reached its limit of {row.max_uses} agents")


async def _claim_enrollment_token(db: AsyncSession, row: EnrollmentToken) -> None:
    """Count one use, atomically: concurrent enrollments can't exceed max_uses."""
    claimed = (await db.execute(
        update(EnrollmentToken)
        .where(EnrollmentToken.id == row.id,
               or_(EnrollmentToken.max_uses.is_(None), EnrollmentToken.use_count < EnrollmentToken.max_uses))
        .values(use_count=EnrollmentToken.use_count + 1, used_at=datetime.now(timezone.utc))
        .returning(EnrollmentToken.id)
    )).scalar_one_or_none()
    if claimed is None:
        raise HTTPException(status_code=401, detail=_spent(row))


@router.post("/api/agents/{agent_id}/rotate-token")
async def rotate_agent_token(
    agent_id: UUID,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
    revoke_previous: bool = False,
):
    """Rotate this agent's token on its next heartbeat (agents that support
    rotation). revoke_previous=true also ends the grace of the token replaced by
    the last rotation at once, e.g. after it leaked."""
    agent = await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    agent.token_rotate_requested = True
    if revoke_previous:
        agent.prev_token_hash = agent.prev_token_expires_at = None
    await db.commit()
    background.add_task(audit_log, db, current_user.id, "agent_token_rotation_requested", "agent", str(agent_id),
                        {"hostname": agent.hostname, "revoke_previous": revoke_previous})
    return {"status": "rotation_requested", "revoke_previous": revoke_previous}


@router.post("/api/agents/{agent_id}/approve", response_model=AgentOut)
async def approve_agent(
    agent_id: UUID,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    """Let a pending agent (enrolled with a key that requires approval) ship logs and take tasks."""
    agent = await fetch_scoped(
        db, Agent, agent_id, group_filter,
        options=[selectinload(Agent.log_sources)], detail="Agent not found",
    )
    agent.approved = True
    await db.commit()
    await db.refresh(agent)
    background.add_task(audit_log, db, current_user.id, "agent_approved", "agent", str(agent_id),
                        {"hostname": agent.hostname})
    return AgentOut.model_validate(agent)

@router.get("/api/agents/{agent_id}/uninstall-token")
async def get_uninstall_token(
    agent_id: UUID,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    """The token that removing this agent's package needs (agents >= 1.8.0)."""
    from app.services.agent_tamper import uninstall_token, windows_uninstall_command

    agent = await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    token = uninstall_token(agent.id)
    background.add_task(audit_log, db, current_user.id, "agent_uninstall_token_viewed", "agent", str(agent_id),
                        {"hostname": agent.hostname})
    return {
        "token": token,
        "commands": {
            "windows": windows_uninstall_command(token),
            "debian": f"sudo SIEM_UNINSTALL_TOKEN={token} apt remove siem-agent",
            "rhel": f"sudo SIEM_UNINSTALL_TOKEN={token} dnf remove siem-agent",
        },
    }

@router.get("/api/agents/{agent_id}", response_model=AgentOut)
async def get_agent(
    agent_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(get_current_user)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    agent = await fetch_scoped(
        db, Agent, agent_id, group_filter,
        options=[selectinload(Agent.log_sources)], detail="Agent not found",
    )
    return await _with_config_expected(db, agent)

@router.put("/api/agents/{agent_id}", response_model=AgentOut)
async def update_agent(
    agent_id: UUID, body: AgentUpdate,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    agent = await fetch_scoped(
        db, Agent, agent_id, group_filter,
        options=[selectinload(Agent.log_sources)], detail="Agent not found",
    )
    for field, value in body.model_dump(exclude_none=True).items():
        setattr(agent, field, value)
    if body.clear_asset_tier:
        agent.asset_tier = None
    if body.asset_role is not None:
        agent.asset_role = body.asset_role.strip() or None
    await db.commit()
    await db.refresh(agent)
    background.add_task(audit_log, db, current_user.id, "agent_updated", "agent", str(agent_id))
    return AgentOut.model_validate(agent)

@router.delete("/api/agents/{agent_id}", status_code=204)
async def delete_agent(
    agent_id: UUID,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    agent = await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    await db.delete(agent)
    await db.commit()
    background.add_task(audit_log, db, current_user.id, "agent_revoked", "agent", str(agent_id))

# ─── Log Sources ─────────────────────────────────────────────────

@router.get("/api/agents/{agent_id}/log-sources", response_model=list[LogSourceOut])
async def get_log_sources(
    agent_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    _: Annotated[User, Depends(get_current_user)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    result = await db.execute(select(AgentLogSource).where(AgentLogSource.agent_id == agent_id))
    return [LogSourceOut.model_validate(s) for s in result.scalars().all()]

@router.post("/api/agents/{agent_id}/log-sources", response_model=LogSourceOut, status_code=201)
async def add_log_source(
    agent_id: UUID, body: LogSourceIn,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    src = AgentLogSource(agent_id=agent_id, path=body.path, log_type=body.log_type, is_enabled=body.is_enabled)
    db.add(src)
    await db.commit()
    await db.refresh(src)
    background.add_task(audit_log, db, current_user.id, "log_source_added", "agent_log_source", str(src.id), {"path": body.path})
    return LogSourceOut.model_validate(src)

@router.put("/api/agents/{agent_id}/log-sources/{source_id}", response_model=LogSourceOut)
async def update_log_source(
    agent_id: UUID, source_id: UUID, body: LogSourceIn,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    result = await db.execute(
        select(AgentLogSource).where(AgentLogSource.id == source_id, AgentLogSource.agent_id == agent_id)
    )
    src = result.scalar_one_or_none()
    if not src:
        raise HTTPException(status_code=404, detail="Log source not found")
    for field, value in body.model_dump().items():
        setattr(src, field, value)
    await db.commit()
    await db.refresh(src)
    background.add_task(audit_log, db, current_user.id, "log_source_updated", "agent_log_source", str(source_id))
    return LogSourceOut.model_validate(src)

@router.delete("/api/agents/{agent_id}/log-sources/{source_id}", status_code=204)
async def delete_log_source(
    agent_id: UUID, source_id: UUID,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    result = await db.execute(
        select(AgentLogSource).where(AgentLogSource.id == source_id, AgentLogSource.agent_id == agent_id)
    )
    src = result.scalar_one_or_none()
    if not src:
        raise HTTPException(status_code=404, detail="Log source not found")
    await db.delete(src)
    await db.commit()
    background.add_task(audit_log, db, current_user.id, "log_source_deleted", "agent_log_source", str(source_id))

# --- Firewall policy --------------------------------------------

async def _refuse_trusted(db: AsyncSession, agent: Agent, action: str, cidr: str) -> None:
    """422 for a block covering an IoC-whitelisted address: the agent would refuse it anyway."""
    from app.services import ip_blocks
    if action != "block":
        return
    covered = ip_blocks.trusted(cidr, await ip_blocks.trusted_entries(db, agent.group_id or "default"))
    if covered:
        raise HTTPException(422, f"{cidr} is whitelisted ({covered}); remove the whitelist entry first")

def _rule_payload(rule: AgentFirewallRule) -> dict:
    return {
        "id": str(rule.id),
        "action": rule.action,
        "cidr": rule.cidr,
        "proto": rule.proto,
        "port": rule.port,
        "direction": rule.direction,
        "ttl": rule.ttl_seconds,
        "reason": rule.reason,
    }

@router.get("/api/agents/{agent_id}/firewall", response_model=list[FirewallRuleOut])
async def list_firewall_rules(
    agent_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    _: Annotated[User, Depends(get_current_user)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    result = await db.execute(
        select(AgentFirewallRule)
        .where(AgentFirewallRule.agent_id == agent_id)
        .order_by(AgentFirewallRule.created_at.desc())
    )
    return [FirewallRuleOut.model_validate(r) for r in result.scalars().all()]

@router.post("/api/agents/{agent_id}/firewall", response_model=FirewallRuleOut, status_code=201)
async def add_firewall_rule(
    agent_id: UUID, body: FirewallRuleIn,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    agent = await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    await _refuse_trusted(db, agent, body.action, body.cidr)
    rule = AgentFirewallRule(agent_id=agent_id, created_by=current_user.id, **body.model_dump())
    db.add(rule)
    await db.commit()
    await db.refresh(rule)
    background.add_task(audit_log, db, current_user.id, "firewall_rule_added",
                        "agent_firewall_rule", str(rule.id), {"cidr": rule.cidr})
    return FirewallRuleOut.model_validate(rule)

@router.put("/api/agents/{agent_id}/firewall/{rule_id}", response_model=FirewallRuleOut)
async def update_firewall_rule(
    agent_id: UUID, rule_id: UUID, body: FirewallRuleIn,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    agent = await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    result = await db.execute(
        select(AgentFirewallRule).where(
            AgentFirewallRule.id == rule_id, AgentFirewallRule.agent_id == agent_id
        )
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(404, "Firewall rule not found")
    await _refuse_trusted(db, agent, body.action, body.cidr)
    for field, value in body.model_dump().items():
        setattr(rule, field, value)
    await db.commit()
    await db.refresh(rule)
    background.add_task(audit_log, db, current_user.id, "firewall_rule_updated",
                        "agent_firewall_rule", str(rule_id))
    return FirewallRuleOut.model_validate(rule)

@router.delete("/api/agents/{agent_id}/firewall/{rule_id}", status_code=204)
async def delete_firewall_rule(
    agent_id: UUID, rule_id: UUID,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    result = await db.execute(
        select(AgentFirewallRule).where(
            AgentFirewallRule.id == rule_id, AgentFirewallRule.agent_id == agent_id
        )
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(404, "Firewall rule not found")
    await db.delete(rule)
    await db.commit()
    background.add_task(audit_log, db, current_user.id, "firewall_rule_deleted",
                        "agent_firewall_rule", str(rule_id))

# --- Blocked IPs (what the host reports it blocks) ----------------------------

class BlockedIpRef(BaseModel):
    """One entry of the agent's firewall_blocks report to remove."""
    id: str = Field(..., min_length=1, max_length=200)
    cidr: str = Field(..., min_length=1, max_length=64)
    origin: Literal["server", "task", "local"]


class UnblockRequest(BaseModel):
    items: list[BlockedIpRef] = Field(..., min_length=1, max_length=200)


@router.get("/api/agents/{agent_id}/blocked-ips")
async def list_blocked_ips(
    agent_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    _: Annotated[User, Depends(get_current_user)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    """The agent's last firewall_blocks report, plus the unblocks still on their way."""
    agent = await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    pending = (await db.execute(
        select(AgentTask.params).where(AgentTask.agent_id == agent_id, AgentTask.task_type == "unblock_ip",
                                       AgentTask.status.in_(("pending", "dispatched")))
    )).scalars().all()
    return {
        "report": agent.firewall_blocks,
        "reported_at": agent.firewall_blocks_at.isoformat() if agent.firewall_blocks_at else None,
        "agent_status": agent.status,
        "agent_version": agent.version,
        "pending_unblocks": sorted({p.get("rule_id") or p.get("cidr") for p in pending if isinstance(p, dict)} - {None}),
    }


@router.post("/api/agents/{agent_id}/blocked-ips/unblock")
async def unblock_ips(
    agent_id: UUID, body: UnblockRequest,
    background: BackgroundTasks,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    """Lift blocks the agent reported. A server rule is deleted (the agent drops
    it on its next heartbeat, as it would after a delete on this page); a
    block_ip task's or local detection's block gets an unblock_ip task."""
    await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    rules_removed, tasks = 0, []
    for item in body.items:
        if item.origin == "server":
            try:
                rule_id = UUID(item.id)
            except ValueError:
                raise HTTPException(422, f"invalid server rule id {item.id!r}")
            rule = (await db.execute(select(AgentFirewallRule).where(
                AgentFirewallRule.id == rule_id, AgentFirewallRule.agent_id == agent_id))).scalar_one_or_none()
            if rule is not None:
                await db.delete(rule)
                rules_removed += 1
            continue
        task = AgentTask(agent_id=agent_id, task_type="unblock_ip", created_by=current_user.id,
                         params={"rule_id": item.id, "cidr": item.cidr, "reason": "unblocked from the dashboard"})
        db.add(task)
        tasks.append(task)
    await db.commit()
    background.add_task(audit_log, db, current_user.id, "agent_ip_unblocked", "agent", str(agent_id),
                        {"items": [{"cidr": i.cidr, "origin": i.origin} for i in body.items]})
    return {"server_rules_removed": rules_removed, "tasks": [str(t.id) for t in tasks]}


class FileScanRequest(BaseModel):
    """quick: the folders malware is dropped in; full: every local disk;
    custom: paths (agent/internal/fullscan)."""
    kind: Literal["quick", "full", "custom"] = "quick"
    paths: list[str] = Field(default_factory=list, max_length=20)


@router.post("/api/agents/{agent_id}/file-scan", response_model=AgentTaskOut, status_code=201)
async def file_scan(
    agent_id: UUID,
    body: FileScanRequest,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    """Scan the agent's disk now with its file engines (task file_scan); the
    detections arrive as alerts, the summary as the task result and a
    file_scan log line."""
    await fetch_scoped(db, Agent, agent_id, group_filter, detail="Agent not found")
    paths = [p.strip() for p in body.paths if p.strip()]
    if body.kind == "custom" and not paths:
        raise HTTPException(400, "custom scans need at least one path")
    task = AgentTask(agent_id=agent_id, task_type="file_scan",
                     params={"kind": body.kind, "paths": paths if body.kind == "custom" else []},
                     created_by=current_user.id)
    db.add(task)
    await db.commit()
    await db.refresh(task)
    return task


@router.post("/api/agents/{agent_id}/isolate", response_model=AgentOut)
async def isolate_agent(
    agent_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    # AgentOut includes log_sources: load them here, a lazy load during async
    # serialization fails after the commit and turns a done isolation into a 500
    agent = await fetch_scoped(db, Agent, agent_id, group_filter,
                               options=[selectinload(Agent.log_sources)], detail="Agent not found")
    if agent.status != "online":
        raise HTTPException(400, "Agent is not online")
    agent.is_isolated = True
    task = AgentTask(agent_id=agent_id, task_type="isolate_host", params={}, created_by=current_user.id)
    db.add(task)
    await db.commit()
    await db.refresh(agent)
    return agent

@router.delete("/api/agents/{agent_id}/isolate", response_model=AgentOut)
async def unisolate_agent(
    agent_id: UUID,
    db: Annotated[AsyncSession, Depends(get_db)],
    current_user: Annotated[User, Depends(Perm)],
    group_filter: Annotated[str | None, Depends(get_scoped_group)],
):
    agent = await fetch_scoped(db, Agent, agent_id, group_filter,
                               options=[selectinload(Agent.log_sources)], detail="Agent not found")
    agent.is_isolated = False
    task = AgentTask(agent_id=agent_id, task_type="unisolate_host", params={}, created_by=current_user.id)
    db.add(task)
    await db.commit()
    await db.refresh(agent)
    return agent

