# server-api/app/api/routes/web_protection.py
"""Web Protection (spec B1): agents sync the blocklist here; the dashboard
manages the blocklist, allowlist, policy and block page."""
import json
from datetime import datetime, timezone
from typing import Annotated, Literal, Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from pydantic import Field, field_validator
from sqlalchemy import func, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_agent, get_scoped_group, require_permission
from app.core.llm_gateway import get_setting
from app.core.redis_client import get_redis
from app.models.models import Agent, User, WebAllowRule, WebBlockEntry, WebBlockPolicy
from app.services import central_intel, retro_hunts, web_blocks, web_page
from app.services.audit import audit_log
from worker.web_domains import DomainError, normalize

agent_router = APIRouter(prefix="/api/ingest", tags=["ingest"])


class DeltaRequest(BaseModel):
    since: int = 0
    continuing: bool = False
    rules: int = 0


@agent_router.post("/web-blocklist")
async def agent_web_blocklist(
    body: DeltaRequest,
    agent: Annotated[Agent, Depends(get_agent)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    if not agent.approved:
        raise HTTPException(status_code=403, detail="agent not approved")
    out = await web_blocks.delta(db, agent.group_id or "default", max(body.since, 0), body.continuing,
                                  rules=body.rules)
    group = agent.group_id or "default"
    # opaque "<group>:<seq>" the agent stores once it has every page; equals the heartbeat's when caught up
    version = f"{group}:{out['seq']}" if out["policy"]["enabled"] and not out["more"] else ""
    return {**out, "group": group, "version": version}


router = APIRouter(tags=["web-protection"])
Read = Depends(require_permission("alerts:read"))
Manage = Depends(require_permission("agents:manage"))
SettingsManage = Depends(require_permission("settings:manage"))

# worker/worker/webblock_feeds.py owns these; the worker package cannot be imported here without its DB engine
FEED_STATE_PREFIX = "siem:webblock_feed:"
FEED_SYNC_QUEUE = "siem:webblock_feed:sync"
FEED_KEYS = {"urlhaus": ("abusech_auth_key", "malwarebazaar_api_key"), "phishtank": ("phishtank_app_key",)}


def _target_group(group_filter: Optional[str], requested: Optional[str]) -> str:
    """The group a change applies to: the caller's own, or any group for a superadmin."""
    if group_filter is not None:
        if requested and requested != group_filter:
            raise HTTPException(status_code=404, detail="Group not found")
        return group_filter
    return requested or "default"


_commit = web_blocks.commit_or_conflict
_actor = web_blocks.actor_id


def _visible(group_filter: Optional[str], column):
    return true() if group_filter is None else column.in_((group_filter, web_blocks.FEED_GROUP))


def _block_out(r: WebBlockEntry) -> dict:
    return {"id": str(r.id), "domain": r.domain, "group_id": r.group_id, "source": r.source, "status": r.status,
            "reason": r.reason, "sample_url": r.sample_url, "alert_id": str(r.alert_id) if r.alert_id else None,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "expires_at": r.expires_at.isoformat() if r.expires_at else None}


def _rule_out(r: WebAllowRule) -> dict:
    return {"id": str(r.id), "group_id": r.group_id, "domain": r.domain,
            "include_subdomains": r.include_subdomains, "builtin": r.builtin, "enabled": r.enabled}


def _future(value: Optional[datetime]) -> Optional[datetime]:
    if value is not None and (value if value.tzinfo else value.replace(tzinfo=timezone.utc)) <= datetime.now(timezone.utc):
        raise ValueError("expires_at must be in the future")
    return value


class BlockIn(BaseModel):
    value: str = Field(..., max_length=2048)
    reason: str = Field("", max_length=500)
    expires_at: Optional[datetime] = None
    group_id: Optional[str] = Field(None, max_length=100)

    _check_expiry = field_validator("expires_at")(_future)


class BulkIn(BaseModel):
    action: Literal["block", "unblock"]
    values: list[Annotated[str, Field(max_length=2048)]] = Field(default_factory=list, max_length=500)
    ids: list[UUID] = Field(default_factory=list, max_length=500)
    reason: str = Field("", max_length=500)
    expires_at: Optional[datetime] = None
    group_id: Optional[str] = Field(None, max_length=100)

    _check_expiry = field_validator("expires_at")(_future)


@router.get("/api/web-blocks/agents")
async def list_agent_health(db: AsyncSession = Depends(get_db), _=Read, group: Optional[str] = Depends(get_scoped_group)):
    q = select(Agent).where(Agent.approved.is_(True)).order_by(Agent.hostname)
    if group is not None:
        q = q.where(Agent.group_id == group)
    rows = (await db.execute(q)).scalars().all()
    return {"items": [{"agent_id": str(a.id), "hostname": a.hostname, "group_id": a.group_id,
                       "online": a.status == "online", "health": a.web_block_health,
                       "health_at": a.web_block_health_at.isoformat() if a.web_block_health_at else None}
                      for a in rows]}


@router.get("/api/web-blocks")
async def list_blocks(
    q: str = Query("", max_length=253), source: str = "", status: str = "active",
    limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db), _=Read, group: Optional[str] = Depends(get_scoped_group),
):
    query = select(WebBlockEntry).where(_visible(group, WebBlockEntry.group_id))
    if q.strip():
        query = query.where(WebBlockEntry.domain.ilike(f"%{q.strip().lower()}%"))
    if source:
        query = query.where(WebBlockEntry.source == source)
    if status:
        query = query.where(WebBlockEntry.status == status)
    total = (await db.execute(select(func.count()).select_from(query.subquery()))).scalar_one()
    rows = (await db.execute(query.order_by(WebBlockEntry.updated_at.desc()).offset(offset).limit(limit))).scalars().all()
    info = await central_intel.community_info(db, "domain", [r.domain for r in rows])
    return {"total": total, "items": [{**_block_out(r), "community": info.get(r.domain)} for r in rows]}


async def _block_one(db: AsyncSession, user: User, target: str, value: str, reason: str,
                     expires_at: Optional[datetime]) -> WebBlockEntry:
    row = await web_blocks.block_domain(db, user, target, value, reason, expires_at)
    await audit_log(db, user.id, "web_block.add", "web_block", str(row.id), {"domain": row.domain, "group_id": target})
    await retro_hunts.enqueue_safely(db, "domain", row.domain, target, "web_block", user.id)
    return row


async def _unblock_one(db: AsyncSession, user: User, group: Optional[str], entry_id: UUID,
                       reason: Optional[str] = None, bulk: bool = False) -> dict:
    await web_blocks.lock_seq_writes(db)
    row = await db.get(WebBlockEntry, entry_id)
    if row is None or (group is not None and row.group_id not in (group, web_blocks.FEED_GROUP)):
        raise HTTPException(status_code=404, detail="Block not found")
    # a verdict is installation-wide and goes to Central Intel: superadmin only. A scoped user
    # keeps the old behaviour (a per-group allowlist) with no dismissal and no feedback.
    if row.source == web_blocks.COMMUNITY_SOURCE and group is None:
        if bulk:
            raise HTTPException(status_code=422, detail=central_intel.BULK_COMMUNITY_REFUSED)
        central_intel.require_dismiss_reason(reason)
        # staged in this session: the removal's commit writes it with the verdict
        recorded = await central_intel.dismiss(db, user, "domain", row.domain, reason)
        result = await _remove_entry(db, user, group, row)
        if recorded:
            await audit_log(db, user.id, "central_intel.dismiss", "central_intel", None,
                            {"ioc_type": "domain", "value": row.domain, "reason": reason})
        return result
    return await _remove_entry(db, user, group, row)


async def _remove_entry(db: AsyncSession, user: User, group: Optional[str], row: WebBlockEntry) -> dict:
    if row.group_id == web_blocks.FEED_GROUP and group is not None:
        # a feed entry is shared: allowlist it for this group so the next feed sync cannot re-block it
        exists = (await db.execute(select(WebAllowRule).where(
            WebAllowRule.group_id == group, WebAllowRule.domain == row.domain))).scalar_one_or_none()
        if exists is None:
            db.add(WebAllowRule(group_id=group, domain=row.domain, created_by=await _actor(db, user)))
        elif not exists.enabled:
            exists.enabled = True
        await _commit(db, lambda session: web_blocks.mark_rules_changed(session, group))
        await audit_log(db, user.id, "web_block.allowlist_feed", "web_block", str(row.id), {"domain": row.domain, "group_id": group})
        return {"status": "allowlisted"}
    row.status, row.seq = "removed", web_blocks.next_seq()
    if row.group_id == web_blocks.FEED_GROUP and row.source in FEED_KEYS:
        # a global unblock of a feed entry: allowlist it so the next feed sync stores it suppressed
        rule = (await db.execute(select(WebAllowRule).where(
            WebAllowRule.group_id == web_blocks.FEED_GROUP, WebAllowRule.domain == row.domain))).scalar_one_or_none()
        if rule is None:
            db.add(WebAllowRule(group_id=web_blocks.FEED_GROUP, domain=row.domain, include_subdomains=False,
                                created_by=await _actor(db, user)))
        else:
            rule.enabled = True
        await _commit(db, lambda session: web_blocks.mark_rules_changed(session, web_blocks.FEED_GROUP))
    else:
        await db.commit()
        web_blocks.invalidate()
    await audit_log(db, user.id, "web_block.remove", "web_block", str(row.id), {"domain": row.domain})
    return {"status": "removed"}


@router.post("/api/web-blocks", status_code=201)
async def add_block(body: BlockIn, db: AsyncSession = Depends(get_db), user: User = Manage,
                    group: Optional[str] = Depends(get_scoped_group)):
    target = _target_group(group, body.group_id)
    return _block_out(await _block_one(db, user, target, body.value, body.reason, body.expires_at))


@router.delete("/api/web-blocks/{entry_id}")
async def remove_block(entry_id: UUID, db: AsyncSession = Depends(get_db), user: User = Manage,
                       group: Optional[str] = Depends(get_scoped_group),
                       reason: Optional[str] = Query(None, max_length=32)):
    """A community entry (Central Intel) needs reason=false_positive|not_relevant."""
    return await _unblock_one(db, user, group, entry_id, reason)


@router.post("/api/web-blocks/{entry_id}/approve")
async def approve_block(entry_id: UUID, db: AsyncSession = Depends(get_db), user: User = Manage,
                        group: Optional[str] = Depends(get_scoped_group)):
    """Approve a block the AI proposed from an alert verdict (status pending):
    agents enforce it from their next sync. Rejecting it is DELETE (removed)."""
    row = await db.get(WebBlockEntry, entry_id)
    if row is None or (group is not None and row.group_id != group):
        raise HTTPException(status_code=404, detail="Block not found")
    policy = await db.get(WebBlockPolicy, row.group_id)
    row = await web_blocks.approve_proposed(db, row, default_days=getattr(policy, "alert_block_days", None) or 30)
    await audit_log(db, user.id, "web_block.approve", "web_block", str(row.id),
                    {"domain": row.domain, "group_id": row.group_id, "alert_id": str(row.alert_id) if row.alert_id else None})
    return _block_out(row)


@router.post("/api/web-blocks/bulk")
async def bulk_blocks(body: BulkIn, db: AsyncSession = Depends(get_db), user: User = Manage,
                      group: Optional[str] = Depends(get_scoped_group)):
    """Block up to 500 values or unblock up to 500 ids; each item succeeds or reports its own error."""
    done, errors = 0, []
    if body.action == "block":
        target = _target_group(group, body.group_id)
        for value in body.values:
            try:
                await _block_one(db, user, target, value, body.reason, body.expires_at)
                done += 1
            except HTTPException as exc:
                errors.append({"value": value, "detail": str(exc.detail)})
    else:
        for entry_id in body.ids:
            try:
                await _unblock_one(db, user, group, entry_id, bulk=True)
                done += 1
            except HTTPException as exc:
                errors.append({"value": str(entry_id), "detail": str(exc.detail)})
    return {"done": done, "errors": errors}


class RuleIn(BaseModel):
    domain: str = Field(..., max_length=2048)
    include_subdomains: bool = False
    group_id: Optional[str] = Field(None, max_length=100)


class RulePatch(BaseModel):
    enabled: Optional[bool] = None
    include_subdomains: Optional[bool] = None


@router.get("/api/web-allowlist")
async def list_rules(db: AsyncSession = Depends(get_db), _=Read, group: Optional[str] = Depends(get_scoped_group)):
    rows = (await db.execute(select(WebAllowRule).where(_visible(group, WebAllowRule.group_id))
                             .order_by(WebAllowRule.builtin, WebAllowRule.domain))).scalars().all()
    return {"items": [_rule_out(r) for r in rows]}


@router.post("/api/web-allowlist", status_code=201)
async def add_rule(body: RuleIn, db: AsyncSession = Depends(get_db), user: User = Manage,
                   group: Optional[str] = Depends(get_scoped_group)):
    target = _target_group(group, body.group_id)
    try:
        domain = normalize(body.domain)
    except DomainError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    await web_blocks.lock_seq_writes(db)
    row = (await db.execute(select(WebAllowRule).where(
        WebAllowRule.group_id == target, WebAllowRule.domain == domain))).scalar_one_or_none()
    if row is None:
        row = WebAllowRule(group_id=target, domain=domain, created_by=await _actor(db, user))
        db.add(row)
    row.include_subdomains, row.enabled = body.include_subdomains, True
    await _commit(db, lambda session: web_blocks.mark_rules_changed(session, target))
    await db.refresh(row)
    await audit_log(db, user.id, "web_allowlist.add", "web_allowlist", str(row.id), {"domain": domain, "group_id": target})
    return _rule_out(row)


async def _own_rule(db, rule_id: UUID, group: Optional[str]) -> WebAllowRule:
    row = await db.get(WebAllowRule, rule_id)
    if row is None or (group is not None and row.group_id not in (group, web_blocks.FEED_GROUP)):
        raise HTTPException(status_code=404, detail="Rule not found")
    if group is not None and row.group_id == web_blocks.FEED_GROUP:
        raise HTTPException(status_code=403, detail="Only a superadmin can change rules for every group")
    return row


@router.patch("/api/web-allowlist/{rule_id}")
async def update_rule(rule_id: UUID, body: RulePatch, db: AsyncSession = Depends(get_db), user: User = Manage,
                      group: Optional[str] = Depends(get_scoped_group)):
    await web_blocks.lock_seq_writes(db)
    row = await _own_rule(db, rule_id, group)
    if body.enabled is not None:
        row.enabled = body.enabled
    if body.include_subdomains is not None:
        row.include_subdomains = body.include_subdomains
    await web_blocks.mark_rules_changed(db, row.group_id)
    await db.commit()
    await audit_log(db, user.id, "web_allowlist.update", "web_allowlist", str(row.id), body.model_dump(exclude_none=True))
    return _rule_out(row)


@router.delete("/api/web-allowlist/{rule_id}")
async def delete_rule(rule_id: UUID, db: AsyncSession = Depends(get_db), user: User = Manage,
                      group: Optional[str] = Depends(get_scoped_group)):
    await web_blocks.lock_seq_writes(db)
    row = await _own_rule(db, rule_id, group)
    if row.builtin:
        raise HTTPException(status_code=409, detail="Built-in rules can be disabled, not deleted")
    await db.delete(row)
    await web_blocks.mark_rules_changed(db, row.group_id)
    await db.commit()
    await audit_log(db, user.id, "web_allowlist.delete", "web_allowlist", str(rule_id), {"domain": row.domain})
    return {"status": "deleted"}


class PolicyIn(BaseModel):
    enabled: bool
    feed_enabled: bool = False
    alert_enabled: bool = False
    alert_block_days: int = Field(30, ge=1, le=365)
    max_entries: int = Field(50000, ge=100, le=200000)
    page_html: Optional[str] = None
    contact: str = Field("", max_length=255)


class PreviewIn(BaseModel):
    page_html: Optional[str] = None


def _policy_group(group_filter: Optional[str], group_id: str) -> str:
    if len(group_id) > 100:
        raise HTTPException(status_code=422, detail="Group id is too long")
    if group_filter is not None and group_id != group_filter:
        raise HTTPException(status_code=404, detail="Group not found")
    return group_id


@router.get("/api/web-block-policies/{group_id}")
async def get_policy(group_id: str, db: AsyncSession = Depends(get_db), _=Read,
                     group: Optional[str] = Depends(get_scoped_group)):
    target = _policy_group(group, group_id)
    policy = await web_blocks.policy_for(db, target)
    return {"group_id": target, **{k: v for k, v in policy.items() if k != "seq"}}


@router.put("/api/web-block-policies/{group_id}")
async def put_policy(group_id: str, body: PolicyIn, db: AsyncSession = Depends(get_db), user: User = Manage,
                     group: Optional[str] = Depends(get_scoped_group)):
    target = _policy_group(group, group_id)
    try:
        page = web_page.sanitize(body.page_html) if body.page_html is not None else None
    except web_page.PageError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    await web_blocks.lock_seq_writes(db)
    row = await db.get(WebBlockPolicy, target) or WebBlockPolicy(group_id=target)
    for key in ("enabled", "feed_enabled", "alert_enabled", "alert_block_days", "max_entries", "contact"):
        setattr(row, key, getattr(body, key))
    row.page_html, row.seq = page, web_blocks.next_seq()
    db.add(row)
    await _commit(db)
    await db.refresh(row)  # seq was a SQL expression; policy_for reads it below
    web_blocks.invalidate()
    await audit_log(db, user.id, "web_block_policy.update", "web_block_policy", target,
                    body.model_dump(exclude={"page_html"}) | {"custom_page": page is not None})
    policy = await web_blocks.policy_for(db, target)
    return {"group_id": target, **{k: v for k, v in policy.items() if k != "seq"}}


@router.post("/api/web-block-policies/{group_id}/preview")
async def preview_page(group_id: str, body: PreviewIn, db: AsyncSession = Depends(get_db), _=Read,
                       group: Optional[str] = Depends(get_scoped_group)):
    target = _policy_group(group, group_id)
    policy = await web_blocks.policy_for(db, target)
    try:
        page = web_page.sanitize(body.page_html) if body.page_html is not None else policy["page_html"]
    except web_page.PageError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    values = {**web_page.SAMPLE, "contact": policy["contact"] or web_page.SAMPLE["contact"]}
    return {"html": web_page.document(page, values)}


@router.get("/api/web-blocks/feeds")
async def feed_status(db: AsyncSession = Depends(get_db), redis=Depends(get_redis), _=Read):
    """Per-feed sync state the worker keeps in Redis. Feeds are global (group '*'), so this is not group scoped."""
    feeds = []
    for name, keys in FEED_KEYS.items():
        try:
            state = json.loads(await redis.get(FEED_STATE_PREFIX + name) or "{}")
        except ValueError:
            state = {}
        if not isinstance(state, dict):
            state = {}
        present = any([(await get_setting(db, k)).strip() for k in keys])
        feeds.append({"name": name, "enabled_key_present": present, "status": state.get("status") or "never_run",
                      "last_success": state.get("last_success"), "last_attempt": state.get("last_attempt"),
                      "entries": state.get("entries"), "suppressed": state.get("suppressed"),
                      "removed": state.get("removed"), "error": state.get("error") or ""})
    return {"feeds": feeds}


@router.post("/api/web-blocks/feeds/{name}/sync")
async def sync_feed(name: str, db: AsyncSession = Depends(get_db), redis=Depends(get_redis),
                    user: User = SettingsManage):
    if name not in FEED_KEYS:
        raise HTTPException(status_code=404, detail="Unknown feed")
    await redis.rpush(FEED_SYNC_QUEUE, name)
    await audit_log(db, user.id, "web_block_feed.sync", "web_block_feed", name, {})
    return {"status": "queued"}
