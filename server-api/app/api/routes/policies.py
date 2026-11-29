# server-api/app/api/routes/policies.py
"""Group protection policies (services/agent_policy.py): the operator API
and the agents' fetch."""
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import distinct, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.deps import get_agent, get_current_user, get_scoped_group, require_permission
from app.models.models import Agent, AgentPolicy, Alert, User
from app.services import agent_policy
from app.services.audit import audit_log

router = APIRouter(prefix="/api/policies", tags=["policies"])
agent_router = APIRouter(prefix="/api/ingest", tags=["ingest"])


def _check_scope(group_id: str, scope: str | None) -> None:
    if scope is not None and group_id != scope:
        raise HTTPException(404, "Group not found")


@router.get("")
async def list_policies(
    db: Annotated[AsyncSession, Depends(get_db)],
    scope: Annotated[str | None, Depends(get_scoped_group)],
    _: Annotated[User, Depends(get_current_user)],
):
    """Every group with agents or a policy: agent count and which policy applies."""
    counts = dict((await db.execute(select(Agent.group_id, func.count()).group_by(Agent.group_id))).all())
    policies = {p.group_id: p for p in (await db.execute(select(AgentPolicy))).scalars().all()}
    groups = sorted(set(counts) | set(policies) | {agent_policy.DEFAULT_GROUP})
    out = []
    for g in groups:
        if scope is not None and g != scope:
            continue
        eff = await agent_policy.effective(db, g)
        p = policies.get(g)
        out.append({"group": g, "agents": counts.get(g, 0), "own_policy": p is not None,
                    "applies": eff["group"], "version": eff["version"],
                    "updated_by": p.updated_by if p else None,
                    "updated_at": p.updated_at.isoformat() if p and p.updated_at else None})
    return out


@router.get("/{group_id}")
async def get_policy(
    group_id: str,
    db: Annotated[AsyncSession, Depends(get_db)],
    scope: Annotated[str | None, Depends(get_scoped_group)],
    _: Annotated[User, Depends(get_current_user)],
):
    _check_scope(group_id, scope)
    eff = await agent_policy.effective(db, group_id)
    staged = eff.get("staged")
    if staged:
        staged = {"ring": staged["ring"], "settings": staged["settings"], "version": staged["version"],
                  "staged_by": staged["by"], "staged_at": staged["at"],
                  "rings": await _ring_counts(db, eff["group"], group_id)}
    return {"group": group_id, "applies": eff["group"], "own_policy": eff["group"] == group_id,
            "settings": eff["settings"], "version": eff["version"], "staged": staged}


async def _ring_counts(db: AsyncSession, source: str, group_id: str) -> dict[str, int]:
    """Approved agents per update ring that a change to `group_id`'s policy
    reaches: the group's own agents, and for the default group (a superadmin's,
    the route checks scope) also every group that has no policy of its own.
    Never another group's agents for a group-scoped caller."""
    if group_id == agent_policy.DEFAULT_GROUP:
        own = select(AgentPolicy.group_id).where(AgentPolicy.group_id != agent_policy.DEFAULT_GROUP)
        where = Agent.group_id.notin_(own)
    else:
        where = Agent.group_id == group_id
    rows = (await db.execute(select(Agent.update_ring, func.count())
                             .where(where, Agent.approved.is_(True))
                             .group_by(Agent.update_ring))).all()
    counts = {"0": 0, "1": 0, "2": 0}
    for ring, n in rows:
        counts[str(2 if ring is None else min(max(int(ring), 0), 2))] += n
    return counts


@router.put("/{group_id}")
async def put_policy(
    group_id: str,
    body: agent_policy.PolicySettings,
    db: Annotated[AsyncSession, Depends(get_db)],
    scope: Annotated[str | None, Depends(get_scoped_group)],
    user: Annotated[User, Depends(require_permission("agents:manage"))],
):
    _check_scope(group_id, scope)
    if not group_id.strip() or len(group_id) > 100:
        raise HTTPException(422, "group id: 1 to 100 characters")
    settings = body.model_dump()
    row = await db.get(AgentPolicy, group_id)
    who = getattr(user, "email", None) or user.username
    if row is None:
        row = AgentPolicy(group_id=group_id, settings=settings, revision=1, updated_by=who)
        db.add(row)
    else:
        row.settings, row.revision, row.updated_by = settings, row.revision + 1, who
    await db.commit()
    agent_policy.invalidate()
    await audit_log(db, user.id, "agent_policy_updated", "agent_policy", group_id,
                    {"version": agent_policy.version_of(settings), "exclusions": len(settings["exclusions"])})
    return await get_policy(group_id, db, scope, user)


@router.delete("/{group_id}", status_code=204)
async def delete_policy(
    group_id: str,
    db: Annotated[AsyncSession, Depends(get_db)],
    scope: Annotated[str | None, Depends(get_scoped_group)],
    user: Annotated[User, Depends(require_permission("agents:manage"))],
):
    """The group goes back to the default group's policy."""
    _check_scope(group_id, scope)
    row = await db.get(AgentPolicy, group_id)
    if row is None:
        raise HTTPException(404, "No policy for this group")
    await db.delete(row)
    await db.commit()
    agent_policy.invalidate()
    await audit_log(db, user.id, "agent_policy_deleted", "agent_policy", group_id, {})


@agent_router.post("/policy")
async def agent_policy_fetch(
    agent: Annotated[Agent, Depends(get_agent)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    if not agent.approved:
        raise HTTPException(status_code=403, detail="agent not approved")
    eff = agent_policy.agent_effective(await agent_policy.effective(db, agent.group_id), getattr(agent, "update_ring", None))
    return agent_policy.for_agent(eff)


# ─── Staged rollout and simulation ───────────────────────────────

Manage = Depends(require_permission("agents:manage"))
RING_LABEL = {0: "ring 0 (canary)", 1: "rings 0-1 (early)"}


class StageIn(BaseModel):
    settings: agent_policy.PolicySettings
    ring: Literal[0, 1] = 0


async def _own_row(db: AsyncSession, group_id: str, who: str) -> AgentPolicy:
    """The group's policy row; staging a group that inherits creates one with
    the inherited settings, so the rest of the group keeps what it runs."""
    row = await db.get(AgentPolicy, group_id)
    if row is None:
        current = (await agent_policy.effective(db, group_id))["settings"]
        row = AgentPolicy(group_id=group_id, settings=current, revision=1, updated_by=who)
        db.add(row)
    return row


@router.put("/{group_id}/staged")
async def stage_policy(group_id: str, body: StageIn, db: Annotated[AsyncSession, Depends(get_db)],
                       scope: Annotated[str | None, Depends(get_scoped_group)], user: User = Manage):
    """Give a changed policy to the agents in update ring 0 (or 0 and 1) first.
    Alert exclusions in it apply to alerts only once it is promoted."""
    _check_scope(group_id, scope)
    who = getattr(user, "email", None) or user.username
    row = await _own_row(db, group_id, who)
    settings = body.settings.model_dump()
    if agent_policy.version_of(settings) == agent_policy.version_of(
            agent_policy.PolicySettings.model_validate(row.settings or {}).model_dump()):
        raise HTTPException(409, "The staged policy is the same as the current one")
    row.staged_settings, row.staged_ring, row.staged_by = settings, body.ring, who
    row.staged_at = datetime.now(timezone.utc)
    await db.commit()
    agent_policy.invalidate()
    await audit_log(db, user.id, "agent_policy_staged", "agent_policy", group_id,
                    {"ring": body.ring, "version": agent_policy.version_of(settings)})
    return await get_policy(group_id, db, scope, user)


async def _staged_row(db: AsyncSession, group_id: str) -> AgentPolicy:
    row = await db.get(AgentPolicy, group_id)
    if row is None or row.staged_settings is None:
        raise HTTPException(404, "No staged change for this group")
    return row


@router.post("/{group_id}/staged/advance")
async def advance_stage(group_id: str, db: Annotated[AsyncSession, Depends(get_db)],
                        scope: Annotated[str | None, Depends(get_scoped_group)], user: User = Manage):
    """Widen the stage by one ring; past ring 1 the change is promoted."""
    _check_scope(group_id, scope)
    row = await _staged_row(db, group_id)
    if row.staged_ring >= 1:
        return await promote_stage(group_id, db, scope, user)
    row.staged_ring += 1
    await db.commit()
    agent_policy.invalidate()
    await audit_log(db, user.id, "agent_policy_stage_advanced", "agent_policy", group_id, {"ring": row.staged_ring})
    return await get_policy(group_id, db, scope, user)


@router.post("/{group_id}/staged/promote")
async def promote_stage(group_id: str, db: Annotated[AsyncSession, Depends(get_db)],
                        scope: Annotated[str | None, Depends(get_scoped_group)], user: User = Manage):
    """Make the staged change the policy of every agent in the group."""
    _check_scope(group_id, scope)
    row = await _staged_row(db, group_id)
    who = getattr(user, "email", None) or user.username
    settings = row.staged_settings
    row.settings, row.revision, row.updated_by = settings, row.revision + 1, who
    row.staged_settings = row.staged_ring = row.staged_by = row.staged_at = None
    await db.commit()
    agent_policy.invalidate()
    await audit_log(db, user.id, "agent_policy_promoted", "agent_policy", group_id,
                    {"version": agent_policy.version_of(settings)})
    return await get_policy(group_id, db, scope, user)


@router.delete("/{group_id}/staged")
async def discard_stage(group_id: str, db: Annotated[AsyncSession, Depends(get_db)],
                        scope: Annotated[str | None, Depends(get_scoped_group)], user: User = Manage):
    """Drop the staged change: the agents that had it go back to the policy."""
    _check_scope(group_id, scope)
    row = await _staged_row(db, group_id)
    row.staged_settings = row.staged_ring = row.staged_by = row.staged_at = None
    await db.commit()
    agent_policy.invalidate()
    await audit_log(db, user.id, "agent_policy_stage_discarded", "agent_policy", group_id, {})
    return await get_policy(group_id, db, scope, user)


SIMULATE_DAYS = 7
SIMULATE_ALERTS = 5000


def _changes(before: dict, after: dict) -> list[dict]:
    """Settings that differ, exclusions apart (those are listed by what they hide)."""
    out = []
    for key in sorted(set(before) | set(after)):
        if key == "exclusions" or before.get(key) == after.get(key):
            continue
        out.append({"setting": key, "from": before.get(key), "to": after.get(key)})
    return out


@router.post("/{group_id}/simulate")
async def simulate_policy(group_id: str, body: agent_policy.PolicySettings,
                          db: Annotated[AsyncSession, Depends(get_db)],
                          scope: Annotated[str | None, Depends(get_scoped_group)],
                          _: Annotated[User, Depends(get_current_user)]):
    """What a changed policy would do before it is saved or staged: the
    settings it changes, the agents per ring that would get it, and the alerts
    of the last 7 days its new alert exclusions would have hidden."""
    from worker.exclusion_match import matches

    _check_scope(group_id, scope)
    eff = await agent_policy.effective(db, group_id)
    before, after = eff["settings"], body.model_dump()
    key = lambda e: (e["kind"], e["value"].lower(), tuple(e["scopes"]))  # noqa: E731
    old_keys = {key(e) for e in before["exclusions"]}
    added = [e for e in after["exclusions"] if key(e) not in old_keys]
    removed_keys = old_keys - {key(e) for e in after["exclusions"]}
    new_alert_rules = [e for e in added if "alerts" in e["scopes"]]
    since = datetime.now(timezone.utc) - timedelta(days=SIMULATE_DAYS)
    hidden, samples, scanned = 0, [], 0
    per_rule = [0] * len(new_alert_rules)
    if new_alert_rules:
        rows = (await db.execute(
            select(Alert.id, Alert.title, Alert.hostname, Alert.created_at, Alert.context)
            .where(Alert.group_id == group_id, Alert.created_at >= since)
            .order_by(Alert.created_at.desc()).limit(SIMULATE_ALERTS))).all()
        scanned = len(rows)
        for alert_id, title, hostname, created_at, context in rows:
            fields = (context or {}).get("matched_fields") or {}
            hit = next((i for i, e in enumerate(new_alert_rules) if matches(e, fields)), None)
            if hit is None:
                continue
            hidden += 1
            per_rule[hit] += 1
            if len(samples) < 10:
                samples.append({"id": str(alert_id), "title": title, "hostname": hostname,
                                "created_at": created_at.isoformat() if created_at else None})
    return {
        "changes": _changes({k: v for k, v in before.items()}, {k: v for k, v in after.items()}),
        "exclusions_added": len(added), "exclusions_removed": len(removed_keys),
        "rings": await _ring_counts(db, eff["group"], group_id),
        "alerts": {"days": SIMULATE_DAYS, "scanned": scanned, "hidden": hidden, "samples": samples,
                   "by_exclusion": [{"kind": e["kind"], "value": e["value"], "hidden": n}
                                    for e, n in zip(new_alert_rules, per_rule)],
                   "truncated": scanned >= SIMULATE_ALERTS},
        "unchanged": not added and not removed_keys and not _changes(before, after),
    }
