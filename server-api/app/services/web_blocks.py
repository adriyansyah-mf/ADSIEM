# server-api/app/services/web_blocks.py
"""Web Protection lists (spec B1): per-group blocklist, allowlist and policy,
and the agent delta sync. Entries and policies take the next web_block_seq on
every change; allowlist changes bump the platform setting web_block_rules_seq:<group>
("*" for a global rule), which forces that group's agents to resync (the
allowlist filters the whole set)."""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import and_, func, or_, select, text, update
from sqlalchemy.exc import IntegrityError

from app.models.models import (
    Agent, PlatformSetting, User, WebAllowRule, WebBlockEntry, WebBlockPolicy, _web_block_seq,
)
from app.services.web_page import DEFAULT_PAGE_HTML
from worker.web_domains import BUILTIN_ALLOWLIST, WEB_BLOCK_SEQ_LOCK, DomainError, allow_match, normalize

FEED_GROUP = "*"
COMMUNITY_SOURCE = "community"  # Central Intel (worker/cip_community.py)
RULES_SEQ_KEY = "web_block_rules_seq"
POLICY_DEFAULTS = {"enabled": False, "feed_enabled": False, "alert_enabled": False, "alert_block_days": 30,
                   "max_entries": 50000, "page_html": None, "contact": ""}
SYNC_PAGE = 5000
CACHE_SECONDS = 30.0
# lower wins; feeds and soar rank 2, community data from Central Intel last
_SOURCE_RANK = {"manual": 0, "alert": 1, COMMUNITY_SOURCE: 3}

_version_cache: dict[str, tuple[float, str]] = {}


def invalidate() -> None:
    _version_cache.clear()


async def lock_seq_writes(db) -> None:
    """Serialize seq-assigning transactions until commit, so seqs commit in order
    (an agent that synced past seq N must never miss a row that commits later).
    Call first in every transaction that uses next_seq() or mark_rules_changed."""
    await db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": WEB_BLOCK_SEQ_LOCK})


def next_seq():
    return _web_block_seq.next_value()


async def policy_for(db, group_id: str) -> dict:
    row = await db.get(WebBlockPolicy, group_id) or await db.get(WebBlockPolicy, "default")
    out = dict(POLICY_DEFAULTS)
    if row is not None:
        out.update({key: getattr(row, key) for key in POLICY_DEFAULTS})
    out["seq"] = int(row.seq) if row is not None else 0
    out["custom_page"] = out["page_html"] is not None
    if out["page_html"] is None:
        out["page_html"] = DEFAULT_PAGE_HTML
    return out


async def allow_rules(db, group_id: str) -> list[tuple[str, bool]]:
    rows = (await db.execute(select(WebAllowRule.domain, WebAllowRule.include_subdomains).where(
        WebAllowRule.enabled.is_(True), WebAllowRule.group_id.in_((group_id, FEED_GROUP))))).all()
    return [(domain, include) for domain, include in rows]


async def commit_or_conflict(db, before_commit=None) -> None:
    """Commit; a concurrent upsert of the same unique key loses with 409, never 500.

    `before_commit` runs inside the guard after the pending inserts are flushed (a query would autoflush them)."""
    try:
        await db.flush()
        if before_commit is not None:
            await before_commit(db)
        await db.commit()
    except IntegrityError:
        await db.rollback()
        raise HTTPException(status_code=409, detail="This item was changed at the same time; try again")


async def actor_id(db, user) -> UUID | None:
    """created_by is a foreign key to users; tolerate a caller without a users row (the audit log still names them)."""
    return user.id if await db.get(User, user.id) is not None else None


async def block_domain(db, user, group: str, value: str, reason: str, expires_at: datetime | None) -> WebBlockEntry:
    """Block one domain for `group` as a manual entry (dashboard and approved chat actions).
    Commits. Raises HTTPException: 422 not a domain, 409 allowlisted or a concurrent change.
    The caller audits (web_block.add)."""
    await lock_seq_writes(db)
    try:
        domain = normalize(value)
    except DomainError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    rule = allow_match(domain, await allow_rules(db, group))
    if rule:
        raise HTTPException(status_code=409, detail=f"{domain} is allowlisted ({rule})")
    row = (await db.execute(select(WebBlockEntry).where(
        WebBlockEntry.group_id == group, WebBlockEntry.domain == domain, WebBlockEntry.source == "manual"))).scalar_one_or_none()
    if row is None:
        row = WebBlockEntry(domain=domain, group_id=group, source="manual", created_by=await actor_id(db, user))
        db.add(row)
    row.status, row.reason, row.expires_at, row.seq = "active", reason.strip(), expires_at, next_seq()
    await commit_or_conflict(db)
    await db.refresh(row)
    invalidate()
    return row


async def approve_proposed(db, row: WebBlockEntry, default_days: int = 30) -> WebBlockEntry:
    """A block the AI proposed (status pending, worker/webblock_auto.py) becomes
    active, so agents receive it on their next sync. Commits. 409 when it is not
    pending or the domain was allowlisted since. A proposal whose expiry passed
    while it waited gets `default_days` from now."""
    await lock_seq_writes(db)
    await db.refresh(row)
    if row.status != "pending":
        raise HTTPException(status_code=409, detail=f"Only a pending block can be approved; this one is {row.status}")
    rule = allow_match(row.domain, await allow_rules(db, row.group_id))
    if rule:
        raise HTTPException(status_code=409, detail=f"{row.domain} is allowlisted ({rule})")
    now = datetime.now(timezone.utc)
    expires = row.expires_at
    if expires is not None and (expires if expires.tzinfo else expires.replace(tzinfo=timezone.utc)) <= now:
        expires = now + timedelta(days=default_days)
    row.status, row.expires_at, row.seq = "active", expires, next_seq()
    await commit_or_conflict(db)
    await db.refresh(row)
    invalidate()
    return row


async def mark_rules_changed(db, group_id: str) -> None:
    """Call in the same transaction as an allowlist change of `group_id` ("*" =
    a global rule); the caller commits. Only that group's agents resync."""
    seq = (await db.execute(select(next_seq()))).scalar_one()
    await db.merge(PlatformSetting(key=f"{RULES_SEQ_KEY}:{group_id}", value=str(seq), is_secret=False,
                                   description="Web Protection allowlist change marker"))
    invalidate()


async def _rules_seq(db, group_id: str) -> int:
    values = (await db.execute(select(PlatformSetting.value).where(
        PlatformSetting.key.in_((f"{RULES_SEQ_KEY}:{group_id}", f"{RULES_SEQ_KEY}:{FEED_GROUP}"))))).scalars().all()
    best = 0
    for value in values:
        try:
            best = max(best, int(value or 0))
        except ValueError:
            pass
    return best


async def seed_builtin_allowlist(db) -> None:
    await lock_seq_writes(db)
    inserted = 0
    for domain, include in BUILTIN_ALLOWLIST:
        result = await db.execute(text(
            "INSERT INTO web_allowlist (id, group_id, domain, include_subdomains, builtin, enabled, created_at) "
            "VALUES (gen_random_uuid(), :g, :d, :inc, true, true, now()) "
            "ON CONFLICT (group_id, domain) DO NOTHING"), {"g": FEED_GROUP, "d": domain, "inc": include})
        inserted += result.rowcount or 0
    if inserted:
        await mark_rules_changed(db, FEED_GROUP)
    await db.commit()


async def expire(db) -> int:
    due = (await db.execute(select(func.count()).select_from(WebBlockEntry).where(
        WebBlockEntry.status == "active", WebBlockEntry.expires_at.is_not(None),
        WebBlockEntry.expires_at <= func.now()))).scalar_one()
    if not due:
        return 0
    await lock_seq_writes(db)
    result = await db.execute(update(WebBlockEntry).where(
        WebBlockEntry.status == "active", WebBlockEntry.expires_at.is_not(None), WebBlockEntry.expires_at <= func.now(),
    ).values(status="removed", seq=next_seq(), updated_at=func.now()))
    await db.commit()  # also releases the lock when a concurrent expire won the rows
    if result.rowcount:
        invalidate()
    return result.rowcount or 0


def _scope(group_id: str, policy: dict):
    """The entries a group's agents get: its own, the "*" community rows (spec B15:
    the group policy decides, not feed_enabled) and, with feed_enabled, every "*" row."""
    star = WebBlockEntry.group_id == FEED_GROUP
    if not policy["feed_enabled"]:
        star = and_(star, WebBlockEntry.source == COMMUNITY_SOURCE)
    return or_(WebBlockEntry.group_id == group_id, star)


async def _top_seq(db, group_id: str, policy: dict) -> int:
    entries = (await db.execute(select(func.coalesce(func.max(WebBlockEntry.seq), 0)).where(
        _scope(group_id, policy)))).scalar_one()
    return max(int(entries), await _rules_seq(db, group_id), policy["seq"])


async def agent_version(db, agent: Agent) -> str:
    """For the heartbeat: "" when off, else "<group>:<seq>", with "+" appended when an entry is due to expire (cached briefly)."""
    if not agent.approved:
        return ""
    group = agent.group_id or "default"
    hit = _version_cache.get(group)
    if hit and time.monotonic() - hit[0] < CACHE_SECONDS:
        return hit[1]
    policy = await policy_for(db, group)
    version = ""
    if policy["enabled"]:
        # Read-only here (the heartbeat's session must not commit): a due expiry
        # changes the version so the agent syncs, and the sync endpoint expires it.
        due = (await db.execute(select(func.count()).select_from(WebBlockEntry).where(
            _scope(group, policy), WebBlockEntry.status == "active",
            WebBlockEntry.expires_at.is_not(None), WebBlockEntry.expires_at <= func.now()))).scalar_one()
        version = f"{group}:{await _top_seq(db, group, policy)}" + ("+" if due else "")
    _version_cache[group] = (time.monotonic(), version)
    return version


def _policy_out(policy: dict) -> dict:
    return {key: policy[key] for key in ("enabled", "page_html", "contact", "max_entries")}


async def _active(db, scope, domains: list[str] | None) -> dict[str, WebBlockEntry]:
    """Per domain, the active unexpired entry in `scope` (_scope) to report: manual over
    alert over feeds over community, newest first."""
    query = select(WebBlockEntry).where(
        scope, WebBlockEntry.status == "active",
        or_(WebBlockEntry.expires_at.is_(None), WebBlockEntry.expires_at > func.now()))
    if domains is not None:
        query = query.where(WebBlockEntry.domain.in_(domains))
    best: dict[str, WebBlockEntry] = {}
    for row in (await db.execute(query)).scalars().all():
        current = best.get(row.domain)
        key = (_SOURCE_RANK.get(row.source, 2), -row.created_at.timestamp())
        if current is None or key < (_SOURCE_RANK.get(current.source, 2), -current.created_at.timestamp()):
            best[row.domain] = row
    return best


async def delta(db, group_id: str, since: int, continuing: bool = False, limit: int = SYNC_PAGE,
                rules: int = 0) -> dict:
    """Changes above `since` for one group. reset: the agent drops its set first
    (first sync, allowlist/policy change, or a seq it cannot have); changes are
    then the active set. With more, the agent continues from seq with continuing=true."""
    await expire(db)
    # Wait for in-flight seq writers: rows below the top seq we report must all be visible.
    await db.execute(text("SELECT pg_advisory_xact_lock_shared(:k)"), {"k": WEB_BLOCK_SEQ_LOCK})
    policy = await policy_for(db, group_id)
    if not policy["enabled"]:
        return {"policy": _policy_out(policy), "seq": 0, "reset": True, "more": False, "rules": 0,
                "changes": []}
    scope = _scope(group_id, policy)
    top = await _top_seq(db, group_id, policy)
    marker = max(await _rules_seq(db, group_id), policy["seq"])
    if continuing:
        # a rule/policy change between pages invalidates what was already delivered
        reset = rules != marker
    else:
        reset = since <= 0 or since > top or marker > since
    if reset:
        since = 0
    rows = (await db.execute(select(WebBlockEntry.domain, WebBlockEntry.seq).where(
        scope, WebBlockEntry.seq > since).order_by(WebBlockEntry.seq).limit(limit))).all()
    more = len(rows) == limit
    domains = list(dict.fromkeys(domain for domain, _ in rows))
    active = await _active(db, scope, domains)
    rules = await allow_rules(db, group_id)
    changes = []
    for domain in domains:
        entry = active.get(domain)
        if entry is not None and allow_match(domain, rules) is None:
            changes.append({"domain": domain, "action": "block", "source": entry.source, "reason": entry.reason})
        elif not reset:
            changes.append({"domain": domain, "action": "remove"})
    return {"policy": _policy_out(policy), "seq": rows[-1].seq if more else top, "reset": reset, "more": more,
            "rules": marker, "changes": changes}


async def blocked_domains(db, group_id: str | None, domains) -> set[str]:
    """Which of `domains` agents of `group_id` block (None = blocked for any group)."""
    domains = list(dict.fromkeys(domains))
    if not domains:
        return set()
    if group_id is None:
        rows = (await db.execute(select(WebBlockEntry.domain).where(
            WebBlockEntry.domain.in_(domains), WebBlockEntry.status == "active",
            or_(WebBlockEntry.expires_at.is_(None), WebBlockEntry.expires_at > func.now())))).scalars().all()
        return set(rows)
    policy = await policy_for(db, group_id)
    if not policy["enabled"]:
        return set()
    rules = await allow_rules(db, group_id)
    active = await _active(db, _scope(group_id, policy), domains)
    return {domain for domain in active if allow_match(domain, rules) is None}
