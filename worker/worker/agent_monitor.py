# worker/worker/agent_monitor.py
"""Mark agents offline if they stop sending heartbeats, and time out live-response
tasks that no agent will ever answer."""
import asyncio
import re
from datetime import datetime, timezone, timedelta

import structlog
from sqlalchemy import and_, case, func, or_, select, update

from worker.agent_health import health_event
from worker.config import REDIS_STREAM_KEY
from worker.database import AsyncSessionLocal
from worker.models import Agent, AgentTask, FleetHunt, Flow
from worker.redis_client import get_redis
from worker.settings_cache import get_setting

log = structlog.get_logger()

OFFLINE_AFTER_SECONDS = 300  # 5 minutes without heartbeat → offline
CHECK_INTERVAL = 60
STOP_GRACE = 120             # a stop notice not followed by a heartbeat in this long is reported
MASS_OFFLINE_MIN = 5         # this many (and half the fleet) silent at once → one fleet event
FLOW_POLL_STALE = 600        # heartbeating but no live-response poll for this long

# Redis keys: LAST_LOG_KEY is written by server-api's ingest route.
LAST_LOG_KEY = "siem:agent:lastlog:{}"
LOGS_SILENT_FLAG = "siem:agent:logs_silent:{}"
NO_POLL_FLAG = "siem:agent:no_poll:{}"
EVIDENCE_BLOCKED_FLAG = "siem:agent:evidence_blocked:{}"

# Durable evidence states in which the agent ships nothing at all: the journal
# cannot be used (every collector waits on it), or the sender has been blocked
# longer than a restart takes to clear it. On otakunesia a package upgrade
# chowned the root-owned journal to siem-agent: no logs for 2 h 45 min, and
# the log-silence alert (240 min) never fired.
EVIDENCE_DEAD_REASONS = ("journal_unavailable", "storage_failure")
EVIDENCE_BLOCKED_GRACE = 300
# A durable agent can heartbeat and ship, yet fall days behind (server 429s, a
# slow link) or drop events once its journal is full: report both.
EVIDENCE_BACKLOG_ALERT = 3600  # oldest queued event older than this
EVIDENCE_FULL_REASONS = ("capacity",)
# An agent that goes offline or stops reporting health is never swept again:
# its flag expires, so a later episode is reported once more.
EVIDENCE_FLAG_TTL = 86400
TASK_PICKUP_TIMEOUT = 600    # pending: no heartbeat fetched it in 10 minutes
TASK_RESULT_TIMEOUT = 1800   # dispatched: fetched, but no result in 30 minutes

PICKUP_TIMEOUT_ERROR = "Timed out: agent never picked up the task (offline or unreachable)"
RESULT_TIMEOUT_ERROR = "Timed out: agent received the task but never reported a result"

# Live-response flows wait for offline agents (like Velociraptor), but not forever;
# a running flow gets its own timeout plus a grace period for the final upload.
FLOW_SCHEDULE_EXPIRY = 86400
FLOW_RESULT_GRACE = 300
FLOW_EXPIRED_ERROR = "Expired: agent did not come online within 24h"
FLOW_STALLED_ERROR = "Agent stopped reporting before the flow finished"


async def _mark_offline(db) -> None:
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=OFFLINE_AFTER_SECONDS)
    # NULL last_seen_at means the agent enrolled but never sent a heartbeat;
    # `NULL < cutoff` is never true, so it has to be matched explicitly.
    result = await db.execute(
        update(Agent)
        .where(Agent.status == "online")
        .where(or_(Agent.last_seen_at < cutoff, Agent.last_seen_at.is_(None)))
        .values(status="offline")
        .returning(Agent.id, Agent.hostname, Agent.group_id, Agent.approved, Agent.last_seen_at)
    )
    went_offline = result.fetchall()
    if not went_offline:
        return
    await db.commit()
    for agent_id, hostname, *_ in went_offline:
        log.info("agent_went_offline", agent_id=str(agent_id), hostname=hostname)

    # Silent without the stop notice a deliberate stop sends first: killed,
    # network cut, host lost (rules/siem_agent_offline.yaml). Never-seen and
    # unapproved agents aren't news.
    silent = [r for r in went_offline if r[3] and r[4] is not None]
    if not silent:
        return
    approved_total = (await db.execute(
        select(func.count()).select_from(Agent).where(Agent.approved.is_(True)))).scalar_one()
    redis = await get_redis()
    if len(silent) >= MASS_OFFLINE_MIN and len(silent) * 2 >= approved_total:
        # half the fleet at once is the SIEM's own outage or a network one, not
        # tampering on every host: one event per group instead of an alert each
        by_group: dict[str, list[str]] = {}
        for _, hostname, group_id, *_ in silent:
            by_group.setdefault(group_id, []).append(hostname)
        log.warning("agents_offline_together", count=len(silent), total=approved_total)
        for group_id, hosts in by_group.items():
            await redis.xadd(REDIS_STREAM_KEY, health_event(
                "agent_offline_mass", agent_id=None, group_id=group_id, hostname="siem",
                count=len(hosts), hosts=",".join(sorted(hosts)[:50]),
            ))
        return
    for agent_id, hostname, group_id, _, last_seen in silent:
        await redis.xadd(REDIS_STREAM_KEY, health_event(
            "agent_offline", agent_id=agent_id, group_id=group_id, hostname=hostname,
            last_seen=last_seen.isoformat(), silent_seconds=OFFLINE_AFTER_SECONDS,
        ))


async def _flag_once(redis, key: str, on: bool) -> bool:
    """True the first sweep a condition holds; cleared once it stops holding."""
    if not on:
        await redis.delete(key)
        return False
    return bool(await redis.set(key, "1", nx=True))


async def _check_quiet_agents(db) -> None:
    """Agents that heartbeat but whose logs stopped (log sources removed, the
    shipping path blocked) or whose live-response polling stopped (a script
    replaying heartbeats with a copied token doesn't poll). One event when it
    starts; none again until it recovers. Many agents at once is a server-side
    problem, not tampering, and is only logged."""
    now = datetime.now(timezone.utc)
    agents = (await db.execute(
        select(Agent.id, Agent.hostname, Agent.group_id, Agent.flow_poll_at)
        .where(Agent.status == "online", Agent.approved.is_(True),
               Agent.last_seen_at >= now - timedelta(seconds=120))
    )).all()
    if not agents:
        return
    try:
        silence = int(await get_setting("agent_log_silence_minutes", "240") or 0) * 60
    except ValueError:
        silence = 240 * 60
    redis = await get_redis()
    found: dict[str, list] = {"logs": [], "poll": []}
    for agent_id, hostname, group_id, polled in agents:
        if silence > 0:
            last = await redis.get(LAST_LOG_KEY.format(agent_id))
            quiet = last is not None and now.timestamp() - float(last) > silence
            if await _flag_once(redis, LOGS_SILENT_FLAG.format(agent_id), quiet):
                found["logs"].append((agent_id, hostname, group_id, {
                    "silent_minutes": int((now.timestamp() - float(last)) // 60),
                    "last_log": datetime.fromtimestamp(float(last), timezone.utc).isoformat()}))
        stale = polled is not None and (now - polled).total_seconds() > FLOW_POLL_STALE
        if await _flag_once(redis, NO_POLL_FLAG.format(agent_id), stale):
            found["poll"].append((agent_id, hostname, group_id, {
                "kind": "no_flow_poll", "last_poll": polled.isoformat()}))

    for what, rows in found.items():
        if len(rows) >= MASS_OFFLINE_MIN and len(rows) * 2 >= len(agents):
            log.warning("agents_quiet_together", what=what, count=len(rows), total=len(agents))
            continue
        event = "agent_logs_silent" if what == "logs" else "agent_heartbeat_anomaly"
        for agent_id, hostname, group_id, fields in rows:
            await redis.xadd(REDIS_STREAM_KEY, health_event(
                event, agent_id=agent_id, group_id=group_id, hostname=hostname, **fields))


def _go_time(value) -> datetime | None:
    """An agent timestamp, or None. Go sends nanoseconds; keep microseconds."""
    raw = re.sub(r"(\.\d{6})\d+", r"\1", str(value or "")).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(raw)
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _known_loss(health: dict) -> int:
    loss = health.get("known_loss")
    if not isinstance(loss, dict):
        return 0
    return sum(int(v) for v in loss.values() if isinstance(v, (int, float)))


def _evidence_blocked(health, now: datetime) -> dict | None:
    """Why a durable agent ships nothing, is dropping events, or is far behind; or None."""
    if not isinstance(health, dict) or health.get("mode", "durable") != "durable":
        return None
    queued = health.get("queued_events", 0)
    reason = health.get("reason") or ""
    if reason in EVIDENCE_DEAD_REASONS:
        return {"reason": reason, "queued_events": queued}
    if reason in EVIDENCE_FULL_REASONS:
        # the journal is full: collectors pause and non-replayable events are dropped
        return {"reason": "journal_full", "queued_events": queued, "known_loss": _known_loss(health)}
    sender = health.get("sender")
    if isinstance(sender, dict) and sender.get("state") == "blocked":
        since = _go_time(sender.get("since"))
        if since is not None and (now - since).total_seconds() >= EVIDENCE_BLOCKED_GRACE:
            return {"reason": f"sender_{sender.get('reason') or 'blocked'}",
                    "blocked_since": since.isoformat(), "queued_events": queued}
    oldest = _go_time(health["oldest_queued_at"]) if health.get("oldest_queued_at") else None
    if oldest is not None and (now - oldest).total_seconds() >= EVIDENCE_BACKLOG_ALERT:
        why = {"reason": "backlogged", "oldest_queued_at": oldest.isoformat(),
               "lag_minutes": int((now - oldest).total_seconds() // 60), "queued_events": queued}
        if isinstance(sender, dict) and sender.get("reason"):
            why["sender_reason"] = sender["reason"]
        return why
    return None


async def _check_evidence(db) -> None:
    """Durable agents that heartbeat but can ship nothing: one event when it
    starts, none again until it recovers. Many at once is a server-side
    problem and is only logged."""
    now = datetime.now(timezone.utc)
    agents = (await db.execute(
        select(Agent.id, Agent.hostname, Agent.group_id, Agent.evidence_health)
        .where(Agent.status == "online", Agent.approved.is_(True),
               Agent.last_seen_at >= now - timedelta(seconds=120),
               Agent.evidence_health_at >= now - timedelta(seconds=600))
    )).all()
    if not agents:
        return
    redis = await get_redis()
    rows = []
    for agent_id, hostname, group_id, health in agents:
        try:
            why = _evidence_blocked(health, now)
        except Exception as exc:  # one odd report must not stop the monitor loop
            log.warning("evidence_health_unreadable", agent_id=str(agent_id), error=str(exc))
            continue
        key = EVIDENCE_BLOCKED_FLAG.format(agent_id)
        if why is None:
            await redis.delete(key)
        elif await redis.set(key, "1", nx=True, ex=EVIDENCE_FLAG_TTL):
            rows.append((agent_id, hostname, group_id, why))
    if len(rows) >= MASS_OFFLINE_MIN and len(rows) * 2 >= len(agents):
        log.warning("agents_evidence_blocked_together", count=len(rows), total=len(agents))
        # not reported: let a later sweep report any that stay blocked alone
        for agent_id, *_ in rows:
            await redis.delete(EVIDENCE_BLOCKED_FLAG.format(agent_id))
        return
    for agent_id, hostname, group_id, why in rows:
        await redis.xadd(REDIS_STREAM_KEY, health_event(
            "agent_evidence_blocked", agent_id=agent_id, group_id=group_id, hostname=hostname, **why))


async def _report_stops(db) -> None:
    """A stop notice still unanswered after STOP_GRACE is a real stop: report it.
    Restarts and upgrades heartbeat again first, which clears stop_reason."""
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=STOP_GRACE)
    # read, then clear: RETURNING would hand back the cleared reason; the row
    # lock keeps a second worker replica from reporting the same stop
    stopped = (await db.execute(
        select(Agent.id, Agent.hostname, Agent.group_id, Agent.approved, Agent.stop_reason,
               Agent.version, Agent.last_seen_at)
        .where(Agent.stop_reason.is_not(None), Agent.status != "online", Agent.last_seen_at < cutoff)
        .with_for_update(skip_locked=True)
    )).all()
    if not stopped:
        return
    await db.execute(update(Agent).where(Agent.id.in_([r[0] for r in stopped])).values(stop_reason=None))
    await db.commit()
    redis = await get_redis()
    for agent_id, hostname, group_id, approved, reason, version, last_seen in stopped:
        log.info("agent_stopped", agent_id=str(agent_id), hostname=hostname, reason=reason)
        if approved:
            await redis.xadd(REDIS_STREAM_KEY, health_event(
                "agent_stopped", agent_id=agent_id, group_id=group_id, hostname=hostname,
                reason=reason, version=version, stopped_at=last_seen.isoformat(),
            ))


async def _expire_stale_tasks(db) -> None:
    now = datetime.now(timezone.utc)
    result = await db.execute(
        update(AgentTask)
        .where(or_(
            and_(AgentTask.status == "pending",
                 AgentTask.created_at < now - timedelta(seconds=TASK_PICKUP_TIMEOUT)),
            and_(AgentTask.status == "dispatched",
                 AgentTask.created_at < now - timedelta(seconds=TASK_RESULT_TIMEOUT)),
        ))
        .values(
            status="failed",
            error=case((AgentTask.status == "pending", PICKUP_TIMEOUT_ERROR), else_=RESULT_TIMEOUT_ERROR),
            completed_at=now,
        )
        .returning(AgentTask.id, AgentTask.agent_id, AgentTask.fleet_hunt_id)
    )
    expired = result.fetchall()
    if not expired:
        return

    hunt_ids = {row[2] for row in expired if row[2] is not None}
    if hunt_ids:
        finished = (
            select(func.count())
            .where(AgentTask.fleet_hunt_id == FleetHunt.id,
                   AgentTask.status.in_(("done", "failed")))
            .scalar_subquery()
        )
        await db.execute(
            update(FleetHunt)
            .where(FleetHunt.id.in_(hunt_ids))
            .values(
                completed_agents=finished,
                status=case((finished >= FleetHunt.total_agents, "done"), else_="running"),
            )
        )
    await db.commit()
    for row in expired:
        log.info("agent_task_timed_out", task_id=str(row[0]), agent_id=str(row[1]))


async def _expire_stale_flows(db) -> None:
    now = datetime.now(timezone.utc)
    deadline = Flow.started_at + func.make_interval(0, 0, 0, 0, 0, 0, Flow.timeout + FLOW_RESULT_GRACE)
    result = await db.execute(
        update(Flow)
        .where(or_(
            and_(Flow.status == "scheduled",
                 Flow.created_at < now - timedelta(seconds=FLOW_SCHEDULE_EXPIRY)),
            and_(Flow.status == "running", deadline < now),
        ))
        .values(
            status="error",
            error=case((Flow.status == "scheduled", FLOW_EXPIRED_ERROR), else_=FLOW_STALLED_ERROR),
            completed_at=now,
        )
        .returning(Flow.id, Flow.agent_id)
    )
    expired = result.fetchall()
    if expired:
        await db.commit()
        for row in expired:
            log.info("flow_expired", flow_id=str(row[0]), agent_id=str(row[1]))


async def agent_monitor_loop() -> None:
    while True:
        try:
            async with AsyncSessionLocal() as db:
                await _mark_offline(db)
                await _report_stops(db)
                await _check_quiet_agents(db)
                await _check_evidence(db)
                await _expire_stale_tasks(db)
                await _expire_stale_flows(db)
        except Exception as exc:
            log.error("agent_monitor_error", error=str(exc))

        await asyncio.sleep(CHECK_INTERVAL)
