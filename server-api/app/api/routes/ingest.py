# server-api/app/api/routes/ingest.py
import hashlib
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Annotated
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select, update
from sqlalchemy.orm import selectinload
from sqlalchemy.ext.asyncio import AsyncSession
import redis.asyncio as aioredis
import structlog

from app.core.config import settings
from app.core.database import get_db
from app.core.deps import get_agent
from app.core.redis_client import get_redis
from app.core.security import generate_agent_token, hash_token
from app.models.models import (Agent, AgentFirewallRule, AgentLogSource, AgentTask,
                            AgentUpdatePolicy, FimWatchPath)
from app.services import agent_update
from app.schemas.schemas import EvidenceEnvelope, EvidenceReceipt, AgentTaskDef, HeartbeatRequest, HeartbeatResponse, LogIngestRequest, LogSourceOut
from app.services.agent_tamper import check_integrity, heartbeat_anomaly, uninstall_token_sha256
from app.services import yara_ruleset
from app.api.routes import malware_hashes
from app.services import agent_policy
from app.services import web_blocks
from app.services import ip_blocks
from app.services import sensor_health
from app.core.llm_gateway import get_setting
from app.services.ingest import enqueue_log, refuse_if_backlogged
from app.services.evidence_inbox import (MAX_BATCH_EVENTS, MAX_BATCH_REQUEST_BYTES, MAX_REQUEST_BYTES,
                                        accept_evidence, accept_evidence_batch, check_evidence_durability)

router = APIRouter(prefix="/api/ingest", tags=["ingest"])
log = structlog.get_logger()

# Shared with worker/worker/agent_monitor.py (it reads LAST_LOG_KEY).
LAST_LOG_KEY = "siem:agent:lastlog:{}"
HB_STATE_KEY = "siem:agent:hb:{}"
HB_ANOMALY_KEY = "siem:agent:hb_anomaly:{}:{}"  # one event per agent and kind per 10 min
UPDATE_CHECK_KEY = "siem:agent_update:check:{}"  # stalled-agent check, once a minute per group


async def _update_offer(db: AsyncSession, redis: aioredis.Redis, agent: Agent, status: dict | None,
                        newly_failed: bool) -> dict | None:
    """After the heartbeat stored the agent's update status: pause a failing
    rollout, then return this agent's offer, if any."""
    policy = await db.get(AgentUpdatePolicy, agent.group_id)
    if policy is None:
        return None
    await db.refresh(agent)  # the bulk UPDATE above left this instance stale (expire_on_commit=False)
    # a new failure is checked at once; stalled agents (silent) once a minute per group
    if newly_failed or await redis.set(UPDATE_CHECK_KEY.format(agent.group_id), "1", ex=60, nx=True):
        if await agent_update.maybe_auto_pause(db, policy):
            log.warning("agent update rollout paused", group=agent.group_id, target=policy.target_version)
            await db.refresh(policy)
    return agent_update.offer_for(agent, policy, status)


async def _session_anomaly(redis: aioredis.Redis, agent_id, body: HeartbeatRequest) -> tuple[str | None, bool]:
    """Heartbeat continuity (agent_tamper.heartbeat_anomaly), state kept in Redis:
    (anomaly to report, whether the agent process restarted since its last
    heartbeat). Best-effort: Redis trouble must never fail a heartbeat."""
    if not body.session:
        return None, False
    try:
        key = HB_STATE_KEY.format(agent_id)
        previous = await redis.hgetall(key) or {}
        state, anomaly = heartbeat_anomaly(previous, body.session, body.seq, time.time())
        await redis.hset(key, mapping={k: str(v) for k, v in state.items()})
        await redis.expire(key, 86400)
        # a new session that is not a clone flipping back: the process restarted
        restarted = bool(previous.get("session")) and previous.get("session") != body.session and not anomaly
        if anomaly and await redis.set(HB_ANOMALY_KEY.format(agent_id, anomaly), "1", ex=600, nx=True):
            return anomaly, restarted
        return None, restarted
    except Exception as exc:  # noqa: BLE001
        log.warning("heartbeat_session_check_failed", agent_id=str(agent_id), error=str(exc))
    return None, False


RESTARTED_TASK_ERROR = "The agent restarted before it reported a result (it may have run out of memory); run the task again"


async def _fail_interrupted_tasks(db: AsyncSession, agent_id, now: datetime) -> list:
    """Tasks the previous agent process took and never answered: it keeps them
    only in memory, so they would otherwise wait for the 30-minute timeout.
    Fleet hunt tasks are left to that sweep, which also counts the hunt."""
    result = await db.execute(
        update(AgentTask)
        .where(AgentTask.agent_id == agent_id, AgentTask.status.in_(("dispatched", "running")),
               AgentTask.fleet_hunt_id.is_(None))
        .values(status="failed", error=RESTARTED_TASK_ERROR, completed_at=now)
        .returning(AgentTask.id)
    )
    ids = [row[0] for row in result.fetchall()]
    await db.commit()
    for task_id in ids:
        log.info("agent_task_interrupted_by_restart", task_id=str(task_id), agent_id=str(agent_id))
    return ids

ISOLATION_TASKS = ("isolate_host", "unisolate_host")
OPEN_TASK_STATES = ("pending", "dispatched", "running")


async def _reported_isolation(db: AsyncSession, agent: Agent, isolated: bool | None, now: datetime) -> dict:
    """The isolation the agent reports, for Agent.is_isolated: ransomguard (and
    a restart that re-applies a saved isolation) isolate the host without a
    task, and the dashboard then offered "Isolate host" for an isolated host.
    Ignored while an isolate/unisolate task is on its way (the heartbeat
    carries the state from before it ran); a task left open past the
    30-minute task timeout no longer holds it."""
    if isolated is None or isolated == agent.is_isolated:
        return {}
    open_task = await db.scalar(
        select(AgentTask.id).where(
            AgentTask.agent_id == agent.id, AgentTask.task_type.in_(ISOLATION_TASKS),
            AgentTask.status.in_(OPEN_TASK_STATES), AgentTask.created_at > now - timedelta(minutes=30))
        .limit(1))
    if open_task is not None:
        return {}
    log.info("agent_isolation_reported", agent_id=str(agent.id), isolated=isolated)
    return {"is_isolated": isolated}


@router.post("/log", status_code=202)
async def ingest_log(
    body: LogIngestRequest,
    agent: Annotated[Agent, Depends(get_agent)],
    redis: Annotated[aioredis.Redis, Depends(get_redis)],
    request: Request = None,
):
    if not agent.approved:
        # accepted, not processed: the agent keeps running quietly until approved
        return {"status": "pending_approval"}
    await refuse_if_backlogged(request, redis)
    await enqueue_log(redis, {
        "agent_id": str(agent.id),
        "group_id": agent.group_id,
        "hostname": agent.hostname,
        "log_type": body.log_type,
        "raw_message": body.raw_message,
        "received_at": body.received_at.isoformat(),
        "location": body.location or "",
    })
    try:  # for "heartbeat alive, logs stopped" (worker agent_monitor)
        await redis.set(LAST_LOG_KEY.format(agent.id), int(time.time()), ex=30 * 86400)
    except Exception as exc:  # noqa: BLE001
        log.warning("last_log_mark_failed", agent_id=str(agent.id), error=str(exc))
    return {"status": "queued"}

LOG_BATCH_MAX = 500  # advertised in heartbeats as log_batch_max


class LogBatchRequest(BaseModel):
    entries: list[LogIngestRequest] = Field(min_length=1, max_length=LOG_BATCH_MAX)


@router.post("/logs", status_code=202)
async def ingest_logs(
    body: LogBatchRequest,
    agent: Annotated[Agent, Depends(get_agent)],
    redis: Annotated[aioredis.Redis, Depends(get_redis)],
    request: Request = None,
):
    """Many log lines in one request (agents >= 1.13 on the legacy queue):
    one line per POST /log could not keep up over a slow link, and a
    detection waited behind hours of telemetry."""
    if not agent.approved:
        return {"status": "pending_approval", "accepted": 0}
    await refuse_if_backlogged(request, redis)
    for e in body.entries:
        await enqueue_log(redis, {
            "agent_id": str(agent.id),
            "group_id": agent.group_id,
            "hostname": agent.hostname,
            "log_type": e.log_type,
            "raw_message": e.raw_message,
            "received_at": e.received_at.isoformat(),
            "location": e.location or "",
        })
    try:
        await redis.set(LAST_LOG_KEY.format(agent.id), int(time.time()), ex=30 * 86400)
    except Exception as exc:  # noqa: BLE001
        log.warning("last_log_mark_failed", agent_id=str(agent.id), error=str(exc))
    return {"status": "queued", "accepted": len(body.entries)}


@router.post("/v2/log", status_code=202, response_model=EvidenceReceipt)
async def ingest_evidence(
    request: Request,
    agent: Annotated[Agent, Depends(get_agent)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> EvidenceReceipt:
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            length = int(content_length)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid_content_length") from exc
        if length < 0:
            raise HTTPException(status_code=400, detail="invalid_content_length")
        if length > MAX_REQUEST_BYTES:
            raise HTTPException(status_code=413, detail="evidence_request_too_large")
    encoded = bytearray()
    async for chunk in request.stream():
        if len(encoded) + len(chunk) > MAX_REQUEST_BYTES:
            raise HTTPException(status_code=413, detail="evidence_request_too_large")
        encoded.extend(chunk)
    try:
        body = EvidenceEnvelope.model_validate_json(encoded)
    except ValidationError as exc:
        # Do not echo rejected evidence (or invalid Unicode) in response/logs.
        raise HTTPException(status_code=422, detail="invalid_evidence_envelope") from exc
    return await accept_evidence(db, agent, body)


@router.post("/v2/logs", status_code=200)
async def ingest_evidence_batch(
    request: Request,
    agent: Annotated[Agent, Depends(get_agent)],
    db: Annotated[AsyncSession, Depends(get_db)],
) -> dict:
    """Durable evidence in batches: {"protocol_version": 2, "events": [...]},
    one result per event (see accept_evidence_batch)."""
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > MAX_BATCH_REQUEST_BYTES:
                raise HTTPException(status_code=413, detail="evidence_request_too_large")
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="invalid_content_length") from exc
    encoded = bytearray()
    async for chunk in request.stream():
        if len(encoded) + len(chunk) > MAX_BATCH_REQUEST_BYTES:
            raise HTTPException(status_code=413, detail="evidence_request_too_large")
        encoded.extend(chunk)
    try:
        body = json.loads(encoded)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="invalid_evidence_batch") from exc
    events = body.get("events") if isinstance(body, dict) else None
    if (not isinstance(body, dict) or type(body.get("protocol_version")) is not int or body["protocol_version"] != 2
            or not isinstance(events, list) or not 1 <= len(events) <= MAX_BATCH_EVENTS):
        raise HTTPException(status_code=422, detail="invalid_evidence_batch")
    return {"protocol_version": 2, "results": await accept_evidence_batch(db, agent, events)}


async def _rotate_token(db: AsyncSession, request: Request | None, agent: Agent, body: HeartbeatRequest,
                        now: datetime) -> str | None:
    """A new token for an agent that can store one, when its token is due
    (AGENT_TOKEN_ROTATE_DAYS), an admin asked, or it still authenticates with
    the previous token (it missed the heartbeat that carried the new one). The
    token it used stays valid for AGENT_TOKEN_GRACE_HOURS."""
    if body.token_rotation != 1:
        return None  # older agents ignore agent_token; rotating them would lock them out
    slot = getattr(getattr(request, "state", None), "agent_token_slot", "current")
    issued = agent.token_issued_at or agent.enrolled_at
    due = (agent.token_rotate_requested or slot == "previous" or issued is None
           or now - issued >= timedelta(days=settings.AGENT_TOKEN_ROTATE_DAYS))
    if not due:
        return None
    raw = generate_agent_token()
    values = {"token_hash": hash_token(raw), "token_issued_at": now, "token_rotate_requested": False,
              "prev_token_expires_at": now + timedelta(hours=settings.AGENT_TOKEN_GRACE_HOURS)}
    if slot == "current":
        values["prev_token_hash"] = agent.token_hash
    # slot "previous": the agent still holds prev_token_hash; keep it, extend its grace.
    # Compare-and-set on the token this request saw: of two concurrent heartbeats
    # (one timed out on the agent's side) only one may rotate, or the agent could
    # end up holding a token that is neither current nor previous.
    result = await db.execute(update(Agent).where(Agent.id == agent.id, Agent.token_hash == agent.token_hash)
                              .values(**values))
    await db.commit()
    if result.rowcount != 1:
        return None
    log.info("agent_token_rotated", agent_id=str(agent.id), reason="requested" if agent.token_rotate_requested
             else "redelivery" if slot == "previous" else "age")
    return raw


@router.post("/heartbeat", response_model=HeartbeatResponse)
async def heartbeat(
    body: HeartbeatRequest,
    agent: Annotated[Agent, Depends(get_agent)],
    db: Annotated[AsyncSession, Depends(get_db)],
    redis: Annotated[aioredis.Redis, Depends(get_redis)],
    request: Request = None,
):
    from worker.agent_health import health_event

    def health(event: str, **fields) -> dict:
        return health_event(event, agent_id=agent.id, group_id=agent.group_id, hostname=agent.hostname, **fields)

    now = datetime.now(timezone.utc)
    # Durable agents report evidence health; stamp it with our receipt time.
    # Heartbeats without it (legacy agents) keep the last known snapshot.
    evidence = ({"evidence_health": body.evidence_health.model_dump(mode="json"), "evidence_health_at": now}
                if body.evidence_health is not None else {})
    if body.web_block_health is not None:
        evidence |= {"web_block_health": body.web_block_health.model_dump(mode="json"), "web_block_health_at": now}
    sensors = ({name: s.model_dump(mode="json") for name, s in body.sensor_health.items()}
               if body.sensor_health is not None else None)
    if sensors is not None:
        evidence |= {"sensor_health": sensors, "sensor_health_at": now}
    if body.firewall_blocks is not None:
        evidence |= {"firewall_blocks": body.firewall_blocks.model_dump(mode="json"), "firewall_blocks_at": now}
    # the agent config overlay status (agents with the dashboard config)
    if body.config_version is not None:
        evidence["config_version"] = body.config_version
    if body.config_error is not None:
        evidence["config_error"] = body.config_error
    anomaly, restarted = await _session_anomaly(redis, agent.id, body)
    if restarted:
        await _fail_interrupted_tasks(db, agent.id, now)
    if anomaly and agent.approved:
        await enqueue_log(redis, health("agent_heartbeat_anomaly", kind=anomaly, session=body.session,
                                        seq=body.seq, version=body.version))
    if body.status == "stopping":
        # Offline now; the worker reports the stop only if the agent stays down
        # (a restart or an upgrade comes back within seconds and clears it).
        await db.execute(update(Agent).where(Agent.id == agent.id).values(
            status="offline", last_seen_at=now, stop_reason=(body.reason or "service_stop")[:30], **evidence))
        await db.commit()
        protocols = [2] if settings.EVIDENCE_INGEST_ENABLED and await check_evidence_durability(db) else []
        # the uninstall hook asks with a stopping heartbeat when the agent's
        # copy of the hash is gone (agent >= 1.25.0)
        return HeartbeatResponse(config_hash="", log_sources=[], evidence_protocols=protocols,
                                 evidence_batch_max=MAX_BATCH_EVENTS if protocols else 0,
                                 uninstall_token_sha256=uninstall_token_sha256(agent.id))

    integrity_updates, changes = check_integrity(agent, body.version, body.integrity)
    update_status = body.update.model_dump() if body.update is not None else None
    previous = agent.update_status or {}
    newly_failed = bool(update_status and update_status["state"] == "failed" and (
        previous.get("state") != "failed" or previous.get("revision") != update_status["revision"]
        or previous.get("attempts") != update_status["attempts"]))
    reported_update = {"update_status": update_status, "update_status_at": now} if update_status else {}
    isolation = await _reported_isolation(db, agent, body.isolated, now)
    from app.core import request_context
    from app.services.agent_addresses import heartbeat_addresses
    addresses = heartbeat_addresses(body.addresses, request_context.current().get("ip"))
    stale = agent.ip_addresses_at is None or (now - agent.ip_addresses_at).total_seconds() > 3600
    if addresses != (agent.ip_addresses or []) or stale:
        evidence |= {"ip_addresses": addresses, "ip_addresses_at": now}
    await db.execute(
        update(Agent).where(Agent.id == agent.id)
        .values(status="online", last_seen_at=now, version=body.version, stop_reason=None,
                **integrity_updates, **evidence, **reported_update, **isolation)
    )
    await db.commit()
    if agent.approved:
        for change in changes:
            await enqueue_log(redis, health("agent_integrity_changed", **change))
        if sensors is not None:
            try:
                silence = int(await get_setting(db, "agent_sensor_silence_minutes",
                                                str(sensor_health.DEFAULT_SILENCE_MINUTES)))
            except ValueError:
                silence = sensor_health.DEFAULT_SILENCE_MINUTES
            for event, fields in await sensor_health.check(redis, agent.id, sensors, now.timestamp(), silence):
                await enqueue_log(redis, health(event, version=body.version, **fields))

    result = await db.execute(
        select(AgentLogSource).where(AgentLogSource.agent_id == agent.id)
    )
    sources = result.scalars().all()

    fim_result = await db.execute(
        select(FimWatchPath).where(FimWatchPath.is_enabled == True).order_by(FimWatchPath.path)
    )
    fim_paths = [p.path for p in fim_result.scalars().all()]

    # fetch pending tasks for this agent and mark them dispatched (none before approval)
    pending_tasks = []
    if agent.approved:
        task_result = await db.execute(
            select(AgentTask).where(AgentTask.agent_id == agent.id, AgentTask.status == "pending")
            # oldest first: the agent runs host-state tasks (isolate/unisolate,
            # block/unblock) in this order, so the last one queued wins
            .order_by(AgentTask.created_at, AgentTask.id)
        )
        pending_tasks = task_result.scalars().all()
    task_ids = [t.id for t in pending_tasks]
    if task_ids:
        from sqlalchemy import update as _update
        await db.execute(
            _update(AgentTask).where(AgentTask.id.in_(task_ids)).values(status="dispatched")
        )
        await db.commit()

    sources_data = [{"path": s.path, "log_type": s.log_type, "is_enabled": s.is_enabled} for s in sources]

    fw_result = await db.execute(
        select(AgentFirewallRule)
        .where(AgentFirewallRule.agent_id == agent.id, AgentFirewallRule.is_enabled == True)
        .order_by(AgentFirewallRule.created_at)
    )
    fw_rules = fw_result.scalars().all()
    # Whitelisted IPs and CIDRs (IoC whitelist, ip/cidr entries of the agent's
    # group and "*"): the agent never blocks them (agents >= 1.41 refuse and lift
    # any block covering one), and a per-agent rule covering one is not sent.
    trusted_list = await ip_blocks.trusted_entries(db, agent.group_id or "default")
    trusted_ips = sorted({e.value for e in trusted_list})
    fw_rules = [r for r in fw_rules if r.action != "block" or not ip_blocks.trusted(r.cidr, trusted_list)]
    firewall_data = [
        {
            "id": str(r.id),
            "action": r.action,
            "cidr": r.cidr,
            "proto": r.proto,
            "port": r.port,
            "direction": r.direction,
            "ttl_seconds": r.ttl_seconds,
            "reason": r.reason,
        }
        for r in fw_rules
    ]

    yara_hash, _ = await yara_ruleset.enabled_ruleset(db)
    malware_version = await malware_hashes.agent_version(db, agent)
    web_version = await web_blocks.agent_version(db, agent)
    ip_version = await ip_blocks.agent_version(db, agent)
    policy_version = agent_policy.agent_effective(
        await agent_policy.effective(db, agent.group_id), getattr(agent, "update_ring", None))["version"] if agent.approved else ""
    # Agents hand these versions to their stores only when config_hash changes
    # (heartbeat.Loop → onConfig): every version must be part of the hash, or a
    # new block, hash set or policy reaches a running agent only on restart.
    config_hash = hashlib.sha256(
        json.dumps(
            {"sources": sources_data, "fim_paths": fim_paths, "firewall": firewall_data, "yara": yara_hash,
             "malware": malware_version, "web": web_version, "policy": policy_version,
             "ip": ip_version, "trusted": trusted_ips},
            sort_keys=True,
        ).encode()
    ).hexdigest()

    protocols = [2] if settings.EVIDENCE_INGEST_ENABLED and await check_evidence_durability(db) else []
    offer = await _update_offer(db, redis, agent, update_status, newly_failed)
    new_token = await _rotate_token(db, request, agent, body, now)
    return HeartbeatResponse(
        agent_token=new_token,
        update=offer,
        evidence_protocols=protocols,
        evidence_batch_max=MAX_BATCH_EVENTS if protocols else 0,
        config_hash=config_hash,
        trusted_ips=trusted_ips,
        log_sources=[LogSourceOut.model_validate(s) for s in sources],
        fim_paths=fim_paths,
        tasks=[AgentTaskDef(id=t.id, task_type=t.task_type, params=t.params or {}) for t in pending_tasks],
        firewall=firewall_data,
        uninstall_token_sha256=uninstall_token_sha256(agent.id),
        yara_rules_hash=yara_hash,
        log_batch_max=LOG_BATCH_MAX,
        malware_hashes_version=malware_version,
        web_blocklist_version=web_version,
        ip_blocklist_version=ip_version,
        policy_version=policy_version,
    )


@router.post("/yara-rules")
async def agent_yara_rules(
    agent: Annotated[Agent, Depends(get_agent)],
    db: Annotated[AsyncSession, Depends(get_db)],
):
    """The enabled YARA rules for on-access scanning (heartbeats carry
    only their hash)."""
    if not agent.approved:
        raise HTTPException(status_code=403, detail="agent not approved")
    digest, rules = await yara_ruleset.enabled_ruleset(db)
    return {"hash": digest, "rules": rules}
