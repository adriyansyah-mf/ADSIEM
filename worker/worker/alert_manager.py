# worker/worker/alert_manager.py
import json
import time
import uuid
import structlog
from datetime import datetime, timezone
from typing import Any
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from worker.database import AsyncSessionLocal
from worker.redis_client import get_redis
from worker.config import AI_ANALYSIS_QUEUE
from worker.ai_queue import mark_queued
from worker.soar_engine import run_soar_playbooks
from worker.email_sender import send_alert_email
from worker.settings_cache import get_setting
from worker.ti.mitre import stage_for_techniques

log = structlog.get_logger()

# rule_match keys worth keeping on the alert so an analyst can see *why* it
# fired: the rule's own id/tags, threshold/correlation counts, UEBA reasons.
_CONTEXT_KEYS = (
    "tags", "correlation_hit_count", "correlation_group", "correlation_window",
    "correlation_group_by", "correlation_type", "correlation_rules", "matched_fields",
    "http_outcome", "http_status",
)


def _as_uuid(value) -> uuid.UUID | None:
    try:
        return uuid.UUID(str(value)) if value else None
    except ValueError:
        return None


def mitre_from_tags(tags: list[str]) -> list[str]:
    """'attack.t1110.003' → 'T1110.003' (Sigma tag → technique id)."""
    out = []
    for tag in tags:
        tag = str(tag).lower()
        if tag.startswith("attack.t") and tag[8:9].isdigit():
            technique = tag[len("attack."):].upper()
            if technique not in out:
                out.append(technique)
    return out


def alert_context(rule_match: dict) -> dict:
    ctx = {k: rule_match[k] for k in _CONTEXT_KEYS if rule_match.get(k) not in (None, [], {}, "")}
    if rule_match.get("id"):
        ctx["rule_ref"] = rule_match["id"]
    return ctx

_SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]


def _severity_gte(sev: str, minimum: str) -> bool:
    try:
        return _SEVERITY_ORDER.index(sev) >= _SEVERITY_ORDER.index(minimum)
    except ValueError:
        return False


async def _get_entity_risk_max(source_ip: str | None, hostname: str | None) -> float:
    """Return the max UEBA risk score between the IP and hostname entities."""
    from worker.models import UebaEntityScore
    scores = []
    async with AsyncSessionLocal() as db:
        if source_ip:
            row = await db.get(UebaEntityScore, ("ip", source_ip))
            if row:
                scores.append(row.risk_score)
        if hostname:
            row = await db.get(UebaEntityScore, ("host", hostname))
            if row:
                scores.append(row.risk_score)
    return max(scores) if scores else 0.0


# Alerts under ai_min_severity get this status at creation instead of "new":
# the AI (and its hourly backfill) leaves them alone, so the AI only
# acknowledges/escalates what reaches the threshold and the low-severity
# noise stays out of the "new" queue (an analyst can still pick one up).
BELOW_THRESHOLD = "below_threshold"
OPEN_STATUSES = ("new", "in_progress", BELOW_THRESHOLD)


def dedup_severities(level: str) -> list[str]:
    """Severities an alert of `level` may be counted into as a duplicate: its own and higher."""
    if level not in _SEVERITY_ORDER:
        return [level]
    return _SEVERITY_ORDER[_SEVERITY_ORDER.index(level):]


async def _ai_min_severity() -> str:
    value = (await get_setting("ai_min_severity", "high") or "").strip().lower()
    return value if value in _SEVERITY_ORDER else "high"  # a typo must not hide every alert


async def _should_ai_investigate(severity: str) -> bool:
    return _severity_gte(severity, await _ai_min_severity())


async def _is_suppressed(
    group_id: str, source_ip: str | None, hostname: str | None,
    user: str | None, rule_title: str,
) -> bool:
    from worker.models import AlertSuppression
    checks = []
    if source_ip:
        checks.append(("ip", source_ip))
    if hostname:
        checks.append(("hostname", hostname))
    if user:
        checks.append(("user", user))
    checks.append(("rule_title", rule_title))

    from sqlalchemy import or_, update
    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as db:
        for etype, evalue in checks:
            row = (await db.execute(
                select(AlertSuppression).where(
                    AlertSuppression.is_active == True,
                    AlertSuppression.entity_type == etype,
                    AlertSuppression.entity_value == evalue,
                    or_(AlertSuppression.group_id == group_id,
                        AlertSuppression.group_id == "default"),
                    or_(AlertSuppression.expires_at.is_(None), AlertSuppression.expires_at > now),
                ).limit(1)  # duplicates (a group's and default's, or old double clicks) must not raise
            )).scalars().first()
            if row:
                log.info("alert_suppressed", entity_type=etype, entity_value=evalue,
                         rule=rule_title, reason=row.reason)
                try:  # rule quality: how much each suppression hides
                    await db.execute(update(AlertSuppression).where(AlertSuppression.id == row.id)
                                     .values(hit_count=AlertSuppression.hit_count + 1, last_hit_at=now))
                    await db.commit()
                except Exception as exc:  # noqa: BLE001 — counting must never let the alert through
                    log.warning("suppression_hit_count_failed", error=str(exc))
                return True
    return False


def _whitelist_candidates(source_ip: str | None, fields: dict) -> list[str]:
    """Every IP, domain, URL and hash of the alert that a whitelist entry may cover."""
    from worker.case_grouping import _DEST_IP_FIELDS, _DOMAIN_FIELDS, _HASH_FIELDS, _HASH_RE, _URL_FIELDS

    found: list[str] = [source_ip] if source_ip else []
    for name in (*_DEST_IP_FIELDS, *_DOMAIN_FIELDS, *_URL_FIELDS):
        value = fields.get(name)
        if value:
            found.append(str(value))
    for name in _HASH_FIELDS:
        found.extend(_HASH_RE.findall(str(fields.get(name) or "")))
    hashes = ",".join(pair.partition("=")[2] for pair in str(fields.get("Hashes") or "").split(",")
                      if pair.partition("=")[0].strip().upper() != "IMPHASH")  # Sysmon: not the import hash
    found.extend(_HASH_RE.findall(hashes))
    return list(dict.fromkeys(found))


# Every alert reads the whitelist: a short cache keeps that off the database. A new
# or removed entry takes up to this long to reach alert creation.
_WHITELIST_TTL = 30.0
_whitelist_cache: dict[str, tuple[float, list]] = {}


async def _load_whitelist(group_id: str) -> list:
    from worker import ioc_whitelist
    hit = _whitelist_cache.get(group_id)
    if hit and time.monotonic() - hit[0] < _WHITELIST_TTL:
        return hit[1]
    async with AsyncSessionLocal() as db:
        entries = await ioc_whitelist.load(db, group_id)
    _whitelist_cache[group_id] = (time.monotonic(), entries)
    return entries


async def _count_whitelist_hits(hits: list) -> None:
    """Per entry, how many alerts it touched (the rule quality view of a whitelist)."""
    from sqlalchemy import text
    now = datetime.now(timezone.utc)
    async with AsyncSessionLocal() as db:
        for entry_id in {e.id for e, _ in hits}:
            await db.execute(text("UPDATE ioc_whitelist SET hit_count = hit_count + 1, last_hit_at = :now "
                                  "WHERE id = :id"), {"now": now, "id": uuid.UUID(entry_id)})
        await db.commit()


async def _whitelist_hits(group_id: str, source_ip: str | None, fields: dict) -> list:
    """[(entry, matched value)] for the alert's IoCs. Never raises: a failed read
    must not hide an alert, so the alert is created as if nothing were trusted."""
    from worker import ioc_whitelist
    try:
        candidates = _whitelist_candidates(source_ip, fields)
        if not candidates:
            return []
        entries = await _load_whitelist(group_id)
        hits, seen = [], set()
        for value in candidates:
            entry = ioc_whitelist.match(value, entries)
            if entry is not None and (entry.id, value) not in seen:
                seen.add((entry.id, value))
                hits.append((entry, value))
        return hits
    except Exception as exc:  # noqa: BLE001
        log.warning("ioc_whitelist_check_failed", error=str(exc))
        return []


def _trusted_context(context: dict, hits: list) -> dict:
    """The alert's context plus the protect entries its IoCs matched (shown as "trusted")."""
    if hits:
        context["trusted_ioc"] = [{"value": e.value, "matched": v, "mode": e.mode, "reason": e.reason}
                                  for e, v in hits]
    return context


async def create_alert(
    rule_match: dict,
    event_id: uuid.UUID | None,
    agent_id: uuid.UUID | None,
    group_id: str,
    source_ip: str | None,
    hostname: str | None,
    user: str | None = None,
    event_fields: dict | None = None,
) -> uuid.UUID | None:
    """event_fields: the decoded event that fired the rule. The Threat IoCs index
    and AI triage read its domains, URLs, hashes and destination IPs (a Sigma
    match has no matched_fields, so without it they saw only source_ip)."""
    from worker.models import Alert, WebhookConfig, WebhookDelivery
    fields = {**(event_fields or {}), **(rule_match.get("matched_fields") or {})}

    if await _is_suppressed(group_id, source_ip, hostname, user, rule_match["title"]):
        return None

    trusted_hits = await _whitelist_hits(group_id, source_ip, fields)
    silenced = [(e, v) for e, v in trusted_hits if e.mode == "silence"]
    if silenced:
        try:  # only hidden alerts are counted: a busy protect entry would be a row write per alert
            await _count_whitelist_hits(silenced)
        except Exception as exc:  # noqa: BLE001 — counting must never decide whether an alert exists
            log.warning("ioc_whitelist_hit_count_failed", error=str(exc))
        log.info("alert_whitelisted", rule=rule_match["title"], values=[v for _, v in silenced])
        return None

    # Deduplication: bump duplicate_count on existing open alert instead of creating new one
    from datetime import timedelta
    dedup_window = datetime.now(timezone.utc) - timedelta(minutes=30)
    async with AsyncSessionLocal() as db:
        from sqlalchemy import or_
        dedup_q = (
            select(Alert)
            .where(Alert.title == rule_match["title"])
            .where(Alert.group_id == group_id)
            .where(Alert.status.in_(OPEN_STATUSES))
            .where(Alert.created_at >= dedup_window)
        )
        if source_ip:
            dedup_q = dedup_q.where(Alert.source_ip == source_ip)
        elif hostname:
            dedup_q = dedup_q.where(Alert.hostname == hostname)
        # only into an alert at least as severe: one rule can alert at two levels
        # (a web payload answered 404 is one lower than the same payload answered
        # 200), and the stronger one must not vanish into the weaker one's count
        dedup_q = dedup_q.where(Alert.severity.in_(dedup_severities(rule_match["level"])))
        existing = (await db.execute(dedup_q.limit(1))).scalar_one_or_none()
        if existing:
            existing.duplicate_count = (existing.duplicate_count or 0) + 1
            await db.commit()
            log.info("alert_deduplicated", title=rule_match["title"],
                     existing_id=str(existing.id), count=existing.duplicate_count)
            return existing.id

    techniques = mitre_from_tags(rule_match.get("mitre_tags") or [])
    initial_status = "new" if await _should_ai_investigate(rule_match["level"]) else BELOW_THRESHOLD
    async with AsyncSessionLocal() as db:
        alert = Alert(
            title=rule_match["title"],
            severity=rule_match["level"],
            status=initial_status,
            rule_id=_as_uuid(rule_match.get("rule_db_id")),
            event_id=event_id,
            agent_id=agent_id,
            group_id=group_id,
            source_ip=source_ip,
            hostname=hostname,
            mitre_techniques=techniques,
            kill_chain_stage=stage_for_techniques(techniques) if techniques else None,
            context=_trusted_context(alert_context(rule_match), trusted_hits),
        )
        db.add(alert)
        await db.flush()

        # capture id before commit so it's safe to use after session closes
        alert_id: uuid.UUID = alert.id
        created_at = alert.created_at or datetime.now(timezone.utc)

        payload = {
            "alert_id": str(alert_id),
            "title": rule_match["title"],
            "severity": rule_match["level"],
            "source_ip": source_ip,
            "hostname": hostname,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

        result = await db.execute(
            select(WebhookConfig).where(
                WebhookConfig.is_enabled == True,
                (WebhookConfig.group_id == None) | (WebhookConfig.group_id == group_id)
            )
        )
        webhooks = result.scalars().all()
        for webhook in webhooks:
            db.add(WebhookDelivery(
                alert_id=alert_id,
                webhook_config_id=webhook.id,
                payload=payload,
                status="pending",
                attempts=0,
            ))

        await db.commit()

    from worker import alert_iocs
    await alert_iocs.index_new_alert(
        alert_iocs.AlertMeta(alert_id=str(alert_id), group_id=group_id, severity=rule_match["level"],
                             hostname=hostname, agent_id=str(agent_id) if agent_id else None,
                             rule_title=rule_match["title"], created_at=created_at),
        source_ip, fields,
    )

    # Unified host/user risk (worker/worker/entity_risk.py) — best-effort
    try:
        from worker import entity_risk
        await entity_risk.record(alert_id=alert_id, rule_match=rule_match, techniques=techniques,
                                 group_id=group_id, hostname=hostname, user=user, agent_id=agent_id,
                                 sessions=AsyncSessionLocal)
    except Exception as _risk_exc:
        log.warning("entity_risk_failed", alert_id=str(alert_id), error=str(_risk_exc))

    # Publish to Redis for WebSocket broadcast (best-effort)
    try:
        redis = await get_redis()
        await redis.publish("ws:alerts", json.dumps({
            "type": "new_alert",
            "id": str(alert_id),
            "title": rule_match["title"],
            "severity": rule_match["level"],
            "source_ip": source_ip,
            "hostname": hostname,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }))
    except Exception:
        pass

    # Push to AI analysis queue — gated by the configurable ai_min_severity setting
    try:
        redis = await get_redis()
        risk = await _get_entity_risk_max(source_ip, hostname)
        if await _should_ai_investigate(rule_match["level"]):
            await mark_queued(redis, str(alert_id))
            await redis.rpush(AI_ANALYSIS_QUEUE, json.dumps({
                "alert_id": str(alert_id),
                "title": rule_match["title"],
                "severity": rule_match["level"],
                "source_ip": source_ip,
                "hostname": hostname,
                "decoded_fields": fields,
                "group_id": group_id,
            }, default=str))
            log.info("ai_queued", alert_id=str(alert_id),
                     severity=rule_match["level"], entity_risk=round(risk, 2))
        else:
            log.info("ai_gate_blocked", alert_id=str(alert_id),
                     severity=rule_match["level"], entity_risk=round(risk, 2))
    except Exception as exc:
        log.error("ai_queue_push_failed", alert_id=str(alert_id), error=str(exc))

    try:
        await run_soar_playbooks(
            alert_id=alert_id,
            rule_match=rule_match,
            source_ip=source_ip,
            hostname=hostname,
            user_name=user,
            group_id=group_id,
            event="alert.created",
        )
    except Exception as exc:
        log.error("soar_dispatch_failed", error=str(exc))

    try:
        await send_alert_email(
            title=rule_match["title"],
            severity=rule_match["level"],
            source_ip=source_ip,
            hostname=hostname,
        )
    except Exception as exc:
        log.error("email_dispatch_failed", error=str(exc))

    return alert_id


async def dispatch_case_webhooks(
    case_id: str,
    title: str,
    severity: str,
    description: str,
    group_id: str,
    alert_id: uuid.UUID | None,
) -> None:
    """Queue webhook deliveries for an AI-created case."""
    if not alert_id:
        return
    from worker.models import WebhookConfig, WebhookDelivery
    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(WebhookConfig).where(
                WebhookConfig.is_enabled == True,
                (WebhookConfig.group_id == None) | (WebhookConfig.group_id == group_id)
            )
        )
        webhooks = result.scalars().all()
        if not webhooks:
            return
        payload = {
            "event": "case_created",
            "case_id": case_id,
            "title": title,
            "severity": severity,
            "description": description[:500] if description else "",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "alert_id": str(alert_id),
        }
        for webhook in webhooks:
            db.add(WebhookDelivery(
                alert_id=alert_id,
                webhook_config_id=webhook.id,
                payload=payload,
                status="pending",
                attempts=0,
            ))
        await db.commit()
