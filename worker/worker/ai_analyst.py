# worker/worker/ai_analyst.py
"""
AI SOC L1 Analyst — aktif mentriage setiap alert, bukan hanya memfilter.

Alur per alert:
1. TI enrichment (best-effort, tidak berhenti jika gagal)
2. Groq L1 triage → verdict: escalate | create_case | monitor | false_positive
3. Tulis triage notes langsung ke alert (AlertNote)
4. Acknowledge alert (update status + acknowledged_at)
5. Handle verdict:
   - escalate/create_case : cek duplicate case → link atau buat baru → campaign analyzer
   - monitor              : cukup acknowledge + notes
   - false_positive       : close alert + tulis alasan
"""
import asyncio
import json
import re
import uuid
from datetime import datetime, timezone, timedelta
from typing import Optional

import structlog
from sqlalchemy import select, update

from worker.database import AsyncSessionLocal
from worker.models import Alert, AlertNote, Case, CaseNote, ThreatHunt
from worker.llm_client import analyze_alert_with_ai
from worker.alert_manager import dispatch_case_webhooks
from worker.settings_cache import get_setting
from worker.autonomous_trigger import schedule_enqueue
from worker.ti.config import TIConfig
from worker.ti.aggregator import EnrichmentAggregator
from worker.ti.mitre import suggest_mitre, stage_for_techniques
from worker.campaign_analyzer import analyze_campaign
from worker.searxng_client import search_threat_intel
from worker.ninerouter_search import search_via_9router
from worker.web_fetch import fetch_page_text
from worker.fleet_correlation import check_fleet_spread, LOOKBACK_HOURS as FLEET_LOOKBACK_HOURS
from worker.rag import retrieve_similar_cases, retrieve_sop_context, retrieve_feedback_context
from worker.knowledge import retrieve_for_alert
from worker.soar_engine import run_soar_playbooks
from worker.soar.case_outbox import CaseEvent, enqueue_case_event
from worker import case_assign

log = structlog.get_logger()

_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_SEVERITY_NAMES = ["info", "low", "medium", "high", "critical"]


def _escalate_severity(base: str, overall_risk: float) -> str:
    idx = _SEVERITY_ORDER.get(base.lower(), 2)
    if overall_risk >= 0.75:
        idx = min(4, idx + 2)
    elif overall_risk >= 0.45:
        idx = min(4, idx + 1)
    return _SEVERITY_NAMES[idx]


async def _build_ti_config() -> TIConfig:
    return TIConfig(
        virustotal_api_key=await get_setting("virustotal_api_key"),
        abuseipdb_api_key=await get_setting("abuseipdb_api_key"),
        otx_api_key=await get_setting("otx_api_key"),
        greynoise_api_key=await get_setting("greynoise_api_key"),
        shodan_api_key=await get_setting("shodan_api_key"),
        searxng_url=await get_setting("searxng_url", "http://searxng:8080"),
    )


_FIELD_SYNTAX = re.compile(
    r"\b(?:src_ip|source_ip|dst_ip|dest_ip|dest_host|uri|url|hostname|host|agent_id|"
    r"index|source\.ip|destination\.ip|http\.request\.uri|user\.name|event\.action)\b"
    r"\s*(?:[:=]|\bCONTAINS\b|\bLIKE\b|\bMATCH\b)",
    re.I,
)
_PRIVATE_IP = re.compile(
    r"\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168|127|169\.254|192\.0\.2|198\.51\.100|203\.0\.113)\.\d{1,3}(?:\.\d{1,3})?\b"
)
_OUR_HOSTNAMES = re.compile(r"\bagent-demo\b", re.I)
_SPLUNK_PIPE = re.compile(r"\|\s*(?:stats|table|eval|dedup|sort)\b", re.I)


def _is_internal_query(query: str) -> bool:
    return bool(
        not query
        or _FIELD_SYNTAX.search(query)
        or _PRIVATE_IP.search(query)
        or _OUR_HOSTNAMES.search(query)
        or _SPLUNK_PIPE.search(query)
    )


def _derive_public_query(*parts: Optional[str]) -> Optional[str]:
    """Build a public-safe query from an alert's own description.

    Used when the model supplies only telemetry filters: the alert title and
    MITRE technique are always safe to search for and still describe the threat,
    so the analyst gets research instead of silence.
    """
    chunks: list[str] = []
    for part in parts:
        if not part:
            continue
        text = _PRIVATE_IP.sub(" ", str(part))
        text = _OUR_HOSTNAMES.sub(" ", text)
        text = _FIELD_SYNTAX.sub(" ", text)
        text = _SPLUNK_PIPE.sub(" ", text)
        text = re.sub(r"[^\w\s\-/.:]", " ", text)
        text = " ".join(text.split())
        if text:
            chunks.append(text[:90])
    if not chunks:
        return None
    derived = " ".join(chunks)
    return derived if not _is_internal_query(derived) else None


def _sanitize_search_query(query: str) -> str | None:
    """Return the query if it is usable as a public web search, else None.

    The model sometimes expresses local telemetry as a query over our own
    fields ("src_ip=203.0.113.19 AND uri=*.env*", "index=auth host=agent-demo",
    "| stats count by user"). Those are correct for analysis but the public
    search backend rejects them as internal lookups, so they are discarded here
    and _run_ai_searches falls back to a query derived from the alert itself.
    """
    if not query:
        return None
    if _is_internal_query(query):
        return None
    return " ".join(query.split()) or None


async def _run_ai_searches(
    alert_id: str,
    case_id: Optional[str],
    search_queries: list[str],
    *,
    alert_title: Optional[str] = None,
    mitre_techniques: Optional[list[str]] = None,
) -> None:
    """
    Jalankan SearXNG dengan query yang dipilih AI sendiri,
    lalu tambahkan hasilnya ke alert note (dan case note jika ada).
    """
    queries = [_sanitize_search_query(q) for q in (search_queries or [])]
    queries = [q for q in queries if q]

    if not queries:
        derived = _derive_public_query(alert_title, (mitre_techniques or [None])[0])
        if derived:
            queries = [derived]
            log.info("ai_search_query_derived", alert_id=alert_id, query=derived)
        else:
            log.info("ai_search_no_usable_query", alert_id=alert_id)
            return
    else:
        skipped = len(search_queries) - len(queries)
        if skipped:
            log.info("ai_search_queries_filtered", alert_id=alert_id, kept=len(queries), dropped=skipped)

    all_results = []
    for safe_query in queries[:3]:
        # Prefer 9router's /v1/search (multi-provider auto-fallback if a
        # search-combo is configured); fall back to direct SearXNG on failure.
        results = await search_via_9router(safe_query, num_results=4)
        if not results:
            results = await search_threat_intel(safe_query, num_results=4)
        if results:
            all_results.append((safe_query, results))
        await asyncio.sleep(0.5)

    if not all_results:
        return

    # Susun catatan dari hasil pencarian
    lines = ["## 🔎 AI Web Research"]
    lines.append("*Query chosen by the AI based on alert context.*\n")
    for query, results in all_results:
        lines.append(f"**Query:** `{query}`")
        for idx, r in enumerate(results[:3]):
            title = r.get("title", "")
            url = r.get("url", "")
            content = r.get("content", "")[:250]
            # Actually browse the top result instead of relying on the
            # search engine's short snippet — gives the analyst (and the
            # RAG index, via case notes) the real advisory/bulletin text.
            if idx == 0 and url:
                page_text = await fetch_page_text(url)
                if page_text:
                    content = page_text
            lines.append(f"- **{title}**")
            if content:
                lines.append(f"  {content}")
            if url:
                lines.append(f"  🔗 {url}")
        lines.append("")

    search_note = "\n".join(lines)

    # Tulis ke alert note
    await _write_alert_note(alert_id, search_note)

    # Juga tambahkan ke case note jika ada case
    if case_id:
        try:
            async with AsyncSessionLocal() as db:
                note = CaseNote(
                    case_id=uuid.UUID(case_id),
                    author_id=None,
                    content=search_note,
                    is_ai_generated=True,
                )
                db.add(note)
                await db.commit()
        except Exception as exc:
            log.warning("search_case_note_failed", case_id=case_id, error=str(exc))

    log.info("ai_searches_completed",
             alert_id=alert_id,
             query_count=len(all_results),
             queries=[q for q, _ in all_results])


async def _write_alert_note(alert_id: str, content: str) -> None:
    """Tulis catatan triage AI langsung ke alert. No-op jika alert_id kosong (misal UEBA)."""
    if not alert_id:
        return
    try:
        async with AsyncSessionLocal() as db:
            note = AlertNote(
                alert_id=uuid.UUID(alert_id),
                author_id=None,
                content=content,
            )
            db.add(note)
            await db.commit()
    except Exception as exc:
        log.warning("alert_note_write_failed", alert_id=alert_id, error=str(exc))


async def _tag_alert_with_mitre(alert_id: str, mitre_techniques: list[str]) -> None:
    """Persist AI-derived MITRE techniques + kill-chain stage onto the alert row.

    Written for every triage verdict (not just case-creating ones) so the
    case attack-graph timeline can place every related alert in its lane,
    including ones that ended up monitor/false_positive.
    """
    if not alert_id or not mitre_techniques:
        return
    try:
        async with AsyncSessionLocal() as db:
            alert = await db.get(Alert, uuid.UUID(alert_id))
            if alert:
                # keep the detecting rule's techniques; the AI's entry wins per technique id
                ai_ids = {str(t).split(":")[0].strip().upper() for t in mitre_techniques}
                kept = [t for t in (alert.mitre_techniques or [])
                        if str(t).split(":")[0].strip().upper() not in ai_ids]
                alert.mitre_techniques = list(mitre_techniques) + kept
                alert.kill_chain_stage = stage_for_techniques(alert.mitre_techniques)
                await db.commit()
    except Exception as exc:
        log.warning("alert_mitre_tag_failed", alert_id=alert_id, error=str(exc))


async def _set_alert_verdict(alert_id: str, verdict: str) -> None:
    """Stash the AI's verdict on the alert row itself so it survives past
    triage (used by the /feedback endpoint to know what the AI actually
    decided when an analyst rates it later)."""
    if not alert_id:
        return
    try:
        async with AsyncSessionLocal() as db:
            alert = await db.get(Alert, uuid.UUID(alert_id))
            if alert:
                alert.ai_verdict = verdict
                await db.commit()
    except Exception as exc:
        log.warning("set_alert_verdict_failed", alert_id=alert_id, error=str(exc))


# A new case lists at most this many related open cases in its note, and
# back-links only the newest RELATED_BACKLINK_MAX of them (see _create_case).
RELATED_NOTE_MAX = 10
RELATED_BACKLINK_MAX = 5

UEBA_CONTEXT_ANOMALIES = 5
UEBA_CONTEXT_RELATED_HOURS = 24


async def _ueba_context(fields: dict, group_id: str) -> str:
    """Summarise a UEBA entity's behaviour history for the L1 triage prompt:
    risk trend, recent anomalies with their reasons, what is normal for it,
    and other alerts on the same entity in the last 24h."""
    from worker.models import UebaAnomaly, UebaEntityScore

    entity_type = fields.get("ueba_entity_type")
    entity_value = fields.get("ueba_entity_value")
    if not entity_type or not entity_value:
        return ""
    since = datetime.now(timezone.utc) - timedelta(hours=UEBA_CONTEXT_RELATED_HOURS)
    lines = [f"Entity: {entity_type} {entity_value}"]

    async with AsyncSessionLocal() as db:
        score = await db.get(UebaEntityScore, (entity_type, entity_value))
        anomalies = (await db.execute(
            select(UebaAnomaly)
            .where(UebaAnomaly.entity_type == entity_type, UebaAnomaly.entity_value == entity_value)
            .order_by(UebaAnomaly.detected_at.desc())
            .limit(UEBA_CONTEXT_ANOMALIES)
        )).scalars().all()
        related_q = select(Alert.title, Alert.severity, Alert.created_at).where(
            Alert.created_at >= since, Alert.group_id == group_id, ~Alert.title.like("[UEBA]%"),
        )
        if entity_type == "ip":
            related_q = related_q.where(Alert.source_ip == entity_value)
        else:
            related_q = related_q.where(Alert.title.ilike(f"%{entity_value}%"))
        related = (await db.execute(related_q.order_by(Alert.created_at.desc()).limit(8))).all()

    if score:
        lines.append(f"Risk score {score.risk_score:.0f}/100, {score.anomaly_count} anomalies recorded, "
                     f"last seen {score.last_seen_at:%Y-%m-%d %H:%M} UTC" if score.last_seen_at else
                     f"Risk score {score.risk_score:.0f}/100, {score.anomaly_count} anomalies recorded")
        profile = score.feature_profile or {}
        if profile.get("_n"):
            normal = ", ".join(
                f"{k} ~{v['median']}" for k, v in profile.items()
                if isinstance(v, dict) and "median" in v
            )
            lines.append(f"Its own normal over {profile['_n']} hourly snapshots: {normal}")
        else:
            lines.append("No per-entity baseline yet (compared against all entities)")
    if anomalies:
        lines.append("Recent anomalies (newest first):")
        for a in anomalies:
            why = "; ".join(r.get("text", "") for r in (a.reasons or [])[:2]) or "no explanation stored"
            lines.append(f"  - {a.detected_at:%m-%d %H:%M} risk {a.risk_score:.0f}: {why}")
    if related:
        lines.append(f"Other alerts on this entity in the last {UEBA_CONTEXT_RELATED_HOURS}h:")
        lines.extend(f"  - [{sev}] {title} ({ts:%m-%d %H:%M})" for title, sev, ts in related)
    else:
        lines.append(f"No other alerts on this entity in the last {UEBA_CONTEXT_RELATED_HOURS}h")
    return "\n".join(lines)[:2500]


async def _record_ueba_outcome(alert_id: str, verdict: str, notes: str, case_id: str | None) -> None:
    """Write the AI verdict back onto the UEBA anomaly that raised this alert;
    a no-op for alerts that didn't come from UEBA."""
    from worker.models import UebaAnomaly
    if not alert_id:
        return
    async with AsyncSessionLocal() as db:
        await db.execute(
            update(UebaAnomaly)
            .where(UebaAnomaly.alert_id == uuid.UUID(alert_id))
            .values(ai_narrative=notes or None, ai_action=verdict,
                    case_id=uuid.UUID(str(case_id)) if case_id else None)
        )
        await db.commit()


async def _update_alert_status(alert_id: str, status: str) -> None:
    """Update status alert + set acknowledged_at jika belum di-set. No-op jika alert_id kosong."""
    if not alert_id:
        return
    try:
        async with AsyncSessionLocal() as db:
            alert = await db.get(Alert, uuid.UUID(alert_id))
            if alert:
                alert.status = status
                if not alert.acknowledged_at:
                    alert.acknowledged_at = datetime.now(timezone.utc)
                if status in ("closed", "resolved"):
                    alert.resolved_at = datetime.now(timezone.utc)
                await db.commit()
    except Exception as exc:
        log.warning("alert_status_update_failed", alert_id=alert_id, error=str(exc))


def _case_family(case: Case) -> str:
    """A case's attack family; cases made before families existed are classified by title."""
    from worker.case_grouping import attack_family
    ioc = case.ioc_data or {}
    return ioc.get("attack_family") or attack_family([], ioc.get("threat_type"), case.title)


# ─── Campaign cases (worker/case_grouping.py) ────────────────────
# A case is one attacker's campaign, keyed by the IOCs it uses; hosts are the
# assets it touched. Cases stay joinable only while open
# and touched within case_ioc_window_days.

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _case_keys(case: Case) -> set[str]:
    """A case's campaign keys; cases from before keys existed use their public source IP."""
    from worker.case_grouping import is_public_ip
    ioc = case.ioc_data or {}
    keys = set(ioc.get("ioc_keys") or [])
    if not keys and is_public_ip(ioc.get("source_ip")):
        keys.add(f"ip:{ioc['source_ip']}")
    return keys


def _case_hosts(case: Case) -> list[str]:
    ioc = case.ioc_data or {}
    hosts = list(ioc.get("affected_hosts") or [])
    if ioc.get("hostname") and ioc["hostname"] not in hosts:
        hosts.insert(0, ioc["hostname"])
    return hosts


async def _active_campaign_cases(group_id: str) -> list[Case]:
    try:
        days = max(1, int(await get_setting("case_ioc_window_days", "7") or 7))
    except ValueError:
        days = 7
    since = datetime.now(timezone.utc) - timedelta(days=days)
    async with AsyncSessionLocal() as db:
        rows = (await db.execute(select(Case).where(
            Case.group_id == group_id,
            Case.status == "open", Case.updated_at >= since,
        ).order_by(Case.updated_at))).scalars().all()  # oldest first: related_cases ends with the newest
    return [c for c in rows if not (c.ioc_data or {}).get("digest") and not (c.ioc_data or {}).get("merged_into")]


async def _find_campaign_case(keys: list[str], hostname: Optional[str], group_id: str) -> tuple[Optional[str], list[str]]:
    """(case to join, other cases to merge into it).

    With campaign keys: the oldest active case sharing any key — on any host —
    and every other one sharing a key gets merged into it. Without keys (a
    local alert: privilege escalation, persistence, …) the alert belongs to the
    campaign already on that host: the most recently active one."""
    cases = await _active_campaign_cases(group_id)
    if keys:
        hits = sorted((c for c in cases if _case_keys(c) & set(keys)), key=lambda c: c.created_at)
        return (str(hits[0].id), [str(c.id) for c in hits[1:]]) if hits else (None, [])
    if hostname:
        # A host-only join has no attacker IOC behind it, so it is bounded by
        # the case's age too: every joined alert refreshes updated_at, and
        # without this a case opened weeks ago kept swallowing every alert on
        # its host. Later alerts start a new case, linked to this one.
        opened_after = datetime.now(timezone.utc) - timedelta(days=await _host_campaign_days())
        hits = sorted((c for c in cases if hostname in _case_hosts(c) and _aware(c.created_at) >= opened_after),
                      key=lambda c: c.updated_at, reverse=True)
        if hits:
            return str(hits[0].id), []
    return None, []


async def _host_campaign_days() -> int:
    try:
        return max(1, int(await get_setting("case_host_campaign_days", "3") or 3))
    except ValueError:
        return 3


def _aware(t: datetime) -> datetime:
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


async def _related_open_cases(source_ip: Optional[str], hostname: Optional[str], group_id: str) -> list[dict]:
    """Other campaigns on the same host: a different attacker on the same victim
    gets its own case, linked to these."""
    if not hostname:
        return []
    return [{"case_id": str(c.id), "family": _case_family(c), "title": c.title}
            for c in await _active_campaign_cases(group_id) if hostname in _case_hosts(c)]


async def _join_campaign_case(
    case_id: str, alert_id: str, title: str, triage_notes: str, severity: str,
    family: Optional[str], keys: list[str], hostname: Optional[str], merge: Optional[list[str]] = None,
) -> dict:
    """Add an alert to a campaign case: new host and IOCs, kill-chain stage,
    severity, merging other cases that share its IOCs. Returns
    {"escalated": bool, "new_host": bool}."""
    from worker.case_grouping import further_stage, raises_to_critical

    async with AsyncSessionLocal() as db:
        case = (await db.execute(select(Case).where(
            Case.id == uuid.UUID(case_id), Case.status == "open",
        ).with_for_update())).scalar_one_or_none()
        if case is None:
            return {"escalated": False, "new_host": False}
        if alert_id:
            incoming_alert = await db.get(Alert, uuid.UUID(alert_id))
            if incoming_alert is None or incoming_alert.group_id != case.group_id:
                return {"escalated": False, "new_host": False}
        ioc = dict(case.ioc_data or {})
        all_keys, hosts = _case_keys(case), _case_hosts(case)
        families = set(ioc.get("families_seen") or [_case_family(case)])
        related = list(ioc.get("related_cases") or [])
        stage_before = ioc.get("attack_family") or _case_family(case)
        lines: list[str] = []

        for other_id in merge or []:
            other = await db.get(Case, uuid.UUID(other_id))
            if other is None or str(other.id) == case_id or other.group_id != case.group_id or other.status != "open":
                continue
            shared = sorted(_case_keys(other) & set(keys))
            other_ioc = dict(other.ioc_data or {})
            if other.assignee_id or other.status != "open":
                # an analyst is on it: link both ways instead of closing their case
                related.append(str(other.id))
                other_ioc["related_cases"] = sorted({*(other_ioc.get("related_cases") or []), case_id})
                other.ioc_data = other_ioc
                lines.append(f"Linked case **{other.title}**: it shares {', '.join(shared)} but is being worked on.")
                continue
            all_keys |= _case_keys(other)
            hosts += [h for h in _case_hosts(other) if h not in hosts]
            families |= set(other_ioc.get("families_seen") or [_case_family(other)])
            stage_before = further_stage(stage_before, other_ioc.get("attack_family") or _case_family(other))
            other.status = "resolved"
            other.ioc_data = {**other_ioc, "merged_into": case_id}
            db.add(CaseNote(case_id=other.id, author_id=None, is_ai_generated=True,
                            content=f"**Merged** into case **{case.title}** ({case_id}): same campaign, "
                                    f"shared {', '.join(shared)}."))
            lines.append(f"Merged case **{other.title}** ({other.id}): it shared {', '.join(shared)}.")

        new_host = bool(hostname) and hostname not in hosts
        if new_host:
            hosts.append(hostname)
            lines.append(f"New affected host: **{hostname}** ({len(hosts)} hosts in this campaign).")
        new_keys = sorted(set(keys) - all_keys)
        if new_keys:
            lines.append(f"New indicators: {', '.join(new_keys)}.")
        stage = further_stage(stage_before, family)
        if stage != stage_before:
            lines.append(f"Kill-chain stage advanced: {stage_before} → **{stage}**"
                         + (f" on {hostname}." if hostname else "."))

        escalated = bool(family) and raises_to_critical(family, families) and case.severity != "critical"
        new_severity = "critical" if escalated else max(
            (case.severity, severity), key=lambda s: _SEVERITY_RANK.get(s, 0))
        if escalated:
            case.escalated_at = datetime.now(timezone.utc)
            if not case.title.startswith("🚨"):
                case.title = "🚨 [ESCALATED] " + case.title.removeprefix("[AI] ")
            lines.append("**Escalated to critical:** the attacker moved past credential/initial access.")

        ioc.update({
            "ioc_keys": sorted(all_keys | set(keys)),
            "affected_hosts": hosts,
            "families_seen": sorted(families | ({family} if family else set())),
            "attack_family": stage,
        })
        if related:
            ioc["related_cases"] = sorted(set(related))
        case.ioc_data = ioc
        case.severity = new_severity
        case.ai_reasoning = triage_notes
        case.updated_at = datetime.now(timezone.utc)
        if alert_id and str(case.alert_id) != alert_id:
            await enqueue_case_event(db, CaseEvent(case.id, case.group_id, "case.alert_linked", uuid.UUID(alert_id)))
        details = "\n".join(f"- {line}" for line in lines)
        db.add(CaseNote(
            case_id=case.id, author_id=None, is_ai_generated=True,
            content=(f"**[AI L1] New alert linked to this case**\n\n"
                     f"Alert: [{title}](/alerts/{alert_id}) | Severity: {severity}" + (f" | Host: {hostname}" if hostname else "")
                     + (f"\n\n{details}" if details else "")
                     + f"\n\n**Triage notes:**\n{triage_notes}"),
        ))
        await db.commit()
    log.info("alert_joined_campaign_case", case_id=case_id, alert_id=alert_id, new_host=new_host,
             escalated=escalated, merged=len(merge or []))
    return {"escalated": escalated, "new_host": new_host}


async def _alert_tags(alert_id: str) -> list[str]:
    """The firing rule's tags (attack.* tactics/techniques), kept on the alert's context."""
    try:
        async with AsyncSessionLocal() as db:
            alert = await db.get(Alert, uuid.UUID(alert_id))
            return list(((alert.context or {}) if alert else {}).get("tags") or [])
    except (ValueError, TypeError):
        return []


async def _web_auto_block(alert_id, group_id, title, verdict, fields, enrichment, threat_type=None) -> None:
    try:
        from worker.webblock_auto import maybe_block
        await maybe_block(alert_id, group_id, title, verdict, fields, enrichment,
                          tags=await _alert_tags(alert_id), threat_type=threat_type)
    except Exception:
        log.exception("webblock_auto_failed", alert_id=alert_id)


BRUTEFORCE_DIGEST_MAX_SOURCES = 500


async def _add_to_bruteforce_digest(
    alert_id: str, title: str, source_ip: Optional[str], hostname: Optional[str],
    group_id: str, severity: str,
) -> Optional[str]:
    """One open case per group per day collects failed-only brute force from the internet."""
    day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    key = f"bruteforce:{day}"
    async with AsyncSessionLocal() as db:
        q = select(Case).where(Case.group_id == group_id, Case.created_by_ai == True, Case.status == "open",
                               Case.ioc_data["digest"].astext == key).with_for_update()
        case = (await db.execute(q)).scalars().first()
        if case is None:
            case = Case(
                title=f"[AI] Internet brute force — {day}",
                description=("Failed password guessing from public addresses, collected into one case for the day. "
                             "Nothing here has succeeded; a successful login after brute force raises its own case."),
                severity="medium", status="open", created_by_ai=True, group_id=group_id,
                ioc_data={"digest": key, "attack_family": "credential_access", "threat_type": "brute_force",
                          "sources": {}, "hosts": []},
            )
            db.add(case)
            await db.flush()
            await enqueue_case_event(db, CaseEvent(case.id, case.group_id, "case.created", case.alert_id))
            await case_assign.assign(db, case, CaseNote)
        ioc = dict(case.ioc_data or {})
        sources = dict(ioc.get("sources") or {})
        first_time = source_ip not in sources
        if source_ip and (not first_time or len(sources) < BRUTEFORCE_DIGEST_MAX_SOURCES):
            sources[source_ip] = sources.get(source_ip, 0) + 1
        hosts = list(ioc.get("hosts") or [])
        if hostname and hostname not in hosts:
            hosts.append(hostname)
        ioc.update(sources=sources, hosts=hosts)
        case.ioc_data = ioc
        case.title = f"[AI] Internet brute force — {day} ({len(sources)} sources, {len(hosts)} hosts)"
        if first_time:  # a note per new source; repeats only count
            db.add(CaseNote(case_id=case.id, author_id=None, is_ai_generated=True,
                            content=f"**{source_ip}** → {hostname or 'unknown host'}: {title} ({severity})"))
        await db.commit()
        log.info("bruteforce_digest_updated", case_id=str(case.id), source_ip=source_ip, alert_id=alert_id)
        return str(case.id)


async def _check_and_note_fleet_spread(
    case_id: str,
    title: str,
    group_id: str,
    hostname: Optional[str],
) -> None:
    """Check if this same alert also fired on other hosts recently, and if
    so, write a note so the analyst knows this isn't an isolated incident."""
    try:
        spread = await check_fleet_spread(title, group_id, hostname)
        if not spread:
            return
        hosts_list = "\n".join(f"- {h}" for h in spread["hostnames"])
        remainder = spread["host_count"] - len(spread["hostnames"])
        if remainder > 0:
            hosts_list += f"\n- …and {remainder} more"
        verdict_line = (
            "This looks like a coordinated or automated campaign across the fleet, not an isolated incident."
            if spread["host_count"] >= 3
            else "Worth checking whether these hosts share a common cause (same exposed service, same leaked credentials, etc)."
        )
        note_content = (
            f"## 🌐 Fleet-Wide Check\n\n"
            f"This same alert (**{title}**) also fired on **{spread['host_count']} other host(s)** "
            f"in the last {FLEET_LOOKBACK_HOURS}h:\n\n{hosts_list}\n\n{verdict_line}"
        )
        async with AsyncSessionLocal() as db:
            db.add(CaseNote(case_id=uuid.UUID(case_id), author_id=None, content=note_content, is_ai_generated=True))
            await db.commit()
        log.info("fleet_spread_detected", case_id=case_id, title=title, host_count=spread["host_count"])
    except Exception as exc:
        log.warning("fleet_spread_check_failed", case_id=case_id, error=str(exc))


async def _create_case_from_verdict(
    alert_id: str,
    title: str,
    severity: str,
    verdict: str,
    analysis: dict,
    enrichment,
    group_id: str,
    family: Optional[str] = None,
    hostname: Optional[str] = None,
    related: Optional[list[dict]] = None,
    keys: Optional[list[str]] = None,
) -> Optional[str]:
    """Buat case baru dari hasil triage: a new campaign, keyed by `keys`."""
    from worker.case_grouping import raises_to_critical
    related = related or []
    triage_notes = analysis.get("triage_notes", "")
    mitre = analysis.get("mitre_techniques", [])
    actions = analysis.get("immediate_actions", [])
    confidence = analysis.get("confidence", 0.0)
    threat_type = analysis.get("threat_type", "other")

    ioc_data: dict = {
        "threat_type": threat_type,
        "mitre_techniques": mitre,
        "verdict": verdict,
    }
    if enrichment:
        ioc_data["source_ip"] = getattr(enrichment, "source_ip", None)
        ioc_data["extracted_iocs"] = [
            {"type": i.type.value, "value": i.value}
            for i in enrichment.iocs[:20]
        ]
        ioc_data["overall_risk"] = enrichment.overall_risk
    if hostname:
        ioc_data["hostname"] = hostname
        ioc_data["affected_hosts"] = [hostname]
    ioc_data["ioc_keys"] = sorted(set(keys or []))
    if family:
        ioc_data["attack_family"] = family
        ioc_data["families_seen"] = [family]
    if related:
        ioc_data["related_cases"] = [r["case_id"] for r in related]
    # e.g. persistence on a host whose open case is password guessing: the guessing worked
    escalated = bool(family) and raises_to_critical(family, {r["family"] for r in related})
    if escalated:
        severity = "critical"

    search_intel: dict = {}
    if enrichment and enrichment.provider_bullets:
        non_searx = [b for b in enrichment.provider_bullets if not b.startswith("searxng:")][:10]
        search_intel["ti_bullets"] = non_searx
        if enrichment.overall_risk > 0:
            search_intel["ti_risk"] = enrichment.overall_risk

    # Different prefix for escalate vs create_case
    prefix = "🚨 [ESCALATED]" if verdict == "escalate" or escalated else "[AI]"
    case_status = "open"

    async with AsyncSessionLocal() as db:
        try:
            alert_uuid = uuid.UUID(alert_id) if alert_id else None
        except ValueError:
            alert_uuid = None
        case = Case(
            title=f"{prefix} {title}",
            description=triage_notes,
            severity=severity,
            status=case_status,
            alert_id=alert_uuid,
            ai_reasoning=triage_notes,
            ai_confidence=confidence,
            ioc_data=ioc_data,
            search_intel=search_intel,
            created_by_ai=True,
            group_id=group_id,
        )
        db.add(case)
        await db.flush()
        await enqueue_case_event(db, CaseEvent(case.id, case.group_id, "case.created", case.alert_id))

        # Bangun note lengkap dari perspektif L1 analyst
        ti_section = ""
        if enrichment and enrichment.provider_bullets:
            bullets = [b for b in enrichment.provider_bullets if not b.startswith("searxng:")][:8]
            if bullets:
                ti_section = "\n\n**Threat Intel:**\n" + "\n".join(f"- {b}" for b in bullets)
            if enrichment.overall_risk > 0:
                ti_section += f"\n\n**TI Risk Score:** {enrichment.overall_risk:.2f}"

        mitre_section = ""
        if mitre:
            mitre_section = "\n\n**MITRE ATT&CK:**\n" + "\n".join(f"- {t}" for t in mitre)

        actions_section = ""
        if actions:
            actions_section = "\n\n**Immediate Actions:**\n" + "\n".join(f"- {a}" for a in actions)

        verdict_label = "🚨 ESCALATED — Needs L2 attention NOW" if verdict == "escalate" else "📋 Case created for L2 review"

        note_content = (
            f"## AI SOC L1 Analyst — Triage Report\n\n"
            f"**Verdict:** {verdict_label}\n"
            f"**Confidence:** {confidence:.0%}\n"
            f"**Threat Type:** {threat_type}\n\n"
            f"**Investigation Notes:**\n{triage_notes}"
            f"{ti_section}{mitre_section}{actions_section}"
        )

        note = CaseNote(
            case_id=case.id,
            author_id=None,
            content=note_content,
            is_ai_generated=True,
        )
        db.add(note)
        # One summary note here and a back-link on only the newest related cases:
        # a busy host has hundreds of open cases, and two notes per related case
        # (one here, one there) grew case_notes quadratically (~1,400 notes per
        # new case, ~800 notes per case) and made every case page slow. The full
        # list stays in ioc_data["related_cases"].
        if related:
            new_label = (family or "other").replace("_", " ")
            labels = sorted({r["family"].replace("_", " ") for r in related})
            listed = "\n".join(f"- [{r['title']}](/cases/{r['case_id']}) ({r['family'].replace('_', ' ')})"
                               for r in related[::-1][:RELATED_NOTE_MAX])  # newest first
            more = len(related) - RELATED_NOTE_MAX
            db.add(CaseNote(case_id=case.id, author_id=None, is_ai_generated=True, content=(
                f"**Related open case{'s' if len(related) > 1 else ''}** on the same IP/host ({len(related)}):\n{listed}"
                + (f"\n- … and {more} more (see Related cases)" if more > 0 else "")
                + (f"\n\n**Escalated:** this case is **{new_label}** after **{', '.join(labels)}** on the same target "
                   "— the earlier activity may have succeeded; severity raised to critical." if escalated else ""))))
            for r in related[-RELATED_BACKLINK_MAX:]:
                db.add(CaseNote(case_id=uuid.UUID(r["case_id"]), author_id=None, is_ai_generated=True, content=(
                    f"**New related case** on the same IP/host: [{prefix} {title}](/cases/{case.id}) "
                    f"({new_label})")))
        await case_assign.assign(db, case, CaseNote)
        await db.commit()
        log.info("case_created_by_ai_l1",
                 case_id=str(case.id),
                 verdict=verdict,
                 confidence=confidence,
                 threat_type=threat_type)
        return str(case.id)


async def _maybe_enqueue_hunt(source_ip: str, group_id: str) -> None:
    """Enqueue a ThreatHunt for source_ip if not already hunted in last 24h."""
    window = datetime.now(timezone.utc) - timedelta(hours=24)
    try:
        async with AsyncSessionLocal() as db:
            existing = (await db.execute(
                select(ThreatHunt).where(
                    ThreatHunt.ioc_type == "ip",
                    ThreatHunt.ioc_value == source_ip,
                    ThreatHunt.group_id == group_id,
                    ThreatHunt.created_at >= window,
                )
            )).scalars().first()
            if existing:
                log.debug("hunt_skip_recent", source_ip=source_ip)
                return
            hunt = ThreatHunt(
                ioc_type="ip",
                ioc_value=source_ip,
                group_id=group_id,
            )
            db.add(hunt)
            await db.commit()
            log.info("hunt_enqueued_by_ai", source_ip=source_ip, group_id=group_id)
    except Exception as exc:
        log.warning("hunt_enqueue_failed", source_ip=source_ip, error=str(exc))


async def _graph_enrich(text_blob: str, alert_title: str):
    """Adapter so the triage graph can call TI enrichment without knowing how
    the aggregator is constructed."""
    cfg = await _build_ti_config()
    aggregator = EnrichmentAggregator(cfg)
    return await aggregator.enrich(text_blob, alert_title=alert_title)


async def _schedule_ai_retry(state: dict, attempt: int, annotate_only: bool) -> float | None:
    """Queue the alert's triage again after the LLM failed (worker.ai_retry)."""
    from worker import ai_retry
    from worker.redis_client import get_redis
    payload = {k: state.get(k) for k in ("alert_id", "title", "severity", "source_ip", "hostname",
                                          "decoded_fields", "group_id")}
    payload["annotate_only"] = annotate_only
    return await ai_retry.schedule(await get_redis(), payload, attempt)


async def analyze_and_maybe_create_case(
    alert_id: str,
    title: str,
    severity: str,
    source_ip: Optional[str],
    hostname: Optional[str],
    decoded_fields: dict,
    group_id: str,
    attempt: int = 0,
    annotate_only: bool = False,
) -> None:
    enabled = await get_setting("ai_analyst_enabled", "true")
    if enabled.lower() == "false":
        return

    from worker.config import NINEROUTER_API_KEY, NINEROUTER_BASE_URL, NINEROUTER_MODEL
    from worker.graph.checkpoint import triage_lock
    from worker.graph.triage_graph import build_triage_graph
    from worker.redis_client import get_redis

    api_key = await get_setting("ninerouter_api_key") or NINEROUTER_API_KEY
    if not api_key:
        log.warning("ai_triage_skipped", alert_id=alert_id, reason="no 9router api key")
        return
    model = await get_setting("ninerouter_model", NINEROUTER_MODEL)

    from worker.case_correlation import cases_opened_since, choose_case, grouping_lock, record_link
    from worker.alert_iocs import index_triaged_alert
    graph = build_triage_graph(
        base_url=NINEROUTER_BASE_URL,
        api_key=api_key,
        model=model,
        deps={
            "choose_case": choose_case,
            "record_link": record_link,
            "grouping_lock": grouping_lock,
            "cases_opened_since": cases_opened_since,
            "enrich": _graph_enrich,
            "escalate_severity": _escalate_severity,
            "suggest_mitre": suggest_mitre,
            "retrieve_similar_cases": retrieve_similar_cases,
            "retrieve_sop_context": retrieve_sop_context,
            "retrieve_feedback_context": retrieve_feedback_context,
            "retrieve_knowledge": retrieve_for_alert,
            "enqueue_hunt": _maybe_enqueue_hunt,
            "get_setting": get_setting,
            "set_alert_verdict": _set_alert_verdict,
            "index_alert_iocs": index_triaged_alert,
            "web_auto_block": _web_auto_block,
            "write_alert_note": _write_alert_note,
            "tag_alert_with_mitre": _tag_alert_with_mitre,
            "run_soar_playbooks": run_soar_playbooks,
            "update_alert_status": _update_alert_status,
            "run_searches": _run_ai_searches,
            "find_campaign_case": _find_campaign_case,
            "related_open_cases": _related_open_cases,
            "alert_tags": _alert_tags,
            "add_to_bruteforce_digest": _add_to_bruteforce_digest,
            "join_campaign_case": _join_campaign_case,
            "create_case_from_verdict": _create_case_from_verdict,
            "analyze_campaign": analyze_campaign,
            "check_fleet_spread": _check_and_note_fleet_spread,
            "dispatch_case_webhooks": dispatch_case_webhooks,
            "ueba_context": _ueba_context,
            "record_outcome": _record_ueba_outcome,
            "schedule_ai_retry": _schedule_ai_retry,
        },
    )

    state = {
        "alert_id": alert_id,
        "title": title,
        "severity": severity,
        "source_ip": source_ip,
        "hostname": hostname,
        "decoded_fields": decoded_fields,
        "group_id": group_id,
        "similar_cases": [],
        "sop_context": [],
        "feedback_context": [],
        "attempt": attempt,
        "annotate_only": annotate_only,
    }

    # One replica owns each alert's triage; the other skips rather than
    # double-creating a case or double-firing SOAR actions.
    redis = await get_redis()
    async with triage_lock(redis, alert_id) as owned:
        if not owned:
            log.info("ai_triage_already_running", alert_id=alert_id)
            return
        result = await graph.ainvoke(
            state, {"configurable": {"thread_id": f"triage-{alert_id}"}}
        )
    schedule_enqueue(result, group_id)
