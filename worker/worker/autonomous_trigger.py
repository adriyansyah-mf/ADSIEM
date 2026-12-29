# worker/worker/autonomous_trigger.py
"""After L1 triage, queue an autonomous investigation of the case.

The server (services/investigator.py scheduler) picks up `queued` rows; this
module only inserts them. The switch and severity floor are parsed as the
server does (services/autonomous_soc.py: autonomous_settings, severity_at_least).
"""
import asyncio
import uuid
from datetime import datetime, timedelta, timezone

import structlog
from sqlalchemy import select, text

from worker.database import AsyncSessionLocal
from worker.models import CaseInvestigation
from worker.settings_cache import get_setting

log = structlog.get_logger()

SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
TRIGGER_VERDICTS = frozenset({"escalate", "create_case"})  # true positive or unsure
DEDUP_WINDOW = timedelta(hours=24)

_PENDING: set[asyncio.Task] = set()  # fire-and-forget tasks the loop holds only weakly


def is_candidate(verdict: str, severity: str, enabled: bool, min_severity: str) -> bool:
    """An unknown severity is below every floor; an unknown floor means high."""
    rank = SEVERITY_RANK.get(severity)
    floor = SEVERITY_RANK.get(min_severity, SEVERITY_RANK["high"])
    return bool(enabled) and verdict in TRIGGER_VERDICTS and rank is not None and rank >= floor


async def maybe_enqueue(state: dict, group_id: str) -> uuid.UUID | None:
    """Insert a queued autonomous investigation for the state's case unless the switch is off, the
    verdict or severity does not qualify, or the case already had one in the last 24 h (any status).
    Never raises."""
    try:
        enabled = (await get_setting("ai_autonomous_soc_enabled", "false") or "").strip().lower() == "true"
        floor = (await get_setting("ai_autonomous_min_severity", "high") or "").strip().lower()
        severity = state.get("effective_severity") or state.get("severity") or ""
        if not is_candidate(state.get("verdict") or "", str(severity).lower(), enabled, floor):
            return None
        case_id = uuid.UUID(str(state["case_id"]))
        alert_id = uuid.UUID(str(state["alert_id"]))
        async with AsyncSessionLocal() as db:
            # replicas triage different alerts of one case at once: the check and the insert are one step per case
            await db.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                             {"key": f"autonomous-investigation:{case_id}"})
            recent = (await db.execute(
                select(CaseInvestigation.id).where(
                    CaseInvestigation.case_id == case_id, CaseInvestigation.mode == "autonomous",
                    CaseInvestigation.created_at > datetime.now(timezone.utc) - DEDUP_WINDOW).limit(1)
            )).scalar_one_or_none()
            if recent is not None:
                log.info("autonomous_enqueue_skipped", case_id=str(case_id), reason="investigated_within_24h")
                return None
            inv = CaseInvestigation(case_id=case_id, group_id=group_id, mode="autonomous", trigger_alert_id=alert_id)
            db.add(inv)
            await db.commit()
            log.info("autonomous_enqueued", case_id=str(case_id), investigation_id=str(inv.id))
            return inv.id
    except Exception as e:
        log.warning("autonomous_enqueue_failed", error=str(e))
        return None


def schedule_enqueue(result, group_id: str) -> asyncio.Task | None:
    """Run maybe_enqueue in the background for a triage result that has a case. Holds the task until it
    is done so it is not collected mid-flight; maybe_enqueue never raises, so nothing goes unretrieved."""
    if not isinstance(result, dict) or not result.get("case_id"):
        return None
    task = asyncio.ensure_future(maybe_enqueue(result, group_id))
    _PENDING.add(task)
    task.add_done_callback(_PENDING.discard)
    return task
