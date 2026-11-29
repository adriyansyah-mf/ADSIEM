"""The analyst's side of a threat hunt and the entity watchlist.

A hunt starts from an indicator and the worker (worker/hunter.py) collects
where it appeared. The analyst writes down what they set out to prove (the
hypothesis), pins findings as they read the results, and concludes the hunt
with a verdict. These helpers hold the rules; the routes only load and save.
"""
from __future__ import annotations

import ipaddress
import re
import uuid
from datetime import datetime, timezone

VERDICTS = ("confirmed", "benign", "inconclusive")
WATCH_TYPES = ("ip", "hostname", "user", "hash")
MAX_FINDINGS = 200
MAX_TEXT = 4000
_HASH = re.compile(r"^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$")


class WorkflowError(ValueError):
    """A request the hunt workflow refuses; the message is safe to show."""


def clean_text(value: str | None, field: str, *, required: bool = False, limit: int = MAX_TEXT) -> str | None:
    text = (value or "").strip()
    if not text:
        if required:
            raise WorkflowError(f"{field} is required")
        return None
    if len(text) > limit:
        raise WorkflowError(f"{field} is longer than {limit} characters")
    return text


def new_finding(text: str | None, author: str, *, ref_type: str | None = None, ref_id: str | None = None,
                now: datetime | None = None) -> dict:
    """A finding as stored in threat_hunts.findings. ref points at the row of
    the results it came from (an alert id or an event id), when there is one."""
    body = clean_text(text, "Finding", required=True)
    finding = {
        "id": uuid.uuid4().hex,
        "text": body,
        "author": author,
        "created_at": (now or datetime.now(timezone.utc)).isoformat(),
    }
    if ref_type and ref_id:
        if ref_type not in ("alert", "event"):
            raise WorkflowError("ref_type must be alert or event")
        finding["ref"] = {"type": ref_type, "id": str(ref_id)[:100]}
    return finding


def add_finding(findings: list | None, finding: dict) -> list:
    current = list(findings or [])
    if len(current) >= MAX_FINDINGS:
        raise WorkflowError(f"A hunt holds at most {MAX_FINDINGS} findings")
    return [*current, finding]


def remove_finding(findings: list | None, finding_id: str) -> list:
    current = list(findings or [])
    kept = [f for f in current if not (isinstance(f, dict) and f.get("id") == finding_id)]
    if len(kept) == len(current):
        raise LookupError("Finding not found")
    return kept


def check_conclude(status: str, verdict: str | None, conclusion: str | None) -> tuple[str, str | None]:
    """A hunt can be concluded once the worker is done with it."""
    if status in ("pending", "running"):
        raise WorkflowError("The hunt is still collecting results")
    if verdict not in VERDICTS:
        raise WorkflowError(f"verdict must be one of {', '.join(VERDICTS)}")
    note = clean_text(conclusion, "Conclusion")
    if verdict == "confirmed" and not note:
        raise WorkflowError("Say what was confirmed in the conclusion")
    return verdict, note


def normalise_watch(entity_type: str | None, value: str | None) -> tuple[str, str]:
    """The canonical form of a watched entity, so one IP or hash is one row."""
    kind = (entity_type or "").strip().lower()
    if kind not in WATCH_TYPES:
        raise WorkflowError(f"entity_type must be one of {', '.join(WATCH_TYPES)}")
    raw = (value or "").strip()
    if not raw:
        raise WorkflowError("value is required")
    if len(raw) > 500:
        raise WorkflowError("value is longer than 500 characters")
    if kind == "ip":
        try:
            return kind, str(ipaddress.ip_address(raw))
        except ValueError as exc:
            raise WorkflowError("value is not an IP address") from exc
    if kind == "hash":
        digest = raw.lower()
        if not _HASH.match(digest):
            raise WorkflowError("value is not an MD5, SHA-1 or SHA-256 hash")
        return kind, digest
    if kind == "hostname":
        return kind, raw.lower()
    return kind, raw
