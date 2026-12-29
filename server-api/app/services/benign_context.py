"""Benign context worked out by code before a model reads a case.

A signature match on a file that is itself detection content (an IDS ruleset,
YARA rules, antivirus signatures, a HIDS or Sigma ruleset) is almost always a
false positive: the file holds the very strings the signatures look for. On
2026-12-29 five models in a row called a backup of suricata.rules an active
webshell, so this is decided here from the path instead of left to them. The
investigator puts the hints in the case context, and the autonomous gate
refuses to confirm a case that has one (autonomous_soc.evaluate_gate)."""
from __future__ import annotations

import re
from typing import Any, Awaitable, Callable

import structlog

from app.services.case_graph import FILE_FIELDS

log = structlog.get_logger()

_RULES_FILE = r"[^/]+\.rules(?:\.tar\.gz|\.tgz|\.gz|\.zip)?$"
# (kind, pattern over the lower-cased path with "/" separators); first match wins. Kept narrow on purpose:
# a hint stops the autonomous gate, so udev/polkit/audit rules.d files (persistence spots that share the
# .rules extension) and a keyword in a web root must not match.
_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("ids_ruleset", re.compile(rf"^(?!.*/rules\.d/)(?:.*/[^/]*(?:suricata|snort)[^/]*/(?:[^/]+/)*{_RULES_FILE}"
                               rf"|.*/rules/{_RULES_FILE}"
                               rf"|.*/(?:suricata|snort|emerging)[^/]*\.rules(?:\.tar\.gz|\.tgz|\.gz|\.zip)?$)")),
    ("yara_rules", re.compile(r"\.(yar|yara|yarc)$")),
    ("av_signatures", re.compile(r"\.(cvd|cld|cud)$|/clamav/|/windows defender/definition updates/")),
    ("hids_ruleset", re.compile(r"/ossec/(ruleset|etc/rules|etc/decoders)/")),
    ("sigma_rules", re.compile(r"/sigma(-rules)?/rules/.*\.ya?ml$")),
]

_KIND_TEXT = {
    "ids_ruleset": "an IDS ruleset (Suricata/Snort rules)",
    "yara_rules": "a YARA rules file",
    "av_signatures": "an antivirus signature database",
    "hids_ruleset": "a host IDS ruleset (Wazuh/OSSEC)",
    "sigma_rules": "a Sigma rules file",
}


def detection_content_kind(path: str | None) -> str | None:
    """The kind of detection content the path looks like, or None."""
    if not path or not isinstance(path, str):
        return None
    p = path.strip().replace("\\", "/").lower()
    for kind, pattern in _PATTERNS:
        if pattern.search(p):
            return kind
    return None


def file_paths(doc: dict | None) -> list[str]:
    """The file paths an event names (its decoded fields), each once, in FILE_FIELDS order."""
    fields = (doc or {}).get("decoded_fields") or {}
    out: list[str] = []
    for key in FILE_FIELDS:
        v = fields.get(key)
        if isinstance(v, str) and v.strip() and v not in out:
            out.append(v)
    return out


def hints_from_docs(docs: list[tuple[str, dict | None]]) -> list[dict]:
    """One hint per (alert, file path) that is detection content."""
    hints: list[dict] = []
    for alert_id, doc in docs:
        for path in file_paths(doc):
            kind = detection_content_kind(path)
            if kind is None:
                continue
            hints.append({
                "alert_id": alert_id, "path": path[:300], "kind": kind,
                "note": (f"The file looks like {_KIND_TEXT[kind]}. A signature match on such a file is usually a "
                         "false positive: the file contains the signatures themselves. Treat it as benign unless "
                         "evidence shows the file was executed, served by a web server, or written by an "
                         "unexpected process."),
            })
    return hints


async def hints_for_case(db, case, trigger_alert_id,
                         get_log: Callable[[str], Awaitable[dict | None]] | None = None,
                         patterns: list | None = None) -> list[dict]:
    """Hints from the events behind the alert that started the run and the alert that opened the case:
    detection content (above), then paths an analyst-approved pattern of the alert's rule covers
    (benign_learning.py; patterns default to the case group's approved ones).
    A search backend error yields no hint for that alert rather than failing the run."""
    from app.models.models import Alert
    from app.services import benign_learning
    if get_log is None:
        from app.core.es_client import get_log
    ids = list(dict.fromkeys(i for i in (trigger_alert_id, getattr(case, "alert_id", None)) if i))
    docs: list[tuple[str, Any, Any]] = []
    for alert_id in ids:
        alert = await db.get(Alert, alert_id)
        if alert is None or not alert.event_id:
            continue
        try:
            docs.append((str(alert.id), await get_log(str(alert.event_id)), getattr(alert, "rule_id", None)))
        except Exception:  # noqa: BLE001 - a hint is an aid, not a requirement
            log.warning("benign_context_event_unavailable", alert=str(alert_id), exc_info=True)
    if patterns is None:
        patterns = await benign_learning.approved_patterns(db, getattr(case, "group_id", None))
    return (hints_from_docs([(a, d) for a, d, _ in docs])
            + benign_learning.learned_hints(docs, patterns))
