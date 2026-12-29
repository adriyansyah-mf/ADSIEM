"""Benign path patterns learned from analysts' false positives.

benign_context.py knows detection content (rulesets, signature databases) from a
hardcoded list. This module adds what a site teaches it: when analysts mark two
or more alerts of one rule as false positive on files in the same folder, the
folder is generalised into a path pattern (variable segments such as dates,
hashes, versions and user names become `*`) and proposed. A proposed pattern
does nothing until an analyst approves it (routes/benign_patterns.py); an
approved one gives the investigator a benign hint for that rule on matching
files and keeps the autonomous gate from confirming the case without a person
(autonomous_soc.evaluate_gate). Alerts are never suppressed.

Patterns are worked out by code, not by a model: models were the ones that
called a suricata.rules backup a webshell, and a learned "benign" list is what an
attacker would try to poison. So a pattern is never proposed for a web root, an
executable or script, a file without an extension, or a folder too generic to
mean anything (/tmp/*, a user's Downloads)."""
from __future__ import annotations

import asyncio
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable

import structlog

from app.services.benign_context import detection_content_kind, file_paths

log = structlog.get_logger()

MIN_ALERTS = 2           # distinct false-positive alerts before a folder is a pattern
MAX_SAMPLES = 10         # example paths kept on a proposal
LOOKBACK_DAYS = 90
MAX_ALERTS_PER_RUN = 500  # each costs one search-backend lookup
LEARN_INTERVAL = 6 * 3600
STARTUP_DELAY = 300
HINT_KIND = "analyst_approved"

_ABSOLUTE = re.compile(r"^(?:/|[a-z]:/)")
_GUID = re.compile(r"^\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$")
_HEX = re.compile(r"^[0-9a-f]{8,}$")
_VERSION = re.compile(r"^v?\d+(?:\.\d+)+(?:[-_.+][a-z0-9]+)*$")
_MIXED = re.compile(r"^[a-z0-9]{8,}$")
_PY_TEMP = re.compile(r"^tmp[a-z0-9_]{8}(.*)$")  # tempfile.mkdtemp(): tmp + 8 random characters + suffix

_WEB_SEGMENTS = frozenset({"htdocs", "wwwroot", "public_html", "webapps", "inetpub", "cgi-bin", "html",
                           "webroot", "uploads", "upload"})
_GENERIC_SEGMENTS = frozenset({
    "", "tmp", "temp", "var", "home", "users", "root", "appdata", "local", "locallow", "roaming",
    "downloads", "desktop", "documents", "windows", "system32", "syswow64", "programdata", "dev", "shm",
    "run", "mnt", "media", "usr", "opt", "srv", "data", "lib", "lib64", "share", "etc", "bin", "sbin",
    "cache", ".cache", "program files", "program files (x86)", "public", "default", "all users",
})
_RISKY_EXT = frozenset({
    "jsp", "jspx", "jsw", "jsv", "php", "php3", "php4", "php5", "php7", "phtml", "phar", "asp", "aspx",
    "ashx", "asmx", "ascx", "cer", "cgi", "pl", "py", "pyc", "rb", "sh", "bash", "zsh", "ps1", "psm1",
    "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "exe", "dll", "scr", "sys", "com",
    "cpl", "msi", "msp", "ocx", "elf", "so", "ko", "jar", "war", "ear", "class", "lnk", "dylib", "app",
    "bin", "run", "apk", "docm", "xlsm", "pptm", "iso", "img", "vhd", "vhdx",
})


@dataclass(frozen=True)
class Sample:
    """A file path named by an alert an analyst marked false positive."""
    group_id: str
    rule_id: Any
    rule_title: str
    alert_id: Any
    hostname: str | None
    path: str


@dataclass
class Proposal:
    group_id: str
    rule_id: Any
    rule_title: str
    pattern: str
    alert_ids: list = field(default_factory=list)
    host_count: int = 0
    samples: list[dict] = field(default_factory=list)


@dataclass(frozen=True)
class ApprovedPattern:
    id: Any
    rule_id: Any
    pattern: str
    alert_count: int


def _normalize(path: str) -> str:
    return re.sub(r"/+", "/", path.strip().replace("\\", "/").lower())


def _variable(seg: str) -> bool:
    if seg.isdigit() or _GUID.match(seg) or _HEX.match(seg) or _VERSION.match(seg):
        return True
    if _MIXED.match(seg):
        return sum(c.isdigit() for c in seg) >= 2 and sum(c.isalpha() for c in seg) >= 2
    return False


def _generalize_segment(seg: str, previous: str) -> str:
    if previous in ("users", "home"):
        return "*"  # a user name
    m = _PY_TEMP.match(seg)
    if m:
        return "tmp*" + m.group(1)
    return "*" if _variable(seg) else seg


def _extension(name: str) -> str | None:
    stem = name.lstrip(".")
    return stem.rsplit(".", 1)[1] if "." in stem else None


def generalize(path: str | None) -> tuple[str, str] | None:
    """(folder pattern, lower-cased file name) for an absolute path inside at least one folder, else None."""
    if not path or not isinstance(path, str):
        return None
    p = _normalize(path)
    if not _ABSOLUTE.match(p):
        return None
    segs = p.split("/")
    if len(segs) < 3 or not segs[-1]:
        return None
    dirs = [segs[0]]
    for i in range(1, len(segs) - 1):
        dirs.append(_generalize_segment(segs[i], segs[i - 1]))
    return "/".join(dirs), segs[-1]


def pattern_matches(pattern: str, path: str | None) -> bool:
    """`*` matches within one folder name, never across a `/`; everything else is literal."""
    if not path or not isinstance(path, str):
        return False
    regex = "".join("[^/]*" if c == "*" else re.escape(c) for c in pattern)
    return re.fullmatch(regex, _normalize(path)) is not None


def _specific(seg: str) -> bool:
    if "*" in seg:
        return len(seg.replace("*", "").removeprefix("tmp")) >= 4
    return seg not in _GENERIC_SEGMENTS


def unsafe_reason(pattern: str) -> str | None:
    """Why the pattern must never be proposed or approved, or None."""
    segs = pattern.split("/")
    dirs, name = segs[:-1], segs[-1]
    if any(s in _WEB_SEGMENTS or "www" in s for s in dirs):
        return "web_root"
    ext = _extension(name)
    if ext is None:
        return "no_extension"
    if ext in _RISKY_EXT:
        return "executable_or_script"
    if not any(_specific(s) for s in dirs[1:]):
        return "too_broad"
    return None


def propose(samples: list[Sample], *, min_alerts: int = MIN_ALERTS) -> list[Proposal]:
    """Safe patterns backed by at least min_alerts distinct alerts of one rule in one group."""
    buckets: dict[tuple, list[tuple[Sample, str]]] = defaultdict(list)
    for s in samples:
        if detection_content_kind(s.path) is not None:
            continue  # benign_context knows it already
        g = generalize(s.path)
        if g is None:
            continue
        folder, name = g
        buckets[(s.group_id, str(s.rule_id), folder, _extension(name))].append((s, name))

    out: list[Proposal] = []
    for (_group, _rule, folder, ext), items in buckets.items():
        alert_ids = list(dict.fromkeys(s.alert_id for s, _ in items))
        if len(alert_ids) < min_alerts:
            continue
        names = {n for _, n in items}
        pattern = f"{folder}/{next(iter(names)) if len(names) == 1 else '*.' + ext if ext else '*'}"
        reason = unsafe_reason(pattern)
        if reason:
            log.info("benign_pattern_not_proposed", pattern=pattern, reason=reason)
            continue
        first = items[0][0]
        seen: dict[str, dict] = {}
        for s, _ in items:
            seen.setdefault(s.path, {"alert_id": str(s.alert_id), "hostname": s.hostname, "path": s.path[:300]})
        out.append(Proposal(group_id=first.group_id, rule_id=first.rule_id, rule_title=first.rule_title,
                            pattern=pattern, alert_ids=alert_ids,
                            host_count=len({s.hostname for s, _ in items if s.hostname}),
                            samples=list(seen.values())[:MAX_SAMPLES]))
    return out


def learned_hints(docs: list[tuple], patterns: list[ApprovedPattern]) -> list[dict]:
    """One hint per (alert, file path) an approved pattern of the alert's rule matches.
    docs: (alert_id, event document, rule_id)."""
    hints: list[dict] = []
    if not patterns:
        return hints
    for alert_id, doc, rule_id in docs:
        for path in file_paths(doc):
            if detection_content_kind(path) is not None:
                continue
            pat = next((p for p in patterns if str(p.rule_id) == str(rule_id) and pattern_matches(p.pattern, path)),
                       None)
            if pat is None:
                continue
            hints.append({
                "alert_id": alert_id, "path": path[:300], "kind": HINT_KIND, "pattern": pat.pattern,
                "pattern_id": str(pat.id),
                "note": (f"Analysts marked {pat.alert_count} alerts of this rule on files like this as false "
                         f"positives and approved the path pattern {pat.pattern} as benign. Treat it as benign "
                         "unless evidence shows the file was executed, served by a web server, or written by an "
                         "unexpected process."),
            })
    return hints


async def approved_patterns(db, group_id: str | None) -> list[ApprovedPattern]:
    from sqlalchemy import select

    from app.models.models import BenignPattern
    if not group_id:
        return []
    rows = (await db.execute(select(BenignPattern).where(
        BenignPattern.group_id == group_id, BenignPattern.status == "approved"))).scalars().all()
    return [ApprovedPattern(r.id, r.rule_id, r.pattern, r.alert_count) for r in rows]


async def learn(db, *, group_id: str | None = None,
                get_log: Callable[[str], Awaitable[dict | None]] | None = None) -> dict:
    """Read recent false-positive alerts and store new proposals (one group, or all when group_id is None).
    A proposal already there gets fresh counts; an approved, rejected or revoked one is left alone, so a
    rejected pattern is never proposed again. Two replicas never learn at once."""
    from sqlalchemy import select, text

    from app.models.models import Alert, BenignPattern, Rule
    if get_log is None:
        from app.core.es_client import get_log
    got = (await db.execute(text("SELECT pg_try_advisory_xact_lock(hashtextextended('benign-learning', 0))"))
           ).scalar()
    if not got:
        return {"busy": True, "alerts": 0, "proposed": 0, "updated": 0}
    since = datetime.now(timezone.utc) - timedelta(days=LOOKBACK_DAYS)
    q = (select(Alert.id, Alert.event_id, Alert.rule_id, Alert.hostname, Alert.group_id, Rule.title)
         .join(Rule, Rule.id == Alert.rule_id)
         .where(Alert.status == "false_positive", Alert.event_id.is_not(None), Alert.created_at >= since))
    if group_id:
        q = q.where(Alert.group_id == group_id)
    rows = (await db.execute(q.order_by(Alert.created_at.desc()).limit(MAX_ALERTS_PER_RUN))).all()

    samples: list[Sample] = []
    for alert_id, event_id, rule_id, hostname, gid, title in rows:
        try:
            doc = await get_log(str(event_id))
        except Exception:  # noqa: BLE001 - one missing event must not stop learning
            log.warning("benign_learning_event_unavailable", alert=str(alert_id), exc_info=True)
            continue
        for path in file_paths(doc):
            samples.append(Sample(gid, rule_id, title, alert_id, hostname, path))

    proposed = updated = 0
    now = datetime.now(timezone.utc)
    for p in propose(samples):
        row = (await db.execute(select(BenignPattern).where(
            BenignPattern.group_id == p.group_id, BenignPattern.rule_id == p.rule_id,
            BenignPattern.pattern == p.pattern))).scalar_one_or_none()
        if row is None:
            db.add(BenignPattern(group_id=p.group_id, rule_id=p.rule_id, rule_title=p.rule_title[:255],
                                 pattern=p.pattern, status="proposed", alert_count=len(p.alert_ids),
                                 host_count=p.host_count, samples=p.samples, last_seen_at=now))
            proposed += 1
        elif row.status == "proposed":
            row.alert_count, row.host_count, row.samples, row.last_seen_at = (
                len(p.alert_ids), p.host_count, p.samples, now)
            updated += 1
    await db.commit()
    log.info("benign_learning_done", alerts=len(rows), proposed=proposed, updated=updated)
    return {"busy": False, "alerts": len(rows), "proposed": proposed, "updated": updated}


async def scheduler_loop() -> None:
    from app.core.database import AsyncSessionLocal
    await asyncio.sleep(STARTUP_DELAY)
    while True:
        try:
            async with AsyncSessionLocal() as db:
                await learn(db)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            log.warning("benign_learning_error", error=str(exc))
        await asyncio.sleep(LEARN_INTERVAL)
