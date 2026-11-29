# worker/worker/policy_exclusions.py
"""Group policy exclusions with the "alerts" scope (server-api
services/agent_policy.py): an event a rule matched raises no alert when it
is about an excluded program, file, hash or command line."""
from __future__ import annotations

import time

import structlog
from sqlalchemy import text

from worker.database import AsyncSessionLocal
from worker.exclusion_match import (  # noqa: F401 — re-exported for callers and tests
    CMD_FIELDS, HASH_FIELDS, IMAGE_FIELDS, PATH_FIELDS, matches,
)

log = structlog.get_logger()
CACHE_SECONDS = 60.0
DEFAULT_GROUP = "default"

_cache: tuple[float, dict[str, list[dict]]] | None = None


async def _load() -> dict[str, list[dict]]:
    global _cache
    now = time.monotonic()
    if _cache is not None and now - _cache[0] < CACHE_SECONDS:
        return _cache[1]
    out: dict[str, list[dict]] = {}
    try:
        async with AsyncSessionLocal() as db:
            rows = (await db.execute(text("SELECT group_id, settings FROM agent_policies"))).all()
        for group_id, settings in rows:
            out[group_id] = [e for e in (settings or {}).get("exclusions") or []
                             if "alerts" in (e.get("scopes") or [])]
    except Exception as exc:  # noqa: BLE001 — no table yet (older server): nothing is excluded
        log.debug("policy_exclusions_unavailable", error=str(exc))
    _cache = (now, out)
    return out


async def excluded(event: dict, group_id: str | None) -> dict | None:
    """The first alert exclusion of the group's policy (or the default
    group's, when the group has none) that matches the event."""
    policies = await _load()
    group_id = group_id or DEFAULT_GROUP
    rules = policies.get(group_id)
    if rules is None:
        rules = policies.get(DEFAULT_GROUP, [])
    for e in rules:
        if matches(e, event):
            return e
    return None
