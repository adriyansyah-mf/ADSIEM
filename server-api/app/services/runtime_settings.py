"""Whole-number platform settings read on a hot path (log ingest), cached briefly so a
change in the UI applies within a minute without a restart and without a query per request."""
import time

from sqlalchemy import text

from app.core import database

_TTL = 60.0
_cache: dict = {"at": -_TTL, "values": {}}


async def int_setting(key: str, default: int, minimum: int = 0) -> int:
    """A missing, broken or too-small value gives `default`; so does an unreachable database."""
    now = time.monotonic()
    if now - _cache["at"] >= _TTL:
        try:
            # looked up per call, not imported by name: tests swap in their own session factory
            async with database.AsyncSessionLocal() as db:
                rows = await db.execute(text("SELECT key, value FROM platform_settings"))
                _cache["values"] = {r.key: r.value for r in rows}
            _cache["at"] = now
        except Exception:  # noqa: BLE001 — never refuse logs over a settings read
            _cache["at"] = now - _TTL + 5.0  # retry in 5 seconds
    try:
        value = int(str(_cache["values"].get(key, default)).strip())
    except ValueError:
        return default
    return value if value >= minimum else default
