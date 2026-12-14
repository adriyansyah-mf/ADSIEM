# worker/worker/loldrivers_feed.py
"""Vulnerable and malicious Windows drivers from LOLDrivers (loldrivers.io)
into the known-malware set (source loldrivers).

Agents check every loaded driver against that set (agent/internal/drivers,
group policy vulnerable_drivers): bring-your-own-vulnerable-driver is how
ransomware and EDR killers reach the kernel. Only verified entries are
taken. Once a day (the file is about 36 MB); setting loldrivers_feed_enabled.
Only downloads: nothing of ours is sent."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import httpx
import structlog

from worker import malware_hashes as mh
from worker.database import AsyncSessionLocal
from worker.settings_cache import get_setting

log = structlog.get_logger()

URL = "https://www.loldrivers.io/api/drivers.json"
STATE_KEY = "siem:loldrivers_feed:state"
LOCK_KEY = "siem:loldrivers_feed:lock"
SYNC_EVERY_SECONDS = 24 * 3600
RETRY_AFTER_SECONDS = 3600
LOOP_INTERVAL = 300
# a driver LOLDrivers drops stops being checked after this many days unseen
EXPIRE_DAYS = 14
CATEGORIES = {"vulnerable driver": "vulnerable", "malicious": "malicious"}


def _name(driver: dict, sample: dict) -> str:
    for key in ("Filename", "OriginalFilename"):
        if sample.get(key):
            return str(sample[key])
    tags = [t for t in driver.get("Tags") or [] if isinstance(t, str) and t.strip()]
    return tags[0].strip() if tags else ""


def _rows(payload) -> list[dict]:
    """LOLDrivers entries -> malware_hashes rows (verified ones only)."""
    if not isinstance(payload, list):
        raise RuntimeError("LOLDrivers: unexpected response (not a list of drivers)")
    rows = []
    for d in payload:
        if not isinstance(d, dict) or str(d.get("Verified", "")).lower() != "true":
            continue
        kind = CATEGORIES.get(str(d.get("Category", "")).lower())
        if not kind:
            continue
        ref = f"https://www.loldrivers.io/drivers/{d.get('Id', '')}/"
        for s in d.get("KnownVulnerableSamples") or []:
            if not isinstance(s, dict) or not mh.clean_sha256(str(s.get("SHA256", ""))):
                continue
            name = _name(d, s)
            label = f"LOLDrivers {kind}: {name}" if name else f"LOLDrivers {kind} driver"
            rows.append({"sha256": str(s["SHA256"]).lower(), "label": label[:mh.LABEL_MAX],
                         "file_type": "sys", "reference": ref[:255]})
    return rows


async def fetch(client: httpx.AsyncClient | None = None) -> list[dict]:
    own = client is None
    client = client or httpx.AsyncClient(timeout=180, follow_redirects=True)
    try:
        r = await client.get(URL)
        r.raise_for_status()
        payload = r.json()
    finally:
        if own:
            await client.aclose()
    return _rows(payload)


async def sync_once(redis) -> dict:
    now = datetime.now(timezone.utc)
    rows = await fetch()
    async with AsyncSessionLocal() as db:
        result = await mh.upsert(db, rows, "loldrivers")
        expired = await mh.expire(db, "loldrivers", EXPIRE_DAYS)
        await mh.purge(db)
    out = {"status": "ok", "last_success": now.isoformat(), "last_attempt": now.isoformat(),
           "added": result["added"], "known": result["known"], "expired": expired, "error": ""}
    await redis.hset(STATE_KEY, mapping={k: str(v) for k, v in out.items()})
    log.info("loldrivers_feed_synced", **{k: v for k, v in out.items() if k != "error"})
    return out


def _parse(ts: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(ts) if ts else None
    except ValueError:
        return None


async def _due(redis) -> bool:
    if (await get_setting("loldrivers_feed_enabled", "true")).lower() == "false":
        return False
    state = await redis.hgetall(STATE_KEY)
    last = _parse(state.get("last_attempt"))
    if last is None:
        return True
    wait = RETRY_AFTER_SECONDS if state.get("status") == "error" else SYNC_EVERY_SECONDS
    return (datetime.now(timezone.utc) - last).total_seconds() >= wait


async def loldrivers_feed_loop() -> None:
    from worker.redis_client import get_redis
    await asyncio.sleep(120)
    while True:
        try:
            redis = await get_redis()
            if await _due(redis) and await redis.set(LOCK_KEY, "1", nx=True, ex=900):
                try:
                    await sync_once(redis)
                except Exception as exc:  # noqa: BLE001 — kept in the state for the dashboard
                    log.warning("loldrivers_feed_failed", error=str(exc))
                    await redis.hset(STATE_KEY, mapping={"status": "error", "error": str(exc)[:500],
                                                         "last_attempt": datetime.now(timezone.utc).isoformat()})
                finally:
                    await redis.delete(LOCK_KEY)
        except asyncio.CancelledError:
            break
        except Exception as exc:  # noqa: BLE001
            log.error("loldrivers_feed_loop_error", error=str(exc))
        await asyncio.sleep(LOOP_INTERVAL)
