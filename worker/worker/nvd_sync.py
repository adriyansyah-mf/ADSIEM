# worker/worker/nvd_sync.py
"""Mirror of the NVD CVE database (CVE 2.0 API) in PostgreSQL: one row per CVE
(nvd_cves) and one per vulnerable CPE match (nvd_cpe_matches), so installed
software can be matched to CVEs without calling NVD per host. Only downloads.

First run (or after more than 120 days) pages through everything; later runs
ask only for CVEs modified since the last sync. Progress is kept in Redis so a
sync that dies half way continues at the page it stopped on."""
from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timedelta, timezone

import httpx
import structlog
from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert

from worker.database import AsyncSessionLocal
from worker.settings_cache import get_setting
from worker.vuln_intel import CVE_RE, batches
from worker.vuln_priority import severity_of

log = structlog.get_logger()

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
STATE_KEY = "siem:nvd:state"        # ISO timestamp the last finished sync covered up to
PROGRESS_KEY = "siem:nvd:progress"  # JSON {start, since, until} of a sync in flight
PAGE_SIZE = 2000
MAX_WINDOW_DAYS = 120               # NVD refuses a lastMod range longer than this
PACE_NO_KEY = 6.0                   # NVD allows 5 requests / 30 s without a key
PACE_WITH_KEY = 0.6                 # and 50 / 30 s with one
RETRY_DELAYS = (5, 20, 60)
TIMEOUT = 120
RETRY_STATUS = {403, 429}
TITLE_MAX = 300
FIRST_SENTENCE_RE = re.compile(r"^(.+?[.!?])(?:\s|$)", re.S)


def _score(metrics: dict) -> float | None:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        for m in metrics.get(key) or []:
            score = (m.get("cvssData") or {}).get("baseScore")
            if isinstance(score, (int, float)):
                return float(score)
    return None


def _title(descriptions: list[dict]) -> str | None:
    text = next((d.get("value") for d in descriptions or [] if d.get("lang") == "en" and d.get("value")), None)
    if not text:
        return None
    text = " ".join(text.split())
    m = FIRST_SENTENCE_RE.match(text)
    return (m.group(1) if m else text)[:TITLE_MAX]


def _ts(value: str | None) -> datetime | None:
    try:
        d = datetime.fromisoformat(value) if value else None
    except ValueError:
        return None
    return d.replace(tzinfo=timezone.utc) if d and d.tzinfo is None else d


def _matches(cve_id: str, configurations: list[dict]) -> list[dict]:
    out = []

    def walk(nodes):
        for node in nodes or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                parts = str(m.get("criteria", "")).split(":")  # cpe:2.3:part:vendor:product:version:update:...
                if len(parts) < 7 or parts[0] != "cpe":
                    continue
                out.append({"cve_id": cve_id, "vendor": parts[3], "product": parts[4],
                            "version": parts[5], "update": parts[6],
                            "version_start_incl": m.get("versionStartIncluding"),
                            "version_start_excl": m.get("versionStartExcluding"),
                            "version_end_incl": m.get("versionEndIncluding"),
                            "version_end_excl": m.get("versionEndExcluding")})
            walk(node.get("children"))

    for conf in configurations or []:
        walk(conf.get("nodes"))
    return out


def parse_page(payload: dict) -> list[tuple[dict, list[dict]]]:
    """(cve row, vulnerable cpe match rows) per CVE; rejected CVEs are left out (rejected_ids)."""
    out = []
    for item in payload.get("vulnerabilities") or []:
        cve = item.get("cve") or {}
        cve_id = str(cve.get("id") or "").strip().upper()
        if not cve_id or cve.get("vulnStatus") == "Rejected":
            continue
        cvss = _score(cve.get("metrics") or {})
        out.append(({"cve_id": cve_id, "cvss": cvss, "severity": severity_of(cvss),
                     "title": _title(cve.get("descriptions")),
                     "published": _ts(cve.get("published")), "last_modified": _ts(cve.get("lastModified"))},
                    _matches(cve_id, cve.get("configurations"))))
    return out


def rejected_ids(payload: dict) -> list[str]:
    return [str(i["cve"]["id"]).strip().upper() for i in payload.get("vulnerabilities") or []
            if (i.get("cve") or {}).get("vulnStatus") == "Rejected" and (i["cve"].get("id"))]


async def _store(db_factory, parsed: list[tuple[dict, list[dict]]], rejected: list[str]) -> None:
    from worker.models import NvdCpeMatch, NvdCve
    ids = [row["cve_id"] for row, _ in parsed]
    async with db_factory() as db:
        gone = ids + rejected
        if gone:  # a CVE's matches are replaced as a whole
            await db.execute(delete(NvdCpeMatch).where(NvdCpeMatch.cve_id.in_(gone)))
        if rejected:
            await db.execute(delete(NvdCve).where(NvdCve.cve_id.in_(rejected)))
        rows = [row for row, _ in parsed]
        for chunk in batches(NvdCve, rows):
            stmt = insert(NvdCve).values(chunk)
            await db.execute(stmt.on_conflict_do_update(index_elements=["cve_id"], set_={
                k: stmt.excluded[k] for k in ("cvss", "severity", "title", "published", "last_modified")}))
        for chunk in batches(NvdCpeMatch, [m for _, ms in parsed for m in ms]):
            await db.execute(insert(NvdCpeMatch).values(chunk))
        await db.commit()


async def _fetch(client, params: dict, headers: dict) -> dict:
    """One page, with retries (5, 20, 60 s) on 403/429/5xx and transport errors."""
    for delay in (*RETRY_DELAYS, None):
        try:
            r = await client.get(NVD_URL, params=params, headers=headers)
            if r.status_code in RETRY_STATUS or r.status_code >= 500:
                raise httpx.HTTPStatusError(f"NVD answered {r.status_code}", request=httpx.Request("GET", NVD_URL),
                                            response=httpx.Response(r.status_code))
            r.raise_for_status()
            return r.json()
        except (httpx.TransportError, httpx.HTTPStatusError):
            if delay is None:
                raise
            await asyncio.sleep(delay)
    raise RuntimeError("unreachable")


def _fmt(d: datetime) -> str:
    return d.astimezone(timezone.utc).isoformat(timespec="milliseconds")


async def _window(redis, now: datetime) -> dict:
    raw = await redis.get(PROGRESS_KEY)
    if raw:
        try:
            p = json.loads(raw)
            return {"start": int(p["start"]), "since": p.get("since"), "until": p["until"]}
        except (ValueError, KeyError, TypeError):
            pass
    last = _ts((await redis.get(STATE_KEY)) or None)
    since = _fmt(last) if last and now - last <= timedelta(days=MAX_WINDOW_DAYS) else None
    return {"start": 0, "since": since, "until": _fmt(now)}


async def sync_nvd(redis, db_factory=AsyncSessionLocal, client=None, heartbeat=None) -> dict:
    """Page through NVD into the mirror. `heartbeat` (an async callable) runs
    after every stored page: the caller refreshes its lock there, since the
    first sync can take more than an hour."""
    api_key = (await get_setting("nvd_api_key", "")).strip()
    pace = PACE_WITH_KEY if api_key else PACE_NO_KEY
    headers = {"apiKey": api_key} if api_key else {}
    win = await _window(redis, datetime.now(timezone.utc))
    own = client is None
    if own:
        client = httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=True)
    pages = cves = 0
    start = win["start"]
    try:
        while True:
            params: dict = {"resultsPerPage": PAGE_SIZE, "startIndex": start}
            if win["since"]:
                params.update(lastModStartDate=win["since"], lastModEndDate=win["until"])
            payload = await _fetch(client, params, headers)
            parsed = parse_page(payload)
            await _store(db_factory, parsed, rejected_ids(payload))
            if heartbeat is not None:
                await heartbeat()
            pages += 1
            cves += len(parsed)
            step = int(payload.get("resultsPerPage") or len(payload.get("vulnerabilities") or []) or 0)
            start = int(payload.get("startIndex", start)) + step
            if step == 0 or start >= int(payload.get("totalResults") or 0):
                break
            await redis.set(PROGRESS_KEY, json.dumps({"start": start, "since": win["since"], "until": win["until"]}),
                            ex=7 * 24 * 3600)
            await asyncio.sleep(pace)
    finally:
        if own:
            await client.aclose()
    await redis.set(STATE_KEY, win["until"])
    await redis.delete(PROGRESS_KEY)
    log.info("nvd_synced", pages=pages, cves=cves, incremental=bool(win["since"]))
    return {"status": "ok", "pages": pages, "cves": cves, "last_modified": win["until"]}
