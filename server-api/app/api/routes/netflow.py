# server-api/app/api/routes/netflow.py
"""Network flows: the per-minute NetFlow/IPFIX summaries the collector
(worker/worker/netflow) writes to the netflow-* indices, and the exporters it
has heard from."""
import ipaddress
import json
from datetime import datetime, timedelta, timezone
from typing import Annotated, Literal, Optional

import redis.asyncio as aioredis
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core import es_client
from app.core.database import get_db
from app.core.deps import get_current_user, get_scoped_group, require_permission
from app.core.redis_client import get_redis
from app.models.models import Alert, PlatformSetting, User

router = APIRouter(prefix="/api/netflow", tags=["netflow"])
Read = Depends(require_permission("alerts:read"))

# Shared with worker/worker/netflow/store.py and collector.py
INDEX_PATTERN = "netflow-*"
EXPORTERS_KEY = "siem:netflow:exporters"
UNKNOWN_KEY = "siem:netflow:unknown"
Direction = Literal["", "outbound", "inbound", "internal", "external"]
Side = Literal["any", "src", "dst"]
# the alerts detect.py raises; their titles start with this
ALERT_PREFIX = "[NetFlow]"
DETECTIONS = (
    {"key": "exfil", "title": "Large outbound transfer", "setting": "netflow_exfil_mb", "default": "1024",
     "unit": "MB to the internet per hour", "mitre": "T1048", "severity": "high",
     "match": "[NetFlow] Large outbound transfer"},
    {"key": "port_scan", "title": "Port scan", "setting": "netflow_scan_ports", "default": "100",
     "unit": "ports on one host in 15 minutes", "mitre": "T1046", "severity": "medium",
     "match": "[NetFlow] Port scan"},
    {"key": "sweep", "title": "Host sweep", "setting": "netflow_sweep_hosts", "default": "50",
     "unit": "hosts on one port in 15 minutes", "mitre": "T1046", "severity": "medium",
     "match": "[NetFlow] Host sweep"},
    {"key": "beacon", "title": "Beaconing", "setting": "netflow_beacon_events", "default": "12",
     "unit": "regular contacts from one host to one internet address and port in 6 hours", "mitre": "T1071",
     "severity": "medium", "match": "[NetFlow] Beaconing"},
    {"key": "threat_intel", "title": "Threat-intel match", "setting": "netflow_ioc_alerts", "default": "true",
     "unit": "flow to or from an address on the IP blocklist or a threat feed, within a minute", "mitre": "T1071",
     "severity": "high", "match": "[NetFlow] Threat-intel match", "own_switch": True},
    {"key": "exporter_silent", "title": "Exporter silent", "setting": "netflow_silent_minutes", "default": "15",
     "unit": "minutes without flows from a registered exporter", "mitre": "—", "severity": "medium",
     "match": "[NetFlow] Exporter ", "own_switch": True},
)


def _ip_filter(value: str, side: str = "any") -> dict | None:
    value = value.strip()
    if not value:
        return None
    try:
        net = str(ipaddress.ip_network(value, strict=False))
    except ValueError as exc:
        raise HTTPException(422, "ip must be an IP address or network, e.g. 10.0.0.5 or 10.0.0.0/24") from exc
    # an address also matches as the post-NAT source/destination (a public IP the firewall translated to)
    fields = {"src": ("src_ip", "nat_src_ip"), "dst": ("dst_ip", "nat_dst_ip")}.get(
        side, ("src_ip", "dst_ip", "nat_src_ip", "nat_dst_ip"))
    return {"bool": {"should": [{"term": {f: net}} for f in fields], "minimum_should_match": 1}}


def build_query(group: str | None, hours: int, ip: str = "", port: int | None = None,
                direction: str = "", exporter: str = "", side: str = "any", country: str = "",
                threat: bool = False, asn: int | None = None, iface: str = "") -> dict:
    filters: list[dict] = [{"range": {"@timestamp": {"gte": f"now-{hours}h"}}}]
    if group is not None:
        filters.append({"term": {"group_id": group}})
    ip_q = _ip_filter(ip, side)
    if ip_q:
        filters.append(ip_q)
    if port is not None:
        filters.append({"term": {"port": port}})
    if direction:
        filters.append({"term": {"direction": direction}})
    if exporter.strip():
        filters.append({"term": {"exporter_name": exporter.strip()}})
    if country:
        filters.append({"term": {"remote_country": country.upper()}})
    if asn is not None:
        filters.append({"term": {"remote_asn": asn}})
    if threat:
        filters.append({"exists": {"field": "ioc_ip"}})
    if iface.strip():
        name = iface.strip()
        filters.append({"bool": {"should": [{"term": {"in_iface": name}}, {"term": {"out_iface": name}}],
                                 "minimum_should_match": 1}})
    return {"bool": {"filter": filters}}


def interval_for(hours: int) -> str:
    if hours <= 1:
        return "1m"
    if hours <= 6:
        return "5m"
    if hours <= 24:
        return "30m"
    if hours <= 24 * 7:
        return "3h"
    return "12h"


async def _search(body: dict) -> dict:
    resp = await es_client._get_client().post(
        f"/{INDEX_PATTERN}/_search", json=body,
        params={"ignore_unavailable": "true", "allow_no_indices": "true"})
    resp.raise_for_status()
    return resp.json()


def _top(field: str, size: int = 10) -> dict:
    return {"terms": {"field": field, "size": size, "order": {"bytes": "desc"}},
            "aggs": {"bytes": {"sum": {"field": "bytes"}}, "flows": {"sum": {"field": "flows"}}}}


def _rows(agg: dict) -> list[dict]:
    return [{"key": b.get("key_as_string", b["key"]), "bytes": int(b["bytes"]["value"] or 0),
             "flows": int(b["flows"]["value"] or 0)} for b in agg.get("buckets", [])]


class Filters:
    def __init__(self, hours: int = Query(24, ge=1, le=24 * 30), ip: str = Query("", max_length=64),
                 port: Optional[int] = Query(None, ge=0, le=65535), direction: Direction = "",
                 exporter: str = Query("", max_length=255), side: Side = "any",
                 country: str = Query("", pattern=r"^([A-Za-z]{2})?$"), threat: bool = False,
                 asn: Optional[int] = Query(None, ge=0, le=4_294_967_295),
                 iface: str = Query("", max_length=64)):
        self.hours, self.ip, self.port, self.direction, self.exporter = hours, ip, port, direction, exporter
        self.side, self.country, self.threat, self.asn, self.iface = side, country, threat, asn, iface

    def query(self, group: str | None) -> dict:
        return build_query(group, self.hours, self.ip, self.port, self.direction, self.exporter, self.side,
                           self.country, self.threat, self.asn, self.iface)


@router.get("/summary")
async def summary(
    db: Annotated[AsyncSession, Depends(get_db)],
    _=Read,
    group: Optional[str] = Depends(get_scoped_group),
    f: Filters = Depends(),
):
    interval = interval_for(f.hours)
    body = {
        "size": 0, "track_total_hits": False,
        "query": f.query(group),
        "aggs": {
            "bytes": {"sum": {"field": "bytes"}},
            "packets": {"sum": {"field": "packets"}},
            "flows": {"sum": {"field": "flows"}},
            "hosts": {"cardinality": {"field": "src_ip"}},
            "timeline": {"date_histogram": {"field": "@timestamp", "fixed_interval": interval,
                                            "min_doc_count": 0, "extended_bounds": {
                                                "min": f"now-{f.hours}h", "max": "now"}},
                         "aggs": {"bytes": {"sum": {"field": "bytes"}}, "flows": {"sum": {"field": "flows"}}}},
            "sources": _top("src_ip"),
            "destinations": _top("dst_ip"),
            "ports": {"terms": {"field": "port", "size": 10, "order": {"bytes": "desc"}},
                      "aggs": {"bytes": {"sum": {"field": "bytes"}}, "flows": {"sum": {"field": "flows"}},
                               "proto": {"terms": {"field": "proto", "size": 1}}}},
            "directions": _top("direction", 4),
            "exporters": _top("exporter_name", 20),
            # traffic by the interface it entered the device on (in_iface) and left it by (out_iface)
            "interfaces_in": _top("in_iface", 10),
            "interfaces_out": _top("out_iface", 10),
            "countries": {**_top("remote_country", 15), "aggs": {**_top("remote_country", 15)["aggs"],
                                                                 "name": {"terms": {"field": "remote_country_name", "size": 1}}}},
            "networks": {**_top("remote_asn", 10), "aggs": {**_top("remote_asn", 10)["aggs"],
                                                            "name": {"terms": {"field": "remote_org", "size": 1}}}},
            "threats": {"filter": {"exists": {"field": "ioc_ip"}}, "aggs": {
                "flows": {"sum": {"field": "flows"}},
                "ips": {**_top("ioc_ip", 10), "aggs": {**_top("ioc_ip", 10)["aggs"],
                                                       "reason": {"terms": {"field": "ioc_reason", "size": 1}},
                                                       "source": {"terms": {"field": "ioc_source", "size": 1}},
                                                       "hosts": {"cardinality": {"field": "remote_ip"}}}}}},
        },
    }
    aggs = (await _search(body)).get("aggregations")
    if not aggs:
        return {"hours": f.hours, "interval": interval, "bytes": 0, "packets": 0, "flows": 0, "hosts": 0,
                "timeline": [], "sources": [], "destinations": [], "ports": [], "directions": [], "exporters": [],
                "countries": [], "networks": [], "interfaces_in": [], "interfaces_out": [], "agents": {},
                "threats": {"flows": 0, "ips": []}}
    ports = [{**row, "proto": (b["proto"]["buckets"] or [{"key": ""}])[0]["key"]}
             for row, b in zip(_rows(aggs["ports"]), aggs["ports"]["buckets"])]
    sources, destinations = _rows(aggs["sources"]), _rows(aggs["destinations"])
    threats = await _mark_trusted(db, group, _threats(aggs.get("threats", {})))
    agents = await _agents(db, group, [r["key"] for r in (*sources, *destinations, *threats["ips"])])
    return {
        "hours": f.hours, "interval": interval, "agents": agents,
        "bytes": int(aggs["bytes"]["value"] or 0), "packets": int(aggs["packets"]["value"] or 0),
        "flows": int(aggs["flows"]["value"] or 0), "hosts": int(aggs["hosts"]["value"] or 0),
        "timeline": _rows(aggs["timeline"]),
        "sources": sources, "destinations": destinations, "ports": ports,
        "directions": _rows(aggs["directions"]), "exporters": _rows(aggs["exporters"]),
        "countries": _named(aggs.get("countries", {})), "networks": _named(aggs.get("networks", {})),
        "interfaces_in": _rows(aggs.get("interfaces_in", {})), "interfaces_out": _rows(aggs.get("interfaces_out", {})),
        "threats": threats,
    }


async def _agents(db: AsyncSession, group: Optional[str], ips) -> dict:
    """ip -> the agents known by that address, so the pages name the host."""
    from app.services.agent_addresses import agents_by_ip
    try:
        return await agents_by_ip(db, [str(ip) for ip in ips], group)
    except Exception:  # noqa: BLE001 — the flows still show without names
        return {}


async def _mark_trusted(db: AsyncSession, group: Optional[str], threats: dict) -> dict:
    """Each listed address with the IoC whitelist entry that covers it (its mode),
    so the page shows "whitelisted" instead of the Whitelist button. Flows written
    before an address was whitelisted keep their threat-intel mark."""
    if not threats["ips"]:
        return threats
    from worker import ioc_whitelist
    try:
        entries = await (ioc_whitelist.load(db, group) if group else ioc_whitelist.load_all(db))
    except Exception:  # noqa: BLE001 — the card still shows the hits
        entries = []
    for row in threats["ips"]:
        entry = ioc_whitelist.match(str(row["key"]), entries) if entries else None
        row["whitelisted"] = entry.mode if entry else None
    return threats


def _threats(agg: dict) -> dict:
    ips = agg.get("ips", {})
    return {"flows": int((agg.get("flows") or {}).get("value") or 0),
            "ips": [{**row, "reason": _first(b.get("reason", {})), "source": _first(b.get("source", {}))}
                    for row, b in zip(_rows(ips), ips.get("buckets", []))]}


def _first(agg: dict) -> str:
    buckets = agg.get("buckets") or []
    return str(buckets[0]["key"]) if buckets else ""


def _named(agg: dict) -> list[dict]:
    """Rows of a terms aggregation with a `name` sub-aggregation (country name, AS owner)."""
    return [{**row, "name": _first(b["name"])} for row, b in zip(_rows(agg), agg.get("buckets", []))]


@router.get("/flows")
async def flows(
    db: Annotated[AsyncSession, Depends(get_db)],
    _=Read,
    group: Optional[str] = Depends(get_scoped_group),
    f: Filters = Depends(),
    size: int = Query(200, ge=1, le=1000),
):
    """The largest conversations (per minute) in the window."""
    body = {"size": size, "track_total_hits": True,
            "query": f.query(group),
            "sort": [{"bytes": "desc"}, {"@timestamp": "desc"}]}
    res = await _search(body)
    hits = res.get("hits", {})
    items = [{"id": h["_id"], **h["_source"]} for h in hits.get("hits", [])]
    ips = {d.get(k) for d in items for k in ("src_ip", "dst_ip", "nat_src_ip", "nat_dst_ip") if d.get(k)}
    return {"total": hits.get("total", {}).get("value", 0), "items": items, "agents": await _agents(db, group, ips)}


@router.get("/ip-activity")
async def ip_activity(
    db: Annotated[AsyncSession, Depends(get_db)],
    _=Read,
    group: Optional[str] = Depends(get_scoped_group),
    ip: str = Query(..., min_length=2, max_length=64),
    hours: int = Query(24, ge=1, le=24 * 30),
):
    """What one address did on the network: the card on alert and case pages."""
    from app.services import netflow_activity
    try:
        out = await netflow_activity.ip_activity(ip, hours, group)
    except ValueError as exc:
        raise HTTPException(422, "ip must be an IP address or network") from exc
    out["agents"] = (await _agents(db, group, [out["ip"]])).get(out["ip"], [])
    return out


def _load(raw: str) -> dict:
    try:
        out = json.loads(raw)
        return out if isinstance(out, dict) else {}
    except (TypeError, ValueError):
        return {}


@router.get("/exporters")
async def exporters(
    user: Annotated[User, Depends(get_current_user)],
    redis: Annotated[aioredis.Redis, Depends(get_redis)],
    _=Read,
    group: Optional[str] = Depends(get_scoped_group),
):
    """Exporters heard from in the last 7 days; unregistered ones (dropped by
    the collector) only for a superadmin, as they belong to no group yet."""
    known = []
    for ip, raw in (await redis.hgetall(EXPORTERS_KEY) or {}).items():
        entry = _load(raw)
        if group is not None and entry.get("group_id") != group:
            continue
        known.append({"ip": ip, "name": entry.get("name", ip), "group_id": entry.get("group_id"),
                      "version": entry.get("version"), "packets": entry.get("packets", 0),
                      "flows": entry.get("flows", 0), "bytes": entry.get("bytes", 0),
                      "last_seen": entry.get("last_seen")})
    unknown = []
    if user.role.name == "superadmin":
        for ip, raw in (await redis.hgetall(UNKNOWN_KEY) or {}).items():
            entry = _load(raw)
            unknown.append({"ip": ip, "count": entry.get("count", 0), "version": entry.get("version"),
                            "last_seen": entry.get("last_seen")})
    by_seen = lambda r: r["last_seen"] or ""  # noqa: E731
    return {"exporters": sorted(known, key=by_seen, reverse=True),
            "unknown": sorted(unknown, key=by_seen, reverse=True)}


@router.get("/detections")
async def detections(
    db: Annotated[AsyncSession, Depends(get_db)],
    _=Read,
    group: Optional[str] = Depends(get_scoped_group),
    hours: int = Query(24, ge=1, le=24 * 30),
    ip: str = Query("", max_length=64),
):
    """The flow detections with their thresholds, and the alerts they raised in
    the window (optionally only those about one source IP)."""
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    values = {k: v for k, v in (await db.execute(select(PlatformSetting.key, PlatformSetting.value).where(
        PlatformSetting.key.in_([d["setting"] for d in DETECTIONS] + ["netflow_detection_enabled"])))).all()}
    where = [Alert.title.startswith(ALERT_PREFIX), Alert.created_at >= since]
    if group is not None:
        where.append(Alert.group_id == group)
    if ip.strip():
        where.append(Alert.source_ip == ip.strip())
    counts_q = select(Alert.title, func.count()).where(*where).group_by(Alert.title)
    counts: dict[str, int] = {}
    for title, n in (await db.execute(counts_q)).all():
        for d in DETECTIONS:
            if title.startswith(d["match"]):
                counts[d["key"]] = counts.get(d["key"], 0) + n
    recent = (await db.execute(select(Alert).where(*where).order_by(Alert.created_at.desc()).limit(20))).scalars().all()
    enabled = (values.get("netflow_detection_enabled") or "true").strip().lower() == "true"
    rules = []
    for d in DETECTIONS:
        threshold = (values.get(d["setting"]) or d["default"]).strip()
        rules.append({"key": d["key"], "title": d["title"], "threshold": threshold, "unit": d["unit"],
                      "setting": d["setting"], "mitre": d["mitre"], "severity": d["severity"],
                      # netflow_detection_enabled switches the five-minute round; these two have their own setting
                      "active": (enabled or d.get("own_switch", False)) and threshold.lower() not in ("0", "", "false"),
                      "alerts": counts.get(d["key"], 0)})
    return {"enabled": enabled, "rules": rules,
            "recent": [{"id": str(a.id), "title": a.title, "severity": a.severity, "status": a.status,
                        "source_ip": a.source_ip, "created_at": a.created_at.isoformat() if a.created_at else None}
                       for a in recent]}
