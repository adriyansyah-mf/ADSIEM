# worker/worker/netflow/detect.py
"""Detections over the flow summaries, every few minutes, as Elasticsearch
aggregations (never by pulling flows into Python):

- large outbound transfer: an internal host sent more than netflow_exfil_mb to
  the internet in the last hour (T1048, exfiltration over an alternative protocol)
- port scan: one internal source reached netflow_scan_ports or more ports of one host
  in 15 minutes (T1046)
- host sweep: one internal source reached netflow_sweep_hosts or more hosts on one port
  in 15 minutes (T1046)
- beaconing: an internal host contacted one internet address and port at a
  regular interval over TCP/UDP (at least netflow_beacon_events active minutes in 6 hours,
  80% of the gaps within 20% of the median gap of 2 minutes or more): malware
  calling home to its command-and-control server (T1071). Every third round.
  Destinations in netflow_beacon_ignore (CIDRs, AS numbers) and those reached
  by BEACON_POPULAR or more internal hosts (a shared service) are skipped.

Raised by the collector as soon as a minute is written, not in the round:

- threat-intel match: a flow to or from an address on the IP IoC blocklist
  (enrich.py), setting netflow_ioc_alerts (high; T1071 when an internal host
  reached out)
- exporter silent: a registered exporter sent nothing for netflow_silent_minutes
  (medium), once per silence

Alerts go through alert_manager.create_alert, so suppressions, the IoC
whitelist and its 30-minute dedup per (title, source IP) apply.
"""
from __future__ import annotations

import asyncio
import ipaddress
import statistics
import time
from dataclasses import dataclass, field

import structlog

from worker.netflow import store
from worker.settings_cache import get_setting

log = structlog.get_logger()

# Shared with collector (which imports this module; it must not be imported back from here,
# or its Prometheus metrics register twice) and server-api/app/api/routes/netflow.py
EXPORTERS_KEY = "siem:netflow:exporters"
INTERVAL = 300
EXFIL_WINDOW, SCAN_WINDOW = "now-60m", "now-15m"
DEFAULTS = {"netflow_exfil_mb": 1024, "netflow_scan_ports": 100, "netflow_sweep_hosts": 50,
            "netflow_silent_minutes": 15, "netflow_beacon_events": 12}
BEACON_WINDOW_MIN = 360        # minutes looked back
BEACON_EVERY = 3               # rounds between beacon checks (15 minutes)
BEACON_MIN_GAP = 2             # minutes: a gap of 1 is a connection that stays open, not a beacon
BEACON_MIN_SPAN = 60           # minutes between the first and the last contact
BEACON_SCORE = 0.8             # share of gaps within tolerance of the median gap
BEACON_POPULAR = 10            # a destination this many internal hosts reach is a shared service
BEACON_MAX_ACTIVE = BEACON_WINDOW_MIN // BEACON_MIN_GAP + 10   # more active minutes: always on
BEACON_CANDIDATES = 500        # pairs examined per round
BEACON_BATCH = 100             # pairs per histogram query (100 x 360 buckets, under search.max_buckets)
BEACON_REALERT = 24 * 3600     # seconds before the same pair is reported again
# TCP/UDP only: ICMP to the internet at a fixed interval is nearly always a ping monitor
BEACON_FILTER = [{"term": {"direction": "outbound"}}, {"terms": {"proto": ["tcp", "udp"]}}]
_beacon_alerted: dict[tuple, float] = {}
_round = 0
SILENT_KEY = "siem:netflow:silent"     # exporter ip -> the last_seen it was reported silent at


@dataclass
class Finding:
    kind: str                     # exfil | port_scan | sweep | beacon
    group_id: str
    src: str
    value: int                    # bytes, ports or hosts
    target: str = ""              # destination host (port scan) or port (sweep)
    detail: dict = field(default_factory=dict)


def _range(since: str, extra: list | None = None) -> dict:
    return {"bool": {"filter": [{"range": {"@timestamp": {"gte": since}}}, *(extra or [])]}}


def exfil_query() -> dict:
    return {"size": 0, "query": _range(EXFIL_WINDOW, [{"term": {"direction": "outbound"}}]),
            "aggs": {"groups": {"terms": {"field": "group_id", "size": 200}, "aggs": {
                "src": {"terms": {"field": "src_ip", "size": 50, "order": {"bytes": "desc"}}, "aggs": {
                    "bytes": {"sum": {"field": "bytes"}},
                    "dst": {"terms": {"field": "dst_ip", "size": 5, "order": {"bytes": "desc"}},
                            "aggs": {"bytes": {"sum": {"field": "bytes"}}}},
                    "ports": {"terms": {"field": "port", "size": 5, "order": {"bytes": "desc"}},
                              "aggs": {"bytes": {"sum": {"field": "bytes"}}}}}}}}}}


def scan_query() -> dict:
    # internal sources only: an internet-facing firewall sees scans from outside all day long
    return {"size": 0, "query": _range(SCAN_WINDOW, [{"terms": {"proto": ["tcp", "udp"]}},
                                                     {"terms": {"direction": ["internal", "outbound"]}}]),
            "aggs": {"groups": {"terms": {"field": "group_id", "size": 200}, "aggs": {
                "src": {"terms": {"field": "src_ip", "size": 500}, "aggs": {
                    "by_dst": {"terms": {"field": "dst_ip", "size": 3, "order": {"n": "desc"}},
                               "aggs": {"n": {"cardinality": {"field": "port"}}}},
                    "by_port": {"terms": {"field": "port", "size": 3, "order": {"n": "desc"}},
                                "aggs": {"n": {"cardinality": {"field": "dst_ip"}}}}}}}}}}


def exfil_findings(resp: dict, threshold_bytes: int) -> list[Finding]:
    out = []
    for g in resp.get("aggregations", {}).get("groups", {}).get("buckets", []):
        for s in g["src"]["buckets"]:
            total = int(s["bytes"]["value"] or 0)
            if total < threshold_bytes:
                continue
            out.append(Finding("exfil", g["key"], s["key"], total, detail={
                "top_destinations": [{"ip": d["key"], "bytes": int(d["bytes"]["value"] or 0)}
                                     for d in s["dst"]["buckets"]],
                "top_ports": [{"port": p["key"], "bytes": int(p["bytes"]["value"] or 0)}
                              for p in s["ports"]["buckets"]]}))
    return out


def scan_findings(resp: dict, ports: int, hosts: int) -> list[Finding]:
    out = []
    for g in resp.get("aggregations", {}).get("groups", {}).get("buckets", []):
        for s in g["src"]["buckets"]:
            top_dst = s["by_dst"]["buckets"][:1]
            if top_dst and top_dst[0]["n"]["value"] >= ports:
                out.append(Finding("port_scan", g["key"], s["key"], int(top_dst[0]["n"]["value"]),
                                   target=top_dst[0]["key"]))
            top_port = s["by_port"]["buckets"][:1]
            if top_port and top_port[0]["n"]["value"] >= hosts:
                out.append(Finding("sweep", g["key"], s["key"], int(top_port[0]["n"]["value"]),
                                   target=str(top_port[0]["key"])))
    return out


def parse_ignore(value: str) -> tuple[list[str], list[int]]:
    """(networks, AS numbers) from netflow_beacon_ignore: "173.243.128.0/20, AS40934 13335"."""
    nets, asns = [], []
    for part in (value or "").replace(",", " ").split():
        if part.upper().startswith("AS") and part[2:].isdigit():
            asns.append(int(part[2:]))
        elif part.isdigit():
            asns.append(int(part))
        else:
            try:
                nets.append(str(ipaddress.ip_network(part, strict=False)))
            except ValueError:
                log.warning("netflow_beacon_ignore_invalid", entry=part[:64])
    return nets, asns


def beacon_pairs_query(min_events: int, ignore: tuple[list[str], list[int]] = ([], [])) -> dict:
    """Outbound (group, host, remote, port) pairs seen often enough, and how many
    internal hosts reach each remote address (to skip shared services)."""
    nets, asns = ignore
    must_not = ([{"terms": {"dst_ip": nets}}] if nets else []) + ([{"terms": {"remote_asn": asns}}] if asns else [])
    query = _range(f"now-{BEACON_WINDOW_MIN}m", BEACON_FILTER)
    if must_not:
        query["bool"]["must_not"] = must_not
    return {"size": 0, "query": query, "aggs": {
        "pairs": {"multi_terms": {"terms": [{"field": "group_id"}, {"field": "src_ip"}, {"field": "dst_ip"},
                                           {"field": "port"}],
                                 "min_doc_count": min_events, "size": 10_000, "order": {"_count": "asc"}}},
        "popular": {"terms": {"field": "dst_ip", "size": 1000, "order": {"hosts": "desc"}},
                    "aggs": {"hosts": {"cardinality": {"field": "src_ip"}}}}}}


def beacon_candidates(resp: dict) -> list[tuple]:
    aggs = resp.get("aggregations") or {}
    popular = {b["key"] for b in aggs.get("popular", {}).get("buckets", []) if b["hosts"]["value"] >= BEACON_POPULAR}
    out = []
    for b in aggs.get("pairs", {}).get("buckets", []):
        group, src, dst, port = b["key"]
        if dst in popular or b["doc_count"] > BEACON_MAX_ACTIVE * 4:  # a few documents a minute at most
            continue
        out.append((str(group), str(src), str(dst), int(port)))
    return out[:BEACON_CANDIDATES]


def beacon_histogram_query(pairs: list[tuple]) -> dict:
    hist = {"date_histogram": {"field": "@timestamp", "fixed_interval": "1m", "min_doc_count": 1},
            "aggs": {"bytes": {"sum": {"field": "bytes"}}}}
    return {"size": 0, "query": _range(f"now-{BEACON_WINDOW_MIN}m", BEACON_FILTER),
            "aggs": {"pairs": {"filters": {"filters": {
                str(i): {"bool": {"filter": [{"term": {"group_id": g}}, {"term": {"src_ip": s}},
                                             {"term": {"dst_ip": d}}, {"term": {"port": p}}]}}
                for i, (g, s, d, p) in enumerate(pairs)}},
                "aggs": {"minutes": hist,
                         "country": {"terms": {"field": "remote_country", "size": 1}},
                         "org": {"terms": {"field": "remote_org", "size": 1}},
                         "asn": {"terms": {"field": "remote_asn", "size": 1}}}}}}


def beacon_score(minutes: list[int], nbytes: list[float], min_events: int) -> dict | None:
    """How regular a pair's active minutes are; None when it is not a beacon."""
    if len(minutes) < min_events or len(minutes) > BEACON_MAX_ACTIVE:
        return None
    gaps = [b - a for a, b in zip(minutes, minutes[1:])]
    interval = statistics.median(gaps)
    span = minutes[-1] - minutes[0]
    if interval < BEACON_MIN_GAP or span < BEACON_MIN_SPAN:
        return None
    tolerance = max(1.0, 0.2 * interval)
    score = sum(abs(g - interval) <= tolerance for g in gaps) / len(gaps)
    if score < BEACON_SCORE:
        return None
    mean = statistics.fmean(nbytes) if nbytes else 0
    return {"interval": round(interval, 1), "score": round(score, 2), "span": span, "bytes": int(sum(nbytes)),
            "bytes_cv": round(statistics.pstdev(nbytes) / mean, 2) if mean else 0.0}


def beacon_findings(pairs: list[tuple], resp: dict, min_events: int) -> list[Finding]:
    buckets = (resp.get("aggregations") or {}).get("pairs", {}).get("buckets", {})
    out = []
    for i, (group, src, dst, port) in enumerate(pairs):
        b = buckets.get(str(i))
        if not b:
            continue
        rows = b["minutes"]["buckets"]
        found = beacon_score([r["key"] // 60_000 for r in rows], [r["bytes"]["value"] or 0 for r in rows], min_events)
        if not found:
            continue
        for name, field_ in (("country", "remote_country"), ("org", "remote_org"), ("asn", "remote_asn")):
            top = b.get(name, {}).get("buckets") or []
            if top:
                found[field_] = top[0]["key"]
        out.append(Finding("beacon", group, src, len(rows), target=dst, detail={"port": port, **found}))
    return out


async def beacon_round(min_events: int, ignore: tuple[list[str], list[int]] = ([], []), now: float | None = None) -> list[Finding]:
    pairs = beacon_candidates(await store.search(beacon_pairs_query(min_events, ignore)))
    found = []
    for i in range(0, len(pairs), BEACON_BATCH):
        batch = pairs[i:i + BEACON_BATCH]
        found += beacon_findings(batch, await store.search(beacon_histogram_query(batch)), min_events)
    now = now if now is not None else time.time()
    for key, when in list(_beacon_alerted.items()):
        if now - when >= BEACON_REALERT:
            del _beacon_alerted[key]
    fresh = []
    for f in found:  # once a day per pair: a beacon goes on for days, one alert is enough
        key = (f.group_id, f.src, f.target, f.detail["port"])
        if key not in _beacon_alerted:
            _beacon_alerted[key] = now
            fresh.append(f)
    return fresh


def _human(nbytes: int) -> str:
    size = float(nbytes)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
        size /= 1024
    return f"{nbytes} B"


def rule_match(f: Finding) -> dict:
    if f.kind == "exfil":
        title = f"[NetFlow] Large outbound transfer from {f.src}: {_human(f.value)} in 1 hour"
        level, tags = "high", ["netflow", "attack.exfiltration", "attack.t1048"]
        fields = {"source.ip": f.src, "network.bytes_sent": f.value, **f.detail}
        if f.detail.get("top_destinations"):
            fields["destination.ip"] = f.detail["top_destinations"][0]["ip"]
    elif f.kind == "port_scan":
        title = f"[NetFlow] Port scan: {f.src} reached {f.value} ports on {f.target} in 15 minutes"
        level, tags = "medium", ["netflow", "attack.discovery", "attack.t1046"]
        fields = {"source.ip": f.src, "destination.ip": f.target, "unique_ports": f.value}
    elif f.kind == "beacon":
        d = f.detail
        title = f"[NetFlow] Beaconing: {f.src} contacted {f.target} on port {d['port']} at a regular interval"
        level, tags = "medium", ["netflow", "attack.command_and_control", "attack.t1071"]
        fields = {"source.ip": f.src, "destination.ip": f.target, "destination.port": d["port"],
                  "beacon.interval_minutes": d["interval"], "beacon.contacts": f.value,
                  "beacon.regularity": d["score"], "beacon.span_minutes": d["span"],
                  "network.bytes": d["bytes"], "beacon.bytes_cv": d["bytes_cv"]}
        for k in ("remote_country", "remote_org", "remote_asn"):
            if d.get(k):
                fields[k] = d[k]
    else:
        title = f"[NetFlow] Host sweep: {f.src} reached {f.value} hosts on port {f.target} in 15 minutes"
        level, tags = "medium", ["netflow", "attack.discovery", "attack.t1046"]
        fields = {"source.ip": f.src, "destination.port": f.target, "unique_hosts": f.value}
    return {"id": f"netflow-{f.kind}", "title": title, "level": level, "tags": tags,
            "mitre_tags": [t for t in tags if t.startswith("attack.t")], "matched_fields": fields}


async def _int(key: str) -> int:
    try:
        return int(await get_setting(key, str(DEFAULTS[key])))
    except (TypeError, ValueError):
        return DEFAULTS[key]


async def run_once() -> list[Finding]:
    if (await get_setting("netflow_detection_enabled", "true")).strip().lower() != "true":
        return []
    findings = []
    exfil_mb = await _int("netflow_exfil_mb")
    if exfil_mb > 0:
        findings += exfil_findings(await store.search(exfil_query()), exfil_mb * 1024 * 1024)
    ports, hosts = await _int("netflow_scan_ports"), await _int("netflow_sweep_hosts")
    if ports > 0 or hosts > 0:
        findings += scan_findings(await store.search(scan_query()), ports or 10**9, hosts or 10**9)
    global _round
    events = await _int("netflow_beacon_events")
    if events > 0 and _round % BEACON_EVERY == 0:
        try:
            findings += await beacon_round(events, parse_ignore(await get_setting("netflow_beacon_ignore", "")))
        except Exception as exc:  # noqa: BLE001 — the other detections still alert
            log.warning("netflow_beacon_failed", error=str(exc))
    _round += 1
    from worker.alert_manager import create_alert
    for f in findings:
        try:
            match = rule_match(f)
            await create_alert(rule_match=match, event_id=None, agent_id=None, group_id=f.group_id,
                               source_ip=f.src, hostname=None, event_fields=match["matched_fields"])
        except Exception as exc:  # noqa: BLE001 — one failed alert must not stop the rest
            log.warning("netflow_alert_failed", kind=f.kind, src=f.src, error=str(exc))
    if findings:
        log.info("netflow_detections", count=len(findings), kinds=sorted({f.kind for f in findings}))
    return findings


def ioc_matches(hits: list) -> list[dict]:
    """One alert per (group, internal host, listed address) from a written
    minute's hits (enrich.Enricher.apply), its bytes summed."""
    merged: dict[tuple, dict] = {}
    for doc, hit in hits:
        other = doc["dst_ip"] if hit.ip == doc["src_ip"] else doc["src_ip"]
        key = (doc["group_id"], other, hit.ip)
        m = merged.get(key)
        if m is None:
            m = merged[key] = {"group_id": doc["group_id"], "peer": other, "hit": hit, "bytes": 0, "flows": 0,
                               "ports": set(), "outbound": False, "doc": doc}
        m["bytes"] += doc.get("bytes", 0)
        m["flows"] += doc.get("flows", 0)
        if doc.get("port"):
            m["ports"].add(f"{doc.get('proto', '')}/{doc['port']}")
        m["outbound"] |= hit.ip == doc["dst_ip"]
    out = []
    for m in merged.values():
        hit, doc = m["hit"], m["doc"]
        why = (hit.reason or hit.source).splitlines()[0][:80]
        if m["outbound"]:
            title = f"[NetFlow] Threat-intel match: {m['peer']} contacted {hit.ip} ({why})"
            tags = ["netflow", "threat_intel", "attack.command_and_control", "attack.t1071"]
        else:
            title = f"[NetFlow] Threat-intel match: {hit.ip} reached {m['peer']} ({why})"
            tags = ["netflow", "threat_intel"]
        fields = {"source.ip": doc["src_ip"], "destination.ip": doc["dst_ip"], "network.bytes": m["bytes"],
                  "flows": m["flows"], "services": sorted(m["ports"])[:10], "ioc.value": hit.ip,
                  "ioc.network": hit.cidr, "ioc.source": hit.source, "ioc.reason": hit.reason[:500]}
        for k in ("remote_country", "remote_country_name", "remote_asn", "remote_org"):
            if doc.get(k):
                fields[k] = doc[k]
        out.append({"group_id": m["group_id"], "source_ip": m["peer"], "match": {
            "id": "netflow-threat-intel", "title": title, "level": "high", "tags": tags,
            "mitre_tags": [t for t in tags if t.startswith("attack.t")], "matched_fields": fields}})
    return out


async def raise_ioc_alerts(hits: list) -> int:
    if not hits or (await get_setting("netflow_ioc_alerts", "true")).strip().lower() != "true":
        return 0
    from worker.alert_manager import create_alert
    raised = 0
    for a in ioc_matches(hits):
        try:
            await create_alert(rule_match=a["match"], event_id=None, agent_id=None, group_id=a["group_id"],
                               source_ip=a["source_ip"], hostname=None, event_fields=a["match"]["matched_fields"])
            raised += 1
        except Exception as exc:  # noqa: BLE001
            log.warning("netflow_alert_failed", kind="threat_intel", src=a["source_ip"], error=str(exc))
    return raised


def silent_exporters(entries: dict, alerted: dict, now, minutes: int, registered) -> tuple[list, list]:
    """(exporters to alert on, exporters to forget). entries: ip -> exporter stats
    (collector.EXPORTERS_KEY); alerted: ip -> the last_seen already reported.
    Only registered exporters count; one alert per silence, cleared when it sends again."""
    from datetime import datetime, timedelta
    due, clear = [], []
    for ip, last in alerted.items():
        entry = entries.get(ip)
        if entry is None or entry.get("last_seen") != last:
            clear.append(ip)
    if minutes <= 0:
        return [], list(alerted)
    for ip, entry in entries.items():
        seen = entry.get("last_seen")
        if not seen or alerted.get(ip) == seen or not registered(ip):
            continue
        try:
            when = datetime.fromisoformat(seen)
        except ValueError:
            continue
        if now - when >= timedelta(minutes=minutes):
            due.append((ip, entry, int((now - when).total_seconds() // 60)))
    return due, clear


async def check_silent(redis, registered, now=None) -> int:
    import json
    from datetime import datetime, timezone
    now = now or datetime.now(timezone.utc)
    entries = {}
    for ip, raw in (await redis.hgetall(EXPORTERS_KEY) or {}).items():
        try:
            entries[ip] = json.loads(raw)
        except (TypeError, ValueError):
            continue
    alerted = await redis.hgetall(SILENT_KEY) or {}
    due, clear = silent_exporters(entries, alerted, now, await _int("netflow_silent_minutes"), registered)
    if clear:
        await redis.hdel(SILENT_KEY, *clear)
    if not due:
        return 0
    from worker.alert_manager import create_alert
    for ip, entry, mins in due:
        name = entry.get("name") or ip
        match = {"id": "netflow-exporter-silent", "level": "medium", "tags": ["netflow", "health"], "mitre_tags": [],
                 "title": f"[NetFlow] Exporter {name} ({ip}) stopped sending flows",
                 "matched_fields": {"exporter.ip": ip, "exporter.name": name, "last_flow": entry.get("last_seen"),
                                    "silent_minutes": mins}}
        try:
            # no source_ip: the exporter is the organisation's own device, never something to block
            await create_alert(rule_match=match, event_id=None, agent_id=None, group_id=entry.get("group_id") or "default",
                               source_ip=None, hostname=name, event_fields=match["matched_fields"])
            await redis.hset(SILENT_KEY, mapping={ip: entry["last_seen"]})
        except Exception as exc:  # noqa: BLE001
            log.warning("netflow_alert_failed", kind="exporter_silent", src=ip, error=str(exc))
    return len(due)


async def detect_loop() -> None:
    await asyncio.sleep(60)
    while True:
        try:
            await run_once()
        except Exception as exc:  # noqa: BLE001 — ES down: try again next round
            log.warning("netflow_detection_failed", error=str(exc))
        await asyncio.sleep(INTERVAL)
