# worker/worker/netflow/detect.py
"""Detections over the flow summaries, every few minutes, as Elasticsearch
aggregations (never by pulling flows into Python):

- large outbound transfer: an internal host sent more than netflow_exfil_mb to
  the internet in the last hour (T1048, exfiltration over an alternative protocol)
- port scan: one internal source reached netflow_scan_ports or more ports of one host
  in 15 minutes (T1046)
- host sweep: one internal source reached netflow_sweep_hosts or more hosts on one port
  in 15 minutes (T1046)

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
from dataclasses import dataclass, field

import structlog

from worker.netflow import store
from worker.settings_cache import get_setting

log = structlog.get_logger()

INTERVAL = 300
EXFIL_WINDOW, SCAN_WINDOW = "now-60m", "now-15m"
DEFAULTS = {"netflow_exfil_mb": 1024, "netflow_scan_ports": 100, "netflow_sweep_hosts": 50,
            "netflow_silent_minutes": 15}
SILENT_KEY = "siem:netflow:silent"     # exporter ip -> the last_seen it was reported silent at


@dataclass
class Finding:
    kind: str                     # exfil | port_scan | sweep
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
    from worker.netflow.collector import EXPORTERS_KEY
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
