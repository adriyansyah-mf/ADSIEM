# worker/worker/netflow/detect.py
"""Detections over the flow summaries, every few minutes, as Elasticsearch
aggregations (never by pulling flows into Python):

- large outbound transfer: an internal host sent more than netflow_exfil_mb to
  the internet in the last hour (T1048, exfiltration over an alternative protocol)
- port scan: one internal source reached netflow_scan_ports or more ports of one host
  in 15 minutes (T1046)
- host sweep: one internal source reached netflow_sweep_hosts or more hosts on one port
  in 15 minutes (T1046)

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
DEFAULTS = {"netflow_exfil_mb": 1024, "netflow_scan_ports": 100, "netflow_sweep_hosts": 50}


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


async def detect_loop() -> None:
    await asyncio.sleep(60)
    while True:
        try:
            await run_once()
        except Exception as exc:  # noqa: BLE001 — ES down: try again next round
            log.warning("netflow_detection_failed", error=str(exc))
        await asyncio.sleep(INTERVAL)
