"""What one address did on the network, from the NetFlow/IPFIX summaries
(worker/worker/netflow, indices netflow-*): volume each way, who it talked
to on which services, countries, threat-intel hits, first and last flow.

One compact answer shared by the alert and case pages (GET
/api/netflow/ip-activity), the AI assistant tool and Investigate AI, so every
place that shows an IP can say what its traffic looked like.
"""
from __future__ import annotations

import ipaddress

from app.core import es_client

INDEX_PATTERN = "netflow-*"   # worker/worker/netflow/store.py
MAX_HOURS = 24 * 30
TOP = 8


def _net(ip: str) -> str:
    return str(ipaddress.ip_network(ip.strip(), strict=False))


def activity_query(ip: str, hours: int, group: str | None) -> dict:
    net = _net(ip)
    filters: list[dict] = [{"range": {"@timestamp": {"gte": f"now-{hours}h"}}}]
    if group is not None:
        filters.append({"term": {"group_id": group}})
    side = lambda *fields: {"bool": {"should": [{"term": {f: net}} for f in fields],  # noqa: E731
                                     "minimum_should_match": 1}}
    top = lambda field, n=TOP: {"terms": {"field": field, "size": n, "order": {"bytes": "desc"}},  # noqa: E731
                                "aggs": {"bytes": {"sum": {"field": "bytes"}}, "flows": {"sum": {"field": "flows"}}}}
    return {"size": 0, "track_total_hits": True,
            "query": {"bool": {"filter": [*filters, side("src_ip", "dst_ip", "nat_src_ip", "nat_dst_ip")]}},
            "aggs": {
                "first": {"min": {"field": "@timestamp"}}, "last": {"max": {"field": "@timestamp"}},
                "sent": {"filter": side("src_ip", "nat_src_ip"), "aggs": {
                    "bytes": {"sum": {"field": "bytes"}}, "flows": {"sum": {"field": "flows"}},
                    "peers": top("dst_ip"), "peer_count": {"cardinality": {"field": "dst_ip"}}}},
                "received": {"filter": side("dst_ip", "nat_dst_ip"), "aggs": {
                    "bytes": {"sum": {"field": "bytes"}}, "flows": {"sum": {"field": "flows"}},
                    "peers": top("src_ip"), "peer_count": {"cardinality": {"field": "src_ip"}}}},
                "ports": {**top("port"), "aggs": {**top("port")["aggs"], "proto": {"terms": {"field": "proto", "size": 1}}}},
                "countries": top("remote_country", 5),
                "orgs": top("remote_org", 5),
                "directions": top("direction", 4),
                "threats": {"filter": {"exists": {"field": "ioc_ip"}}, "aggs": {
                    "flows": {"sum": {"field": "flows"}},
                    "ips": {"terms": {"field": "ioc_ip", "size": 5}, "aggs": {
                        "reason": {"terms": {"field": "ioc_reason", "size": 1}}}}}},
            }}


def _rows(agg: dict) -> list[dict]:
    return [{"key": b["key"], "bytes": int(b["bytes"]["value"] or 0), "flows": int(b["flows"]["value"] or 0)}
            for b in (agg or {}).get("buckets", [])]


def _first(agg: dict) -> str:
    buckets = (agg or {}).get("buckets") or []
    return str(buckets[0]["key"]) if buckets else ""


def shape(ip: str, hours: int, resp: dict) -> dict:
    aggs = resp.get("aggregations") or {}
    total = (resp.get("hits") or {}).get("total", {}).get("value", 0)
    side = lambda name: {"bytes": int(aggs.get(name, {}).get("bytes", {}).get("value") or 0),  # noqa: E731
                         "flows": int(aggs.get(name, {}).get("flows", {}).get("value") or 0),
                         "peer_count": int(aggs.get(name, {}).get("peer_count", {}).get("value") or 0),
                         "top_peers": _rows(aggs.get(name, {}).get("peers"))}
    threats = aggs.get("threats", {})
    return {
        "ip": ip, "hours": hours, "summaries": total,
        "first_seen": (aggs.get("first") or {}).get("value_as_string"),
        "last_seen": (aggs.get("last") or {}).get("value_as_string"),
        "sent": side("sent"), "received": side("received"),
        "services": [{**row, "proto": _first(b.get("proto"))}
                     for row, b in zip(_rows(aggs.get("ports")), (aggs.get("ports") or {}).get("buckets", []))],
        "countries": _rows(aggs.get("countries")), "networks": _rows(aggs.get("orgs")),
        "directions": _rows(aggs.get("directions")),
        "threat_intel": {"flows": int((threats.get("flows") or {}).get("value") or 0),
                         "addresses": [{"ip": b["key"], "reason": _first(b.get("reason"))}
                                       for b in (threats.get("ips") or {}).get("buckets", [])]},
    }


async def ip_activity(ip: str, hours: int = 24, group: str | None = None) -> dict:
    """Raises ValueError for something that is not an address or network."""
    hours = max(1, min(int(hours), MAX_HOURS))
    query = activity_query(ip, hours, group)
    resp = await es_client._get_client().post(
        f"/{INDEX_PATTERN}/_search", json=query, params={"ignore_unavailable": "true", "allow_no_indices": "true"})
    resp.raise_for_status()
    return shape(_net(ip).removesuffix("/32").removesuffix("/128"), hours, resp.json())


def _human(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def describe(a: dict, agents: list[dict] | None = None) -> str:
    """A few lines of plain text for an LLM prompt or a case note."""
    if not a["summaries"]:
        return f"No network flows for {a['ip']} in the last {a['hours']} hours."
    who = f" (agent {', '.join(x['hostname'] for x in agents)})" if agents else ""
    lines = [f"Network flows for {a['ip']}{who}, last {a['hours']} hours (first {a['first_seen']}, last {a['last_seen']}):",
             f"- sent {_human(a['sent']['bytes'])} in {a['sent']['flows']} flows to {a['sent']['peer_count']} addresses; "
             f"received {_human(a['received']['bytes'])} in {a['received']['flows']} flows from {a['received']['peer_count']}"]
    if a["sent"]["top_peers"]:
        lines.append("- top destinations: " + ", ".join(f"{p['key']} ({_human(p['bytes'])})" for p in a["sent"]["top_peers"][:5]))
    if a["received"]["top_peers"]:
        lines.append("- top sources: " + ", ".join(f"{p['key']} ({_human(p['bytes'])})" for p in a["received"]["top_peers"][:5]))
    if a["services"]:
        lines.append("- services: " + ", ".join(f"{s['proto']}/{s['key']} ({_human(s['bytes'])})" for s in a["services"][:6]))
    if a["countries"]:
        lines.append("- remote countries: " + ", ".join(f"{c['key']} ({_human(c['bytes'])})" for c in a["countries"]))
    if a["networks"]:
        lines.append("- remote networks: " + ", ".join(n["key"] for n in a["networks"]))
    if a["threat_intel"]["flows"]:
        lines.append(f"- THREAT INTEL: {a['threat_intel']['flows']} flows touched listed addresses: "
                     + ", ".join(f"{t['ip']} ({t['reason']})" for t in a["threat_intel"]["addresses"]))
    return "\n".join(lines)
