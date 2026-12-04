"""One address's network activity (app/services/netflow_activity.py) and the
AI tools built on it (assistant_tools network_flows / network_overview)."""
import asyncio

import pytest

from app.services import assistant_tools, netflow_activity as na


def row(key, nbytes, flows=2, **kw):
    return {"key": key, "doc_count": 1, "bytes": {"value": float(nbytes)}, "flows": {"value": float(flows)}, **kw}


RESPONSE = {"hits": {"total": {"value": 42}}, "aggregations": {
    "first": {"value_as_string": "2026-12-04T10:00:00.000Z"}, "last": {"value_as_string": "2026-12-04T12:00:00.000Z"},
    "sent": {"bytes": {"value": 5_000_000.0}, "flows": {"value": 30.0}, "peer_count": {"value": 3},
             "peers": {"buckets": [row("45.9.1.1", 4_000_000)]}},
    "received": {"bytes": {"value": 2048.0}, "flows": {"value": 12.0}, "peer_count": {"value": 1},
                 "peers": {"buckets": [row("45.9.1.1", 2048)]}},
    "ports": {"buckets": [row(443, 5_000_000, proto={"buckets": [{"key": "tcp"}]})]},
    "countries": {"buckets": [row("NL", 4_000_000)]}, "orgs": {"buckets": [row("Bad Hosting", 4_000_000)]},
    "directions": {"buckets": [row("outbound", 5_000_000)]},
    "threats": {"flows": {"value": 7.0}, "ips": {"buckets": [{"key": "45.9.1.1", "reason": {"buckets": [{"key": "C2 feed"}]}}]}},
}}


def test_query_matches_either_end_and_post_nat_in_the_group():
    q = na.activity_query("10.0.0.5", 24, "blue")
    flt = q["query"]["bool"]["filter"]
    assert {"term": {"group_id": "blue"}} in flt
    assert {"term": {"nat_dst_ip": "10.0.0.5/32"}} in flt[-1]["bool"]["should"]
    assert {"term": {"group_id": "blue"}} not in na.activity_query("10.0.0.5", 24, None)["query"]["bool"]["filter"]
    with pytest.raises(ValueError):
        na.activity_query("not-an-ip", 24, None)


def test_shape_and_describe():
    a = na.shape("10.0.0.5", 24, RESPONSE)
    assert a["summaries"] == 42 and a["sent"]["peer_count"] == 3 and a["sent"]["top_peers"][0]["key"] == "45.9.1.1"
    assert a["services"] == [{"key": 443, "bytes": 5_000_000, "flows": 2, "proto": "tcp"}]
    assert a["threat_intel"] == {"flows": 7, "addresses": [{"ip": "45.9.1.1", "reason": "C2 feed"}]}
    text = na.describe(a, [{"hostname": "fin-ws-07"}])
    assert "10.0.0.5 (agent fin-ws-07)" in text and "sent 4.8 MB in 30 flows to 3 addresses" in text
    assert "tcp/443" in text and "THREAT INTEL: 7 flows" in text and "C2 feed" in text
    empty = na.shape("10.0.0.9", 24, {"hits": {"total": {"value": 0}}, "aggregations": {}})
    assert na.describe(empty) == "No network flows for 10.0.0.9 in the last 24 hours."


def test_network_flows_tool(monkeypatch):
    calls = []

    async def ip_activity(ip, hours, group):
        calls.append((ip, hours, group))
        return na.shape(ip, hours, RESPONSE)

    async def agents_by_ip(db, ips, group=None):
        return {"10.0.0.5": [{"id": "a1", "hostname": "fin-ws-07", "status": "online"}]}

    monkeypatch.setattr(na, "ip_activity", ip_activity)
    import app.services.agent_addresses as aa
    monkeypatch.setattr(aa, "agents_by_ip", agents_by_ip)
    out = asyncio.run(assistant_tools.run_tool("network_flows", {"ip": "10.0.0.5", "hours": 9999}, None, "blue"))
    assert calls == [("10.0.0.5", 720, "blue")] and out["agents"][0]["hostname"] == "fin-ws-07"
    assert asyncio.run(assistant_tools.run_tool("network_flows", {}, None, "blue")) == {"error": "ip or hostname is required"}

    async def broken(ip, hours, group):
        raise ValueError("bad")
    monkeypatch.setattr(na, "ip_activity", broken)
    assert "not an IP" in asyncio.run(assistant_tools.run_tool("network_flows", {"ip": "x"}, None, None))["error"]


def test_network_tools_are_read_only_investigation_tools():
    from app.services import investigation_ledger, investigator
    names = {t["name"] for t in assistant_tools.TOOLS}
    for tool in ("network_flows", "network_overview"):
        assert tool in names and tool in investigator.READ_ONLY_TOOLS and tool in investigation_ledger.SIEM_TOOLS
