# tests/server-api/test_netflow_api.py
"""/api/netflow: query building, group scoping of flows and exporters, and the
unregistered exporters only a superadmin sees."""
import asyncio
import json
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI

from app.api.routes import netflow
from app.core.database import get_db
from app.core.deps import get_current_user
from app.core.redis_client import get_redis


def user(group="blue", role="analyst"):
    return SimpleNamespace(id=uuid4(), group_id=group, username=role,
                           role=SimpleNamespace(name=role, permissions=[SimpleNamespace(name="alerts:read")]))


class FakeRedis:
    def __init__(self, hashes):
        self.hashes = hashes

    async def hgetall(self, key):
        return dict(self.hashes.get(key, {}))


@pytest.fixture
def env(monkeypatch):
    state = SimpleNamespace(user=user(), bodies=[], response={})

    async def search(body):
        state.bodies.append(body)
        return state.response

    monkeypatch.setattr(netflow, "_search", search)
    from worker import ioc_whitelist
    state.trusted, state.trusted_groups = [], []

    async def load(db, group):
        state.trusted_groups.append(group)
        return state.trusted

    async def load_all(db):
        state.trusted_groups.append("*all")
        return state.trusted

    monkeypatch.setattr(ioc_whitelist, "load", load)
    monkeypatch.setattr(ioc_whitelist, "load_all", load_all)
    redis = FakeRedis({
        netflow.EXPORTERS_KEY: {
            "10.0.0.1": json.dumps({"name": "fw-blue", "group_id": "blue", "flows": 10, "last_seen": "2026-12-04T10:00:00"}),
            "10.9.0.1": json.dumps({"name": "fw-red", "group_id": "red", "flows": 3, "last_seen": "2026-12-04T09:00:00"}),
        },
        netflow.UNKNOWN_KEY: {"172.16.0.9": json.dumps({"count": 4, "version": 9, "last_seen": "2026-12-04T10:00:00"})},
    })
    app = FastAPI()
    app.include_router(netflow.router)
    app.dependency_overrides[get_current_user] = lambda: state.user
    app.dependency_overrides[get_redis] = lambda: redis
    app.dependency_overrides[get_db] = lambda: None
    state.client = lambda: httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")
    return state


def get(env, path, **params):
    async def go():
        async with env.client() as c:
            return await c.get(path, params=params)
    return asyncio.run(go())


def test_build_query_filters():
    q = netflow.build_query("blue", 6, "10.0.0.0/24", 443, "outbound", "fw-01")["bool"]["filter"]
    assert q[0] == {"range": {"@timestamp": {"gte": "now-6h"}}}
    assert {"term": {"group_id": "blue"}} in q and {"term": {"port": 443}} in q
    assert {"term": {"direction": "outbound"}} in q and {"term": {"exporter_name": "fw-01"}} in q
    assert q[2]["bool"]["should"][0] == {"term": {"src_ip": "10.0.0.0/24"}}
    assert netflow.build_query(None, 1)["bool"]["filter"] == [{"range": {"@timestamp": {"gte": "now-1h"}}}]


def test_summary_is_group_scoped_and_shaped(env):
    env.response = {"aggregations": {
        "bytes": {"value": 2048.0}, "packets": {"value": 10.0}, "flows": {"value": 4.0}, "hosts": {"value": 2},
        "timeline": {"buckets": [{"key": 1, "key_as_string": "2026-12-04T10:00:00.000Z",
                                  "bytes": {"value": 2048.0}, "flows": {"value": 4.0}}]},
        "sources": {"buckets": [{"key": "10.0.0.5", "bytes": {"value": 2000.0}, "flows": {"value": 3.0}}]},
        "destinations": {"buckets": []},
        "ports": {"buckets": [{"key": 443, "bytes": {"value": 2000.0}, "flows": {"value": 3.0},
                               "proto": {"buckets": [{"key": "tcp"}]}}]},
        "directions": {"buckets": []}, "exporters": {"buckets": []}}}
    r = get(env, "/api/netflow/summary", hours=1)
    assert r.status_code == 200
    data = r.json()
    assert data["bytes"] == 2048 and data["interval"] == "1m"
    assert data["timeline"][0]["key"] == "2026-12-04T10:00:00.000Z"
    assert data["ports"] == [{"key": 443, "bytes": 2000, "flows": 3, "proto": "tcp"}]
    assert {"term": {"group_id": "blue"}} in env.bodies[0]["query"]["bool"]["filter"]


def test_summary_without_indices(env):
    env.response = {"hits": {"hits": []}}
    assert get(env, "/api/netflow/summary").json()["timeline"] == []


def test_bad_ip_is_refused(env):
    assert get(env, "/api/netflow/flows", ip="not-an-ip").status_code == 422
    assert get(env, "/api/netflow/flows", direction="sideways").status_code == 422


def test_superadmin_sees_every_group(env):
    env.user = user(group="", role="superadmin")
    env.response = {"hits": {"total": {"value": 1}, "hits": [{"_id": "a", "_source": {"src_ip": "10.0.0.5"}}]}}
    data = get(env, "/api/netflow/flows").json()
    assert data == {"total": 1, "items": [{"id": "a", "src_ip": "10.0.0.5"}], "agents": {}}
    assert not any("group_id" in json.dumps(f) for f in env.bodies[0]["query"]["bool"]["filter"])


def test_exporters_scoped_and_unknown_for_superadmin_only(env):
    data = get(env, "/api/netflow/exporters").json()
    assert [e["name"] for e in data["exporters"]] == ["fw-blue"] and data["unknown"] == []
    env.user = user(group="", role="superadmin")
    data = get(env, "/api/netflow/exporters").json()
    assert [e["name"] for e in data["exporters"]] == ["fw-blue", "fw-red"]
    assert data["unknown"][0]["ip"] == "172.16.0.9"


def test_side_limits_the_ip_to_one_end():
    src = netflow.build_query(None, 1, "10.0.0.5", side="src")["bool"]["filter"][1]
    dst = netflow.build_query(None, 1, "10.0.0.5", side="dst")["bool"]["filter"][1]
    assert src["bool"]["should"] == [{"term": {"src_ip": "10.0.0.5/32"}}, {"term": {"nat_src_ip": "10.0.0.5/32"}}]
    assert dst["bool"]["should"] == [{"term": {"dst_ip": "10.0.0.5/32"}}, {"term": {"nat_dst_ip": "10.0.0.5/32"}}]
    both = netflow.build_query(None, 1, "103.204.15.99")["bool"]["filter"][1]["bool"]["should"]
    assert {"term": {"nat_src_ip": "103.204.15.99/32"}} in both and len(both) == 4   # a translated address finds its flows


def test_side_reaches_the_query(env):
    env.response = {"hits": {"total": {"value": 0}, "hits": []}}
    assert get(env, "/api/netflow/flows", ip="10.0.0.5", side="dst").status_code == 200
    assert {"bool": {"should": [{"term": {"dst_ip": "10.0.0.5/32"}}, {"term": {"nat_dst_ip": "10.0.0.5/32"}}],
                     "minimum_should_match": 1}} in env.bodies[0]["query"]["bool"]["filter"]
    assert get(env, "/api/netflow/flows", side="up").status_code == 422


def test_country_asn_and_threat_filters():
    q = netflow.build_query(None, 1, country="sg", threat=True, asn=13335)["bool"]["filter"]
    assert {"term": {"remote_country": "SG"}} in q and {"term": {"remote_asn": 13335}} in q
    assert {"exists": {"field": "ioc_ip"}} in q


def test_interface_filter_and_summary(env):
    q = netflow.build_query(None, 1, iface="wan1")["bool"]["filter"]
    assert {"bool": {"should": [{"term": {"in_iface": "wan1"}}, {"term": {"out_iface": "wan1"}}],
                     "minimum_should_match": 1}} in q
    empty = {"buckets": []}
    env.response = {"aggregations": {
        "bytes": {"value": 900.0}, "packets": {"value": 5.0}, "flows": {"value": 3.0}, "hosts": {"value": 1},
        **{k: empty for k in ("timeline", "sources", "destinations", "ports", "directions", "exporters")},
        "interfaces_in": {"buckets": [{"key": "internal", "bytes": {"value": 900.0}, "flows": {"value": 3.0}}]}}}
    data = get(env, "/api/netflow/summary", iface="wan1").json()
    assert data["interfaces_in"] == [{"key": "internal", "bytes": 900, "flows": 3}] and data["interfaces_out"] == []
    assert "interfaces_out" in env.bodies[0]["aggs"]


def test_summary_countries_networks_and_threats(env):
    row = lambda key, **kw: {"key": key, "bytes": {"value": 500.0}, "flows": {"value": 2.0}, **kw}  # noqa: E731
    env.response = {"aggregations": {
        "bytes": {"value": 500.0}, "packets": {"value": 5.0}, "flows": {"value": 2.0}, "hosts": {"value": 1},
        "timeline": {"buckets": []}, "sources": {"buckets": []}, "destinations": {"buckets": []},
        "ports": {"buckets": []}, "directions": {"buckets": []}, "exporters": {"buckets": []},
        "countries": {"buckets": [row("SG", name={"buckets": [{"key": "Singapore"}]})]},
        "networks": {"buckets": [row(13335, name={"buckets": [{"key": "CLOUDFLARENET"}]})]},
        "threats": {"doc_count": 1, "flows": {"value": 2.0}, "ips": {"buckets": [
            row("185.220.101.7", reason={"buckets": [{"key": "Tor exit node"}]}, source={"buckets": [{"key": "feed"}]})]}}}}
    data = get(env, "/api/netflow/summary", country="SG", threat="true").json()
    assert data["countries"] == [{"key": "SG", "bytes": 500, "flows": 2, "name": "Singapore"}]
    assert data["networks"][0]["name"] == "CLOUDFLARENET"
    assert data["threats"] == {"flows": 2, "ips": [{"key": "185.220.101.7", "bytes": 500, "flows": 2,
                                                    "reason": "Tor exit node", "source": "feed", "whitelisted": None}]}
    assert env.trusted_groups == ["blue"]
    flt = env.bodies[0]["query"]["bool"]["filter"]
    assert {"term": {"remote_country": "SG"}} in flt and {"exists": {"field": "ioc_ip"}} in flt
    assert get(env, "/api/netflow/summary", country="Singapore").status_code == 422


def test_summary_marks_whitelisted_threats(env):
    from worker.ioc_whitelist import Entry
    row = lambda key: {"key": key, "bytes": {"value": 1.0}, "flows": {"value": 1.0}}  # noqa: E731
    env.response = {"aggregations": {"bytes": {"value": 2.0}, "packets": {"value": 2.0}, "flows": {"value": 2.0},
                                     "hosts": {"value": 1}, "timeline": {"buckets": []},
                                     "threats": {"flows": {"value": 2.0}, "ips": {"buckets": [
                                         row("185.220.101.7"), row("45.155.205.9")]}}}}
    for name in ("sources", "destinations", "ports", "directions", "exporters"):
        env.response["aggregations"][name] = {"buckets": []}
    env.trusted = [Entry("1", "cidr", "185.220.101.0/24", "silence", "our scanner")]
    ips = get(env, "/api/netflow/summary").json()["threats"]["ips"]
    assert [(r["key"], r["whitelisted"]) for r in ips] == [("185.220.101.7", "silence"), ("45.155.205.9", None)]


def test_internal_networks_setting_is_validated():
    from fastapi import HTTPException

    from app.api.routes import settings as settings_route
    assert settings_route._network_list("netflow_internal_networks", "103.204.15.7/24,  2001:db8::/32 103.204.15.0/24") \
        == "103.204.15.0/24, 2001:db8::/32"
    assert settings_route._network_list("netflow_internal_networks", "") == ""
    with pytest.raises(HTTPException):
        settings_route._network_list("netflow_internal_networks", "103.204.15.0/24, nope")
    assert settings_route._network_list("netflow_beacon_ignore", "as40934, 173.243.130.1/20 AS40934")         == "AS40934, 173.243.128.0/20"
    with pytest.raises(HTTPException):
        settings_route._network_list("netflow_internal_networks", "AS40934")   # own networks: no AS numbers
