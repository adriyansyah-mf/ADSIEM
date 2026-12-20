# tests/server-api/test_agent_blocked_ips.int.py
"""What the host blocks: the heartbeat's firewall_blocks is stored on the
agent, GET /api/agents/{id}/blocked-ips returns it, and the unblock route
deletes a server rule or queues an unblock_ip task for a task's or a local
detection's block."""
import asyncio

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from app.api.routes import agents
from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.models import Agent, AgentFirewallRule, AgentTask

BLUE = {"X-Agent-Token": "blue-token"}

REPORT = {
    "enforcing": True, "dry_run": False, "backend": "nft", "total": 2, "ioc_entries": 12, "ioc_rejected": 1,
    "rules": [
        {"id": "block|198.51.100.7|both", "action": "block", "cidr": "198.51.100.7", "proto": "any",
         "direction": "both", "origin": "task", "reason": "soar: case 12",
         "created_at": "2026-12-20T07:00:00.123456789Z", "expires_at": "2026-12-20T08:00:00Z"},
        {"id": "block|203.0.113.4|both", "action": "block", "cidr": "203.0.113.4", "proto": "any",
         "direction": "both", "origin": "local", "reason": "local:ssh_bruteforce" + "x" * 400,
         "created_at": "2026-12-20T07:10:00Z"},
    ],
}


@pytest.fixture(autouse=True)
def _current_event_loop(event_loop):
    asyncio.set_event_loop(event_loop)
    yield


async def heartbeat(env, **fields):
    resp = await env.client.post("/api/ingest/heartbeat", json={
        "agent_id": str(env.agents["blue"]), "version": "1.41.0", **fields}, headers=BLUE)
    assert resp.status_code == 200, resp.text


async def stored(env):
    async with env.sessions() as db:
        agent = await db.get(Agent, env.agents["blue"])
        return agent.firewall_blocks, agent.firewall_blocks_at


async def test_heartbeat_stores_the_report(evidence_api):
    await heartbeat(evidence_api, firewall_blocks=REPORT)
    report, at = await stored(evidence_api)
    assert at is not None
    assert report["ioc_entries"] == 12 and report["total"] == 2
    assert [r["origin"] for r in report["rules"]] == ["task", "local"]
    assert len(report["rules"][1]["reason"]) == 300  # clipped, not rejected


async def test_older_agents_and_bad_reports_keep_the_last_one(evidence_api):
    await heartbeat(evidence_api, firewall_blocks=REPORT)
    await heartbeat(evidence_api)  # older agent: no field
    await heartbeat(evidence_api, firewall_blocks={"rules": "nope"})  # invalid: dropped, heartbeat still 200
    report, _ = await stored(evidence_api)
    assert report["total"] == 2


async def test_an_empty_report_clears_the_list(evidence_api):
    await heartbeat(evidence_api, firewall_blocks=REPORT)
    await heartbeat(evidence_api, firewall_blocks={"enforcing": True, "backend": "nft", "total": 0, "rules": []})
    report, _ = await stored(evidence_api)
    assert report["rules"] == []


@pytest.fixture
async def api(evidence_api, monkeypatch):
    async def audit(db, actor_id, action, resource_type=None, resource_id=None, detail=None):
        evidence_api.audits.append((actor_id, action, resource_id, detail))

    monkeypatch.setattr(agents, "audit_log", audit)

    async def database():
        async with evidence_api.sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(agents.router)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: evidence_api.user
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        evidence_api.api = client
        yield evidence_api


async def test_list_and_unblock(api):
    await heartbeat(api, firewall_blocks=REPORT)
    agent_id = api.agents["blue"]
    async with api.sessions() as db:
        rule = AgentFirewallRule(agent_id=agent_id, action="block", cidr="192.0.2.50", proto="any", port=0,
                                 direction="both", ttl_seconds=0, reason="console", is_enabled=True)
        db.add(rule)
        await db.commit()
        rule_id = str(rule.id)

    api.user = api.make_user(role="analyst", group="blue", perms=("agents:manage",))
    r = await api.api.get(f"/api/agents/{agent_id}/blocked-ips")
    assert r.status_code == 200, r.text
    assert r.json()["report"]["total"] == 2 and r.json()["pending_unblocks"] == []

    r = await api.api.post(f"/api/agents/{agent_id}/blocked-ips/unblock", json={"items": [
        {"id": "block|198.51.100.7|both", "cidr": "198.51.100.7", "origin": "task"},
        {"id": rule_id, "cidr": "192.0.2.50", "origin": "server"},
    ]})
    assert r.status_code == 200, r.text
    assert r.json()["server_rules_removed"] == 1 and len(r.json()["tasks"]) == 1

    async with api.sessions() as db:
        assert (await db.execute(select(AgentFirewallRule))).scalars().all() == []
        task = (await db.execute(select(AgentTask))).scalar_one()
    assert task.task_type == "unblock_ip"
    assert task.params["rule_id"] == "block|198.51.100.7|both" and task.params["cidr"] == "198.51.100.7"

    r = await api.api.get(f"/api/agents/{agent_id}/blocked-ips")
    assert r.json()["pending_unblocks"] == ["block|198.51.100.7|both"]
    assert [a[1] for a in api.audits] == ["agent_ip_unblocked"]


async def test_unblock_needs_manage_and_the_group(api):
    agent_id = api.agents["blue"]
    body = {"items": [{"id": "x", "cidr": "198.51.100.7", "origin": "task"}]}
    api.user = api.make_user(role="analyst", group="blue", perms=("alerts:read",))
    r = await api.api.post(f"/api/agents/{agent_id}/blocked-ips/unblock", json=body)
    assert r.status_code == 403
    api.user = api.make_user(role="analyst", group="red", perms=("agents:manage",))
    r = await api.api.post(f"/api/agents/{agent_id}/blocked-ips/unblock", json=body)
    assert r.status_code == 404
    r = await api.api.get(f"/api/agents/{agent_id}/blocked-ips")
    assert r.status_code == 404


async def whitelist(env, value, ioc_type="ip", group="blue", mode="silence"):
    from app.models.models import IocWhitelist
    async with env.sessions() as db:
        db.add(IocWhitelist(ioc_type=ioc_type, value=value, group_id=group, mode=mode))
        await db.commit()


async def test_heartbeat_sends_the_whitelist_and_holds_back_rules_on_it(evidence_api):
    agent_id = evidence_api.agents["blue"]
    await whitelist(evidence_api, "198.51.100.10")
    await whitelist(evidence_api, "203.0.113.0/28", ioc_type="cidr", group="*")
    await whitelist(evidence_api, "192.0.2.1", group="red")  # another group's
    await whitelist(evidence_api, "example.org", ioc_type="domain")  # not an address
    async with evidence_api.sessions() as db:
        for cidr in ("198.51.100.10", "203.0.113.5", "192.0.2.77"):
            db.add(AgentFirewallRule(agent_id=agent_id, action="block", cidr=cidr, proto="any", port=0,
                                     direction="both", ttl_seconds=0, reason="", is_enabled=True))
        await db.commit()
    resp = await evidence_api.client.post("/api/ingest/heartbeat", json={
        "agent_id": str(agent_id), "version": "1.41.0"}, headers=BLUE)
    body = resp.json()
    assert body["trusted_ips"] == ["198.51.100.10", "203.0.113.0/28"]
    assert [r["cidr"] for r in body["firewall"]] == ["192.0.2.77"]

    first = body["config_hash"]
    await whitelist(evidence_api, "192.0.2.77")
    resp = await evidence_api.client.post("/api/ingest/heartbeat", json={
        "agent_id": str(agent_id), "version": "1.41.0"}, headers=BLUE)
    assert resp.json()["config_hash"] != first, "a whitelist change must reach a running agent"
    assert resp.json()["firewall"] == []


async def test_a_rule_on_a_whitelisted_address_is_refused(api):
    await whitelist(api, "198.51.100.10")
    api.user = api.make_user(role="analyst", group="blue", perms=("agents:manage",))
    url = f"/api/agents/{api.agents['blue']}/firewall"
    r = await api.api.post(url, json={"action": "block", "cidr": "198.51.100.0/24"})
    assert r.status_code == 422 and "whitelisted" in r.text
    r = await api.api.post(url, json={"action": "allow", "cidr": "198.51.100.10"})
    assert r.status_code == 201, r.text
