"""Posture "Scan now" (task hygiene_scan) and the CIS-aligned controls view,
both within the caller's group."""
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from app.api.routes import hygiene
from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.models import AgentTask, HygieneSnapshot


@pytest.fixture
async def env(evidence_api):
    async def database():
        async with evidence_api.sessions() as db:
            yield db

    evidence_api.user = evidence_api.make_user(perms=("agents:read", "agents:manage"))
    app = FastAPI()
    app.include_router(hygiene.router)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: evidence_api.user
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        evidence_api.api = client
        yield evidence_api


async def test_scan_now_queues_a_task_for_the_groups_agents_only(env):
    resp = await env.api.post("/api/hygiene/scan", json={})
    assert resp.status_code == 202, resp.text
    assert resp.json()["agent_ids"] == [str(env.agents["blue"])]
    one = await env.api.post("/api/hygiene/scan", json={"agent_ids": [str(env.agents["blue"])]})
    assert one.json()["queued"] == 1
    assert (await env.api.post("/api/hygiene/scan", json={"agent_ids": [str(env.agents["red"])]})).status_code == 404
    assert (await env.api.post("/api/hygiene/scan", json={"agent_ids": [str(uuid4())]})).status_code == 404
    async with env.sessions() as db:
        tasks = (await db.execute(select(AgentTask))).scalars().all()
    assert [(t.agent_id, t.task_type) for t in tasks] == [(env.agents["blue"], "hygiene_scan")] * 2

    env.user = env.make_user(perms=("agents:read",))
    assert (await env.api.post("/api/hygiene/scan", json={})).status_code == 403


async def test_cis_view_uses_each_hosts_latest_report(env):
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    async with env.sessions() as db:
        db.add_all([
            HygieneSnapshot(agent_id=env.agents["blue"], hostname="blue-host", group_id="blue", os_name="Ubuntu",
                            collected_at=now - timedelta(hours=1),
                            issues=[{"category": "firewall", "message": "No host firewall filters inbound traffic"}]),
            HygieneSnapshot(agent_id=env.agents["blue"], hostname="blue-host", group_id="blue", os_name="Ubuntu",
                            collected_at=now, issues=[]),  # fixed since
            HygieneSnapshot(agent_id=env.agents["red"], hostname="red-host", group_id="red", os_name="Ubuntu",
                            collected_at=now, issues=[{"category": "firewall", "message": "No host firewall"}]),
        ])
        await db.commit()
    body = (await env.api.get("/api/hygiene/cis")).json()
    assert [h["hostname"] for h in body["hosts"]] == ["blue-host"]
    assert {c["status"] for c in body["hosts"][0]["controls"]} == {"pass"}
    assert body["pass_rate"] == 100.0 and len(body["catalog"]) == len(body["controls"])
