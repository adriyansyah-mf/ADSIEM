# tests/server-api/test_agent_delete.int.py
"""DELETE /api/agents/{id} (the Endpoints page's Delete button) removes the
endpoint from the list: its own rows go with it, alerts stay without it."""
import asyncio

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from app.api.routes import agents
from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.models import Agent, AgentLogSource, AgentTask, Alert


@pytest.fixture(autouse=True)
def _current_event_loop(event_loop):
    asyncio.set_event_loop(event_loop)
    yield


@pytest.fixture
async def api(evidence_api):
    async def database():
        async with evidence_api.sessions() as db:
            yield db

    async with evidence_api.sessions() as db:
        blue = evidence_api.agents["blue"]
        db.add(AgentLogSource(agent_id=blue, path="/var/log/auth.log", log_type="linux_auth"))
        db.add(AgentTask(agent_id=blue, task_type="collect_artifact", params={}))
        alert = Alert(title="SSH brute force", severity="high", group_id="blue", agent_id=blue)
        db.add(alert)
        await db.commit()
        evidence_api.alert_id = alert.id
    app = FastAPI()
    app.include_router(agents.router)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: evidence_api.user
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        evidence_api.api = client
        yield evidence_api


async def test_delete_removes_the_agent_and_keeps_its_alerts(api):
    api.user = api.make_user(role="analyst", group="blue", perms=("agents:manage",))
    blue = api.agents["blue"]

    r = await api.api.delete(f"/api/agents/{blue}")
    assert r.status_code == 204, r.text

    async with api.sessions() as db:
        assert await db.get(Agent, blue) is None
        assert (await db.execute(select(AgentLogSource).where(AgentLogSource.agent_id == blue))).first() is None
        assert (await db.execute(select(AgentTask).where(AgentTask.agent_id == blue))).first() is None
        alert = await db.get(Alert, api.alert_id)
        assert alert is not None and alert.agent_id is None
    assert (await api.api.get(f"/api/agents/{blue}")).status_code == 404


async def test_delete_stays_in_group(api):
    api.user = api.make_user(role="analyst", group="blue", perms=("agents:manage",))
    red = api.agents["red"]
    assert (await api.api.delete(f"/api/agents/{red}")).status_code == 404
    async with api.sessions() as db:
        assert await db.get(Agent, red) is not None


async def test_delete_needs_agents_manage(api):
    api.user = api.make_user(role="viewer", group="blue", perms=())
    blue = api.agents["blue"]
    assert (await api.api.delete(f"/api/agents/{blue}")).status_code == 403
    async with api.sessions() as db:
        assert await db.get(Agent, blue) is not None
