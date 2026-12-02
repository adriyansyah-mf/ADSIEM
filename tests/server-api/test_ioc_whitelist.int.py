"""IoC whitelist API (routes/ioc_whitelist.py): values are normalised, a repeat is
a 409, groups are scoped ("*" is every group and a superadmin's), and an entry
can be switched between protect and silence or removed."""
import asyncio

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from app.api.routes import ioc_whitelist as routes
from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.models import IocWhitelist


@pytest.fixture(autouse=True)
def _current_event_loop(event_loop):
    asyncio.set_event_loop(event_loop)
    yield


@pytest.fixture
async def env(evidence_api, monkeypatch):
    async def database():
        async with evidence_api.sessions() as db:
            yield db

    async def audit(db, actor_id, action, resource_type=None, resource_id=None, detail=None):
        evidence_api.audits.append((actor_id, action, resource_id, detail))

    monkeypatch.setattr(routes, "audit_log", audit)
    evidence_api.user = evidence_api.make_user(perms=("alerts:read", "alerts:manage"))
    app = FastAPI()
    app.include_router(routes.router)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: evidence_api.user
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        evidence_api.api = client
        yield evidence_api


async def _rows(env):
    async with env.sessions() as db:
        return (await db.execute(select(IocWhitelist))).scalars().all()


async def test_create_normalises_lists_and_rejects_a_repeat(env):
    first = await env.api.post("/api/ioc-whitelist", json={
        "ioc_type": "cidr", "value": " 103.204.15.5/32 ", "reason": "Zimbra host"})
    assert first.status_code == 201, first.text
    out = first.json()
    assert (out["ioc_type"], out["value"], out["mode"], out["group_id"]) == ("ip", "103.204.15.5", "protect", "blue")
    assert out["created_at"] and "T" in out["created_at"]

    again = await env.api.post("/api/ioc-whitelist", json={"ioc_type": "ip", "value": "103.204.15.5"})
    assert again.status_code == 409
    assert len(await _rows(env)) == 1
    assert [a[1] for a in env.audits] == ["ioc_whitelist.add"]

    listed = await env.api.get("/api/ioc-whitelist")
    assert [e["id"] for e in listed.json()] == [out["id"]]


@pytest.mark.parametrize("body", [
    {"ioc_type": "cidr", "value": "0.0.0.0/0"},
    {"ioc_type": "ip", "value": "not-an-ip"},
    {"ioc_type": "sha256", "value": "abc"},
    {"ioc_type": "domain", "value": ""},
])
async def test_invalid_values_are_422(env, body):
    res = await env.api.post("/api/ioc-whitelist", json=body)
    assert res.status_code == 422, res.text
    assert await _rows(env) == []


async def test_patch_mode_and_delete(env):
    created = (await env.api.post("/api/ioc-whitelist", json={"ioc_type": "domain", "value": "Example.com"})).json()
    assert created["value"] == "example.com"
    patched = await env.api.patch(f"/api/ioc-whitelist/{created['id']}", json={"mode": "silence", "reason": "noisy"})
    assert patched.status_code == 200 and patched.json()["mode"] == "silence" and patched.json()["reason"] == "noisy"
    assert (await env.api.delete(f"/api/ioc-whitelist/{created['id']}")).status_code == 204
    assert (await env.api.get("/api/ioc-whitelist")).json() == []
    # added again after removal: one row, active again
    again = await env.api.post("/api/ioc-whitelist", json={"ioc_type": "domain", "value": "example.com"})
    assert again.status_code == 201 and again.json()["id"] == created["id"]
    assert len(await _rows(env)) == 1


async def test_groups_are_scoped_and_every_group_is_a_superadmins(env):
    async with env.sessions() as db:
        db.add_all([
            IocWhitelist(ioc_type="ip", value="198.51.100.1", group_id="red"),
            IocWhitelist(ioc_type="ip", value="198.51.100.2", group_id="*"),
            IocWhitelist(ioc_type="ip", value="198.51.100.3", group_id="blue"),
        ])
        await db.commit()
    listed = await env.api.get("/api/ioc-whitelist")
    assert sorted(e["value"] for e in listed.json()) == ["198.51.100.2", "198.51.100.3"]  # blue's and "*"

    denied = await env.api.post("/api/ioc-whitelist", json={"ioc_type": "ip", "value": "203.0.113.9", "group_id": "*"})
    assert denied.status_code == 403
    other = await env.api.post("/api/ioc-whitelist", json={"ioc_type": "ip", "value": "203.0.113.9", "group_id": "red"})
    assert other.status_code == 404

    env.user = env.make_user(role="superadmin", group="blue", perms=("alerts:read", "alerts:manage"))
    allowed = await env.api.post("/api/ioc-whitelist", json={"ioc_type": "ip", "value": "203.0.113.9", "group_id": "*"})
    assert allowed.status_code == 201 and allowed.json()["group_id"] == "*"


async def test_expired_entries_are_hidden_unless_asked_for(env):
    from datetime import datetime, timedelta, timezone
    async with env.sessions() as db:
        db.add(IocWhitelist(ioc_type="ip", value="198.51.100.1", group_id="blue",
                            expires_at=datetime.now(timezone.utc) - timedelta(days=1)))
        await db.commit()
    assert (await env.api.get("/api/ioc-whitelist")).json() == []
    assert len((await env.api.get("/api/ioc-whitelist?include_expired=true")).json()) == 1


async def test_an_expired_entry_can_be_added_again(env):
    from datetime import datetime, timedelta, timezone
    async with env.sessions() as db:
        db.add(IocWhitelist(ioc_type="ip", value="198.51.100.1", group_id="blue",
                            expires_at=datetime.now(timezone.utc) - timedelta(days=1)))
        await db.commit()
    res = await env.api.post("/api/ioc-whitelist", json={"ioc_type": "ip", "value": "198.51.100.1"})
    assert res.status_code == 201 and res.json()["expires_at"] is None
    assert len(await _rows(env)) == 1
