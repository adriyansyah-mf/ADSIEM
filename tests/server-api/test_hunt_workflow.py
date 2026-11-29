"""Hunt hypothesis, findings and verdict, and the entity watchlist."""
import os
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest

from app.services import hunt_workflow as workflow

SHA = "9f2c" + "0" * 56 + "a41e"


def test_finding_keeps_author_and_reference():
    finding = workflow.new_finding("  Beacon every 60 s to the same IP ", "alex", ref_type="alert", ref_id="a1")
    assert finding["text"] == "Beacon every 60 s to the same IP"
    assert finding["author"] == "alex" and finding["ref"] == {"type": "alert", "id": "a1"}
    with pytest.raises(workflow.WorkflowError):
        workflow.new_finding("   ", "alex")
    with pytest.raises(workflow.WorkflowError):
        workflow.new_finding("x", "alex", ref_type="case", ref_id="1")


def test_add_and_remove_findings_return_new_lists():
    first = workflow.new_finding("one", "alex")
    findings = workflow.add_finding(None, first)
    assert findings == [first]
    assert workflow.remove_finding(findings, first["id"]) == []
    with pytest.raises(LookupError):
        workflow.remove_finding(findings, "missing")
    full = [{"id": str(i)} for i in range(workflow.MAX_FINDINGS)]
    with pytest.raises(workflow.WorkflowError):
        workflow.add_finding(full, first)


def test_conclude_needs_a_finished_hunt_and_a_known_verdict():
    assert workflow.check_conclude("done", "benign", "") == ("benign", None)
    with pytest.raises(workflow.WorkflowError, match="still collecting"):
        workflow.check_conclude("running", "benign", None)
    with pytest.raises(workflow.WorkflowError):
        workflow.check_conclude("done", "maybe", None)
    with pytest.raises(workflow.WorkflowError, match="confirmed"):
        workflow.check_conclude("done", "confirmed", "  ")
    assert workflow.check_conclude("failed", "confirmed", "C2 on 2 hosts")[1] == "C2 on 2 hosts"


@pytest.mark.parametrize(("kind", "value", "expected"), [
    ("IP", " 2001:DB8::1 ", ("ip", "2001:db8::1")),
    ("hash", SHA.upper(), ("hash", SHA)),
    ("hostname", "FIN-WS-07", ("hostname", "fin-ws-07")),
    ("user", "CORP\\Alex", ("user", "CORP\\Alex")),
])
def test_watch_values_are_canonical(kind, value, expected):
    assert workflow.normalise_watch(kind, value) == expected


@pytest.mark.parametrize(("kind", "value"), [("ip", "300.1.1.1"), ("hash", "abc"), ("process", "x"), ("user", " ")])
def test_bad_watch_values_are_refused(kind, value):
    with pytest.raises(workflow.WorkflowError):
        workflow.normalise_watch(kind, value)


@pytest.fixture
async def hunt_env(monkeypatch):
    import httpx
    from fastapi import FastAPI
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
    from app.api.routes import hunts, watchlist
    from app.core import database as api_database
    from app.core.database import Base, get_db
    from app.core.deps import get_current_user
    from app.models.models import Alert, AuditLog, EntityWatch, Role, ThreatHunt, User

    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("needs disposable PostgreSQL TEST_DATABASE_URL")
    schema = "hunt_test_" + uuid4().hex
    admin = create_async_engine(url)
    async with admin.begin() as connection:
        await connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(url, connect_args={"server_settings": {"search_path": f"{schema},public"}},
                                 execution_options={"schema_translate_map": {None: schema}})
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    monkeypatch.setattr(api_database, "AsyncSessionLocal", sessions)
    tables = {model.__table__ for model in (Alert, AuditLog, EntityWatch, Role, ThreatHunt, User)}
    while True:
        dependencies = {fk.column.table for table in tables for fk in table.foreign_keys}
        if dependencies <= tables:
            break
        tables |= dependencies
    async with engine.begin() as connection:
        await connection.run_sync(lambda connection: Base.metadata.create_all(connection, tables=list(tables)))
    async with sessions() as db:
        role = Role(name="admin")
        db.add(role)
        await db.flush()
        user = User(username="alex", email="alex@example.com", password_hash="x", role_id=role.id, group_id="blue")
        db.add(user)
        await db.flush()
        now = datetime.now(timezone.utc)
        db.add_all([
            Alert(title="Brute force", severity="high", group_id="blue", source_ip="203.0.113.9", hostname="FIN-WS-07"),
            Alert(title="Brute force", severity="high", group_id="blue", source_ip="203.0.113.9", hostname="fin-ws-07"),
            Alert(title="Old", severity="low", group_id="blue", source_ip="203.0.113.9", created_at=now - timedelta(days=9)),
            Alert(title="Other group", severity="low", group_id="red", source_ip="203.0.113.9"),
        ])
        done = ThreatHunt(ioc_type="ip", ioc_value="203.0.113.9", status="done", group_id="blue", created_by=user.id)
        running = ThreatHunt(ioc_type="ip", ioc_value="198.51.100.1", status="running", group_id="blue")
        other = ThreatHunt(ioc_type="ip", ioc_value="198.51.100.2", status="done", group_id="red")
        db.add_all([done, running, other])
        await db.commit()
    env = SimpleNamespace(done=done, running=running, other=other, user=SimpleNamespace(
        id=user.id, username="alex", group_id="blue",
        role=SimpleNamespace(name="analyst", permissions=[SimpleNamespace(name=n) for n in ("alerts:read", "alerts:update")])))
    app = FastAPI()
    app.include_router(hunts.router)
    app.include_router(watchlist.router)

    async def database():
        async with sessions() as db:
            yield db

    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: env.user
    try:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
            env.client = client
            yield env
    finally:
        await engine.dispose()
        async with admin.begin() as connection:
            await connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


async def test_hunt_hypothesis_findings_and_verdict(hunt_env):
    env, hunt = hunt_env, hunt_env.done.id
    created = await env.client.post("/api/hunts", json={"ioc_type": "ip", "ioc_value": "192.0.2.1",
                                                       "hypothesis": "A staging host for exfil"})
    assert created.status_code == 201 and created.json()["hypothesis"] == "A staging host for exfil"
    assert created.json()["findings"] == []

    edited = await env.client.patch(f"/api/hunts/{hunt}", json={"hypothesis": "Brute force source"})
    assert edited.json()["hypothesis"] == "Brute force source"
    added = await env.client.post(f"/api/hunts/{hunt}/findings", json={"text": "Hits two hosts", "ref_type": "alert", "ref_id": "a1"})
    assert added.status_code == 201
    finding = added.json()["findings"][0]
    assert finding["author"] == "alex" and finding["ref"]["id"] == "a1"
    removed = await env.client.delete(f"/api/hunts/{hunt}/findings/{finding['id']}")
    assert removed.json()["findings"] == []
    assert (await env.client.delete(f"/api/hunts/{hunt}/findings/{finding['id']}")).status_code == 404

    assert (await env.client.post(f"/api/hunts/{hunt}/conclude", json={"verdict": "confirmed"})).status_code == 422
    concluded = await env.client.post(f"/api/hunts/{hunt}/conclude", json={"verdict": "confirmed", "conclusion": "Blocked at the edge"})
    assert concluded.status_code == 200
    assert concluded.json()["verdict"] == "confirmed" and concluded.json()["concluded_at"]
    reopened = await env.client.post(f"/api/hunts/{hunt}/reopen")
    assert reopened.json()["verdict"] is None and reopened.json()["conclusion"] is None

    busy = await env.client.post(f"/api/hunts/{env.running.id}/conclude", json={"verdict": "benign"})
    assert busy.status_code == 409


async def test_hunt_writes_stay_in_the_callers_group(hunt_env):
    env = hunt_env
    assert (await env.client.patch(f"/api/hunts/{env.other.id}", json={"hypothesis": "x"})).status_code == 404
    assert (await env.client.post(f"/api/hunts/{env.other.id}/findings", json={"text": "x"})).status_code == 404


async def test_watchlist_counts_recent_alerts_in_the_group(hunt_env):
    env = hunt_env
    ip = await env.client.post("/api/watchlist", json={"entity_type": "ip", "value": "203.0.113.9", "reason": "brute force",
                                                       "hunt_id": str(env.done.id)})
    assert ip.status_code == 201
    assert ip.json()["alert_count"] == 2 and ip.json()["last_seen"]
    assert (await env.client.post("/api/watchlist", json={"entity_type": "ip", "value": "203.0.113.9"})).status_code == 409
    host = await env.client.post("/api/watchlist", json={"entity_type": "hostname", "value": "FIN-WS-07", "expires_days": 7})
    assert host.json()["value"] == "fin-ws-07" and host.json()["alert_count"] == 2 and host.json()["expires_at"]
    user = await env.client.post("/api/watchlist", json={"entity_type": "user", "value": "CORP\\alex"})
    assert user.json()["alert_count"] is None

    listed = (await env.client.get("/api/watchlist")).json()
    assert {item["value"] for item in listed} == {"203.0.113.9", "fin-ws-07", "CORP\\alex"}
    assert (await env.client.delete(f"/api/watchlist/{ip.json()['id']}")).status_code == 204
    assert len((await env.client.get("/api/watchlist")).json()) == 2
    bad = await env.client.post("/api/watchlist", json={"entity_type": "ip", "value": "nope"})
    assert bad.status_code == 422
