"""Central Intel IOC views: community info on the list routes, the Dikirim and
Diterima views, and the mandatory reason when a community entry is removed."""
import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select

from app.api.routes import central_intel as ci_routes
from app.api.routes import ip_blocks as ip_routes
from app.api.routes import malware_hashes as mh_routes
from app.api.routes import web_protection as web_routes
from app.core.database import get_db
from app.core.deps import get_current_user
from app.core.redis_client import get_redis
from app.models.models import (
    CipCommunityIoc, CipPendingFeedback, CipSentIoc, IPBlockEntry, MalwareHash, WebBlockEntry,
)
from app.services import ip_blocks as ib
from app.services import web_blocks as wb

IP = "185.220.101.5"
IP2 = "185.220.101.6"
DOMAIN = "bad.example.com"
SHA = "a" * 64
SHA2 = "b" * 64
PERMS = ("alerts:read", "agents:manage", "rules:update", "rules:create")
ERR_REASON = "Pilih alasan: false_positive atau not_relevant"
ERR_BULK = "entri komunitas: hapus satu per satu dengan alasan"


@pytest.fixture(autouse=True)
def _current_event_loop(event_loop):
    asyncio.set_event_loop(event_loop)
    yield


@pytest.fixture
async def env(evidence_api, monkeypatch):
    async def database():
        async with evidence_api.sessions() as db:
            yield db

    audits = []

    async def audit(db, actor_id, action, resource_type=None, resource_id=None, detail=None, **kwargs):
        audits.append({"actor": actor_id, "action": action, "detail": detail})

    for module in (ip_routes, web_routes, mh_routes):
        monkeypatch.setattr(module, "audit_log", audit)
    evidence_api.user = evidence_api.make_user(role="superadmin", perms=PERMS)
    evidence_api.audit_calls = audits
    app = FastAPI()
    for r in (ci_routes.router, ip_routes.router, web_routes.router, mh_routes.router):
        app.include_router(r)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: evidence_api.user
    app.dependency_overrides[get_redis] = lambda: evidence_api.redis
    ib.invalidate()
    wb.invalidate()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        evidence_api.api = client
        yield evidence_api


async def add_ip(env, ip, source="community", group="*"):
    async with env.sessions() as db:
        row = IPBlockEntry(cidr=f"{ip}/32", group_id=group, source=source, status="active", reason="r")
        db.add(row)
        await db.commit()
        return str(row.id)


async def add_domain(env, domain, source="community", group="*"):
    async with env.sessions() as db:
        row = WebBlockEntry(domain=domain, group_id=group, source=source, status="active", reason="r")
        db.add(row)
        await db.commit()
        return str(row.id)


async def add_hash(env, sha, source="community"):
    async with env.sessions() as db:
        db.add(MalwareHash(sha256=sha, source=source, status="active"))
        await db.commit()


async def add_ioc(env, ioc_type, value, **kw):
    kw.setdefault("state", "active")
    async with env.sessions() as db:
        db.add(CipCommunityIoc(ioc_type=ioc_type, value=value, **kw))
        await db.commit()


async def ioc(env, ioc_type, value):
    async with env.sessions() as db:
        return await db.get(CipCommunityIoc, (ioc_type, value))


async def feedback(env):
    async with env.sessions() as db:
        return (await db.execute(select(CipPendingFeedback))).scalars().all()


async def test_sent_tab_lists_batches_superadmin_only(env):
    batch = "11111111-1111-1111-1111-111111111111"
    now = datetime.now(timezone.utc)
    async with env.sessions() as db:
        for i in range(3):
            db.add(CipSentIoc(batch_id=batch, ioc_type="ip", value=f"185.220.101.{i}", kind="ioc",
                              category="scanner", sent_at=now - timedelta(minutes=i)))
        await db.commit()
    r = await env.api.get("/api/central-intel/sent", params={"limit": 2})
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 3 and [i["value"] for i in body["items"]] == ["185.220.101.0", "185.220.101.1"]
    assert set(body["items"][0]) == {"batch_id", "ioc_type", "value", "kind", "category", "sent_at"}
    assert (await env.api.get("/api/central-intel/sent", params={"limit": 201})).status_code == 422
    env.user = env.make_user(role="admin", perms=PERMS)
    assert (await env.api.get("/api/central-intel/sent")).status_code == 403
    assert (await env.api.get("/api/central-intel/received")).status_code == 403


async def test_connection_view_has_sharing_fields(env):
    r = await env.api.get("/api/central-intel")
    assert r.status_code == 200
    assert r.json()["sharing_stale"] is False and r.json()["community_cursor"] == 0
    assert r.json()["last_upload_ok_at"] is None


async def test_received_filters(env):
    await add_ioc(env, "ip", IP, org_count=4, own=True, score=80, category="scanner",
                  last_seen=datetime(2026, 12, 20, tzinfo=timezone.utc))
    await add_ioc(env, "ip", IP2, state="withdrawn", dismissed_reason="not_relevant")
    await add_ioc(env, "domain", DOMAIN, org_count=2, family="Emotet")
    await add_ioc(env, "sha256", SHA)
    everything = (await env.api.get("/api/central-intel/received")).json()
    assert everything["total"] == 4
    first = everything["items"][0]
    assert first["value"] == IP and first["own"] is True and first["org_count"] == 4
    assert set(first) == {"ioc_type", "value", "state", "score", "org_count", "own", "category", "family",
                          "severity", "last_seen", "expires_at", "dismissed_reason"}

    async def values(**params):
        body = (await env.api.get("/api/central-intel/received", params=params)).json()
        return {i["value"] for i in body["items"]}, body["total"]

    assert await values(type="ip") == ({IP, IP2}, 2)
    assert await values(state="withdrawn") == ({IP2}, 1)
    assert await values(type="ip", state="active") == ({IP}, 1)
    assert await values(q="example.com") == ({DOMAIN}, 1)
    assert await values(q="185.220") == ({IP, IP2}, 2)
    assert await values(q="100%") == (set(), 0)  # a wildcard is not a wildcard
    page = (await env.api.get("/api/central-intel/received", params={"limit": 1, "offset": 3})).json()
    assert page["total"] == 4 and len(page["items"]) == 1
    assert (await env.api.get("/api/central-intel/received", params={"type": "bogus"})).status_code == 422
    dismissed = (await env.api.get("/api/central-intel/received", params={"q": IP2})).json()["items"][0]
    assert dismissed["dismissed_reason"] == "not_relevant"


async def test_ip_list_has_community_info_on_local_row(env):
    await add_ip(env, IP, source="manual", group="default")
    await add_ip(env, IP2, source="manual", group="default")
    await add_ioc(env, "ip", IP, org_count=3, own=True, category="scanner", family="Mirai", score=70)
    await add_ioc(env, "ip", IP2, state="withdrawn", org_count=9)
    items = {i["cidr"]: i for i in (await env.api.get("/api/ip-blocks")).json()["items"]}
    info = items[f"{IP}/32"]["community"]
    assert info["org_count"] == 3 and info["others"] == 2
    assert info["category"] == "scanner" and info["family"] == "Mirai" and info["score"] == 70
    assert set(info) == {"org_count", "others", "category", "family", "score", "last_seen", "expires_at"}
    assert items[f"{IP2}/32"]["community"] is None  # withdrawn is not active


async def test_web_and_hash_lists_have_community_info(env):
    await add_domain(env, DOMAIN, source="manual", group="default")
    await add_hash(env, SHA, source="analyst")
    await add_ioc(env, "domain", DOMAIN, org_count=5, own=False)
    await add_ioc(env, "sha256", SHA, org_count=2, own=True)
    web = (await env.api.get("/api/web-blocks")).json()["items"]
    assert web[0]["community"]["others"] == 5
    hashes = (await env.api.get("/api/malware-hashes")).json()["items"]
    assert hashes[0]["community"]["others"] == 1


async def test_community_info_is_one_query_per_page(env):
    from sqlalchemy import event
    for n in range(5):
        await add_ip(env, f"185.220.101.{n + 10}", source="manual", group="default")
    statements = []

    def count(conn, cursor, statement, *a):
        if "cip_community_iocs" in statement:
            statements.append(statement)
    engine = env.sessions.kw["bind"].sync_engine
    event.listen(engine, "before_cursor_execute", count)
    try:
        assert len((await env.api.get("/api/ip-blocks")).json()["items"]) == 5
    finally:
        event.remove(engine, "before_cursor_execute", count)
    assert len(statements) == 1


async def test_delete_community_requires_reason_422(env):
    ip_id = await add_ip(env, IP)
    web_id = await add_domain(env, DOMAIN)
    for url in (f"/api/ip-blocks/{ip_id}", f"/api/web-blocks/{web_id}"):
        r = await env.api.delete(url)
        assert r.status_code == 422 and r.json()["detail"] == ERR_REASON
        r = await env.api.delete(url, params={"reason": "whatever"})
        assert r.status_code == 422 and r.json()["detail"] == ERR_REASON
    async with env.sessions() as db:
        assert (await db.get(IPBlockEntry, ip_id)).status == "active"
        assert (await db.get(WebBlockEntry, web_id)).status == "active"
        assert (await db.execute(select(func.count()).select_from(CipCommunityIoc))).scalar_one() == 0
    assert env.audit_calls == []


async def test_false_positive_queues_feedback(env):
    ip_id = await add_ip(env, IP)
    await add_ioc(env, "ip", IP, org_count=3)
    r = await env.api.delete(f"/api/ip-blocks/{ip_id}", params={"reason": "false_positive"})
    assert r.status_code == 200 and r.json() == {"status": "removed"}
    row = await ioc(env, "ip", IP)
    assert row.dismissed_reason == "false_positive" and row.dismissed_at is not None
    assert row.dismissed_by is None  # the test user has no users row
    assert row.state == "active"
    fb = await feedback(env)
    assert [(f.ioc_type, f.value, f.reason) for f in fb] == [("ip", IP, "false_positive")]
    async with env.sessions() as db:
        assert (await db.get(IPBlockEntry, ip_id)).status == "removed"

    web_id = await add_domain(env, DOMAIN)
    r = await env.api.delete(f"/api/web-blocks/{web_id}", params={"reason": "false_positive"})
    assert r.status_code == 200
    assert {(f.ioc_type, f.value) for f in await feedback(env)} == {("ip", IP), ("domain", DOMAIN)}
    # no cip_community_iocs row existed: one is created withdrawn with the dismissal, so the receiver sees it
    row = await ioc(env, "domain", DOMAIN)
    assert row.state == "withdrawn" and row.dismissed_reason == "false_positive"


async def test_dismissed_by_is_the_acting_user(env):
    from app.models.models import Role, User
    async with env.sessions() as db:
        role = Role(name="superadmin")
        db.add(role)
        await db.flush()
        user = User(username="alice", email="alice@example.com", password_hash="x", role_id=role.id)
        db.add(user)
        await db.commit()
        env.user.id = user.id
    ip_id = await add_ip(env, IP)
    assert (await env.api.delete(f"/api/ip-blocks/{ip_id}", params={"reason": "not_relevant"})).status_code == 200
    assert (await ioc(env, "ip", IP)).dismissed_by == env.user.id


async def test_not_relevant_does_not_queue_feedback(env):
    ip_id = await add_ip(env, IP)
    r = await env.api.delete(f"/api/ip-blocks/{ip_id}", params={"reason": "not_relevant"})
    assert r.status_code == 200
    assert (await ioc(env, "ip", IP)).dismissed_reason == "not_relevant"
    assert await feedback(env) == []


async def test_dismiss_audited(env):
    ip_id = await add_ip(env, IP)
    web_id = await add_domain(env, DOMAIN)
    await add_hash(env, SHA)
    await env.api.delete(f"/api/ip-blocks/{ip_id}", params={"reason": "false_positive"})
    await env.api.delete(f"/api/web-blocks/{web_id}", params={"reason": "not_relevant"})
    await env.api.patch(f"/api/malware-hashes/{SHA}/status", json={"status": "allowed", "reason": "false_positive"})
    dismissals = [a for a in env.audit_calls if a["action"] == "central_intel.dismiss"]
    assert [a["detail"] for a in dismissals] == [
        {"ioc_type": "ip", "value": IP, "reason": "false_positive"},
        {"ioc_type": "domain", "value": DOMAIN, "reason": "not_relevant"},
        {"ioc_type": "sha256", "value": SHA, "reason": "false_positive"},
    ]


async def test_community_hash_allowed_requires_reason(env):
    await add_hash(env, SHA)
    r = await env.api.patch(f"/api/malware-hashes/{SHA}/status", json={"status": "allowed"})
    assert r.status_code == 422 and r.json()["detail"] == ERR_REASON
    async with env.sessions() as db:
        assert (await db.get(MalwareHash, SHA)).status == "active"
    r = await env.api.patch(f"/api/malware-hashes/{SHA}/status", json={"status": "allowed", "reason": "false_positive"})
    assert r.status_code == 200 and r.json()["status"] == "allowed"
    assert (await ioc(env, "sha256", SHA)).dismissed_reason == "false_positive"
    assert [(f.ioc_type, f.value) for f in await feedback(env)] == [("sha256", SHA)]
    # putting it back to active needs no reason
    r = await env.api.patch(f"/api/malware-hashes/{SHA}/status", json={"status": "active"})
    assert r.status_code == 200
    # a local hash is allowed without one, and nothing reaches the cip tables
    await add_hash(env, SHA2, source="analyst")
    r = await env.api.patch(f"/api/malware-hashes/{SHA2}/status", json={"status": "allowed"})
    assert r.status_code == 200
    assert await ioc(env, "sha256", SHA2) is None
    assert len(await feedback(env)) == 1


async def test_bulk_refuses_community_rows(env):
    community_ip, local_ip = await add_ip(env, IP), await add_ip(env, IP2, source="manual", group="default")
    community_web, local_web = await add_domain(env, DOMAIN), await add_domain(env, "ok.example.com", source="manual", group="default")
    for path, ids in (("/api/ip-blocks/bulk", (community_ip, local_ip)), ("/api/web-blocks/bulk", (community_web, local_web))):
        r = await env.api.post(path, json={"action": "unblock", "ids": list(ids)})
        assert r.status_code == 200
        body = r.json()
        assert body["done"] == 1
        assert body["errors"] == [{"value": ids[0], "detail": ERR_BULK}]
    async with env.sessions() as db:
        assert (await db.get(IPBlockEntry, community_ip)).status == "active"
        assert (await db.get(IPBlockEntry, local_ip)).status == "removed"
        assert (await db.get(WebBlockEntry, community_web)).status == "active"
    assert await feedback(env) == []


async def test_local_row_delete_unchanged_no_reason_needed(env):
    ip_id = await add_ip(env, IP, source="manual", group="default")
    web_id = await add_domain(env, DOMAIN, source="manual", group="default")
    assert (await env.api.delete(f"/api/ip-blocks/{ip_id}")).json() == {"status": "removed"}
    assert (await env.api.delete(f"/api/web-blocks/{web_id}")).json() == {"status": "removed"}
    # a stray reason on a local row changes nothing either
    other = await add_ip(env, IP2, source="manual", group="default")
    assert (await env.api.delete(f"/api/ip-blocks/{other}", params={"reason": "false_positive"})).status_code == 200
    async with env.sessions() as db:
        for table in (CipCommunityIoc, CipPendingFeedback):
            assert (await db.execute(select(func.count()).select_from(table))).scalar_one() == 0
    assert [a["action"] for a in env.audit_calls] == ["ip_block.remove", "web_block.remove", "ip_block.remove"]
