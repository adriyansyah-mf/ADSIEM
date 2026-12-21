# tests/server-api/test_central_intel.int.py
"""Central Intel connection state against a real Postgres.

Needs TEST_DATABASE_URL (Postgres with pgvector); skipped otherwise.
"""
import asyncio
import os

import pytest

DB_URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="needs TEST_DATABASE_URL (Postgres with pgvector)")

_LOOP = asyncio.new_event_loop()  # one loop: the engine's connections are bound to it


def _run(coro):
    return _LOOP.run_until_complete(coro)


@pytest.fixture(scope="module")
def env():
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.core.database import Base
    import app.models.models  # noqa: F401 — register tables

    engine = create_async_engine(DB_URL)

    async def setup():
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
            await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
            await conn.run_sync(Base.metadata.create_all)
    _run(setup())
    yield async_sessionmaker(engine, expire_on_commit=False)
    _run(engine.dispose())


def _insert(sm, **kw):
    from sqlalchemy.exc import IntegrityError
    from app.models.models import CipConnection

    async def go():
        async with sm() as db:
            db.add(CipConnection(**kw))
            try:
                await db.commit()
            except IntegrityError as exc:
                await db.rollback()
                return str(exc.orig)
        return None
    return _run(go())


def test_cip_connection_single_row(env):
    err = _insert(env, id=2, cip_url="https://cip.example.com")
    assert err is not None and "ck_cip_connection_single_row" in err
    assert _insert(env, id=1, cip_url="https://cip.example.com") is None
    # a second row with id=1 is a primary-key conflict
    assert _insert(env, id=1) is not None


def test_cip_connection_defaults_and_status_check(env):
    from sqlalchemy import text

    async def go():
        async with env() as db:
            return (await db.execute(text("SELECT counter, status FROM cip_connection WHERE id = 1"))).one()
    counter, status = _run(go())
    assert counter == 0 and status == "disconnected"

    async def bad():
        from sqlalchemy.exc import IntegrityError
        async with env() as db:
            try:
                await db.execute(text("UPDATE cip_connection SET status = 'bogus' WHERE id = 1"))
                await db.commit()
            except IntegrityError as exc:
                await db.rollback()
                return str(exc.orig)
    assert "ck_cip_connection_status" in _run(bad())


# ---- enrollment endpoints (Task 9) ------------------------------------------------

import base64  # noqa: E402
import json  # noqa: E402

import httpx  # noqa: E402

_INSTALLATION = "11111111-1111-1111-1111-111111111111"
_ORG = "22222222-2222-2222-2222-222222222222"
_TOKEN = "enroll-token-secret-value"
_CONNECT = {"cip_url": "https://cip.example.com", "token": _TOKEN, "consent_version": 3, "accept": True}


@pytest.fixture
async def cip(evidence_api, monkeypatch):
    """The Central Intel routes over evidence_api's disposable schema, with a fake CIP."""
    from fastapi import FastAPI
    from app.api.routes import central_intel as route
    from app.core.database import get_db
    from app.core.deps import get_current_user
    from app.core.redis_client import get_redis

    env = evidence_api
    env.seen = []
    env.cip_handler = lambda request: httpx.Response(200, json={
        "installation_id": _INSTALLATION, "org_id": _ORG,
        "content_public_key": base64.b64encode(b"c" * 32).decode(), "consent_version": 3})

    def handler(request):
        env.seen.append(request)
        return env.cip_handler(request)

    async def database():
        async with env.sessions() as db:
            yield db

    async def redis():
        return env.redis

    async def audit(db, actor_id, action, resource_type=None, resource_id=None, detail=None, **kw):
        env.audits.append((actor_id, action, resource_id, detail))

    app = FastAPI()
    app.include_router(route.router)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_redis] = redis
    app.dependency_overrides[get_current_user] = lambda: env.user
    app.dependency_overrides[route.get_cip_transport] = lambda: httpx.MockTransport(handler)
    monkeypatch.setattr(route, "audit_safe", audit)
    env.user = env.make_user(role="superadmin", perms=())
    from app.models.models import Role, User
    async with env.sessions() as db:  # enrolled_by is a real foreign key
        role = Role(name="superadmin_t9")
        db.add(role)
        await db.flush()
        db.add(User(id=env.user.id, username="root-t9", email="root-t9@example.com", password_hash="x",
                    role_id=role.id))
        await db.commit()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        env.api = client
        yield env


async def _row(env):
    from app.models.models import CipConnection
    async with env.sessions() as db:
        return await db.get(CipConnection, 1)


async def test_connect_stores_identity_and_never_returns_private_key(cip):
    r = await cip.api.post("/api/central-intel/connect", json=_CONNECT)
    assert r.status_code == 200, r.text
    assert "private_key" not in r.text and "public_key" not in r.text
    body = r.json()
    assert body["status"] == "connected" and body["installation_id"] == _INSTALLATION and body["org_id"] == _ORG
    row = await _row(cip)
    assert row.status == "connected" and row.counter == 0 and row.cip_url == "https://cip.example.com"
    assert len(base64.b64decode(row.private_key)) == 32 and len(base64.b64decode(row.public_key)) == 32
    sent = json.loads(cip.seen[0].content)
    assert sent["public_key"] == row.public_key and sent["token"] == _TOKEN
    assert sent["client"]["product"] == "adsiem" and sent["consent_version"] == 3
    assert cip.redis.kv["siem:cip_sync:now"]
    g = await cip.api.get("/api/central-intel")
    assert g.status_code == 200 and "private_key" not in g.text and g.json()["org_id"] == _ORG


async def test_connect_requires_accept_true(cip):
    r = await cip.api.post("/api/central-intel/connect", json={**_CONNECT, "accept": False})
    assert r.status_code == 422
    assert cip.seen == [] and await _row(cip) is None


async def test_non_superadmin_403(cip):
    cip.user = cip.make_user(role="analyst", perms=("agents:manage",))
    for method, path in [("GET", ""), ("DELETE", ""), ("POST", "/sync"), ("POST", "/consent"), ("POST", "/connect")]:
        r = await cip.api.request(method, "/api/central-intel" + path,
                                  json=_CONNECT if method == "POST" else None)
        assert r.status_code == 403, (method, path, r.status_code)
    assert cip.seen == []


def test_validate_url_rejects_http_and_userinfo(monkeypatch):
    from app.services.central_intel import validate_url
    monkeypatch.delenv("CIP_ALLOW_INSECURE", raising=False)
    assert validate_url("https://cip.example.com/some/path?x=1") == "https://cip.example.com"
    assert validate_url("https://cip.example.com:8443/") == "https://cip.example.com:8443"
    for bad in ["http://cip.example.com", "https://user:pw@cip.example.com", "https://user@cip.example.com",
                "ftp://cip.example.com", "cip.example.com", "https://"]:
        with pytest.raises(ValueError):
            validate_url(bad)
    monkeypatch.setenv("CIP_ALLOW_INSECURE", "1")
    assert validate_url("http://cip.example.com/x") == "http://cip.example.com"
    with pytest.raises(ValueError):
        validate_url("http://u:p@cip.example.com")


async def test_cip_error_passed_through(cip):
    cip.cip_handler = lambda request: httpx.Response(
        401, json={"error": {"code": "invalid_token", "message": "Token tidak valid atau sudah dipakai"}})
    r = await cip.api.post("/api/central-intel/connect", json=_CONNECT)
    assert r.status_code == 400 and r.json()["detail"] == "Token tidak valid atau sudah dipakai"
    assert await _row(cip) is None  # nothing written when CIP rejects
    r = await cip.api.post("/api/central-intel/consent", json={"cip_url": "https://cip.example.com", "token": "t"})
    assert r.status_code == 400 and r.json()["detail"] == "Token tidak valid atau sudah dipakai"


async def test_consent_preview(cip):
    cip.cip_handler = lambda request: httpx.Response(200, json={"version": 3, "text": "Persetujuan", "org_name": "Acme"})
    r = await cip.api.post("/api/central-intel/consent", json={"cip_url": "https://cip.example.com", "token": "t"})
    assert r.status_code == 200 and r.json() == {"version": 3, "text": "Persetujuan", "org_name": "Acme"}
    assert cip.seen[0].url.path == "/api/v1/enroll/consent"


async def test_connect_unreachable_returns_502(cip):
    def boom(request):
        raise httpx.ConnectError("connection refused")
    cip.cip_handler = boom
    r = await cip.api.post("/api/central-intel/connect", json=_CONNECT)
    assert r.status_code == 502 and r.json()["detail"].startswith("Central Intel tidak bisa dihubungi: ")
    assert await _row(cip) is None


async def test_reconnect_replaces_keypair_and_resets_counter(cip):
    from sqlalchemy import update
    from app.models.models import CipConnection
    await cip.api.post("/api/central-intel/connect", json=_CONNECT)
    first = await _row(cip)
    async with cip.sessions() as db:
        await db.execute(update(CipConnection).where(CipConnection.id == 1).values(counter=42, status="frozen"))
        await db.commit()
    r = await cip.api.post("/api/central-intel/connect", json=_CONNECT)
    assert r.status_code == 200
    second = await _row(cip)
    assert second.private_key != first.private_key and second.public_key != first.public_key
    assert second.counter == 0 and second.status == "connected"


async def test_disconnect_clears_identity(cip):
    await cip.api.post("/api/central-intel/connect", json=_CONNECT)
    r = await cip.api.delete("/api/central-intel")
    assert r.status_code == 200 and r.json()["status"] == "disconnected"
    row = await _row(cip)
    assert row.private_key is None and row.installation_id is None and row.counter == 0
    assert "central_intel.disconnect" in [a[1] for a in cip.audits]


async def test_sync_sets_flag_and_returns_202(cip):
    r = await cip.api.post("/api/central-intel/sync")
    assert r.status_code == 202 and cip.redis.kv["siem:cip_sync:now"]


async def test_token_not_in_audit(cip):
    await cip.api.post("/api/central-intel/connect", json=_CONNECT)
    await cip.api.delete("/api/central-intel")
    actions = [a[1] for a in cip.audits]
    assert "central_intel.connect" in actions
    connect = next(a for a in cip.audits if a[1] == "central_intel.connect")
    assert set(connect[3]) == {"cip_url", "org_id", "consent_version"}
    assert _TOKEN not in repr(cip.audits)


async def test_connect_succeeds_when_sync_flag_fails(cip, monkeypatch):
    async def boom(*a, **k):
        raise RuntimeError("redis down")
    monkeypatch.setattr(cip.redis, "set", boom)
    r = await cip.api.post("/api/central-intel/connect", json=_CONNECT)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "connected"
    assert (await _row(cip)).status == "connected"


@pytest.mark.parametrize("bad_key", [
    "not base64 !!", base64.b64encode(b"c" * 31).decode(), base64.b64encode(b"c" * 33).decode(), 123, None])
async def test_bad_content_public_key_is_502_and_writes_nothing(cip, bad_key):
    cip.cip_handler = lambda request: httpx.Response(200, json={
        "installation_id": _INSTALLATION, "org_id": _ORG, "content_public_key": bad_key, "consent_version": 3})
    r = await cip.api.post("/api/central-intel/connect", json=_CONNECT)
    assert r.status_code == 502 and r.json()["detail"].startswith("Central Intel tidak bisa dihubungi: ")
    assert await _row(cip) is None


def test_tls_verify_uses_cip_ca_file_when_set(monkeypatch):
    from app.services import central_intel

    monkeypatch.delenv("CIP_CA_FILE", raising=False)
    assert central_intel.tls_verify() is True
    monkeypatch.setenv("CIP_CA_FILE", "  /etc/adsiem/cip-ca.pem  ")
    assert central_intel.tls_verify() == "/etc/adsiem/cip-ca.pem"
    monkeypatch.setenv("CIP_CA_FILE", "   ")
    assert central_intel.tls_verify() is True
