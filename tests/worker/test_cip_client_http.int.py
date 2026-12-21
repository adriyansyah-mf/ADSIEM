"""signed_post against a real Postgres and a mock transport: headers, counter
bump committed before the request, and that the hashed body is the sent body.

Needs TEST_DATABASE_URL = DATABASE_URL (worker.database binds its engine at import).
"""
import asyncio
import base64
import hashlib
import os
import sys
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest

DB_URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL or os.environ.get("DATABASE_URL") != DB_URL,
                                reason="needs TEST_DATABASE_URL (= DATABASE_URL), Postgres with pgvector")

_LOOP = asyncio.new_event_loop()
SEED = b"\x01" * 32
INSTALL = uuid.UUID("11111111-1111-1111-1111-111111111111")


def _run(coro):
    return _LOOP.run_until_complete(coro)


@pytest.fixture()
def env():
    from sqlalchemy import text

    from worker.database import AsyncSessionLocal, engine
    from worker.models import Base, CipConnection

    async def setup():
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
            await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
            await conn.run_sync(Base.metadata.create_all)
        async with AsyncSessionLocal() as s:
            s.add(CipConnection(id=1, cip_url="https://cip.example.com", installation_id=INSTALL,
                                private_key=base64.b64encode(SEED).decode(), counter=4,
                                status="connected"))
            await s.commit()
    _run(setup())
    yield
    _run(engine.dispose())


def _post(handler, payload, path="/api/v1/sync/status"):
    import httpx

    from worker.cip_client import signed_post
    from worker.database import AsyncSessionLocal

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            async with AsyncSessionLocal() as db:
                return await signed_post(db, path, payload, client=client)
    return _run(go())


async def _counter_async():
    from sqlalchemy import text

    from worker.database import AsyncSessionLocal
    async with AsyncSessionLocal() as s:  # a separate session: sees only committed data
        return (await s.execute(text("SELECT counter FROM cip_connection"))).scalar_one()


def _counter():
    return _run(_counter_async())


def test_headers_present(env):
    import httpx
    seen = {}

    async def handler(req: httpx.Request):
        seen["req"] = req
        # the counter is committed before the request goes out
        seen["db_counter"] = await _counter_async()
        return httpx.Response(200, json={"status": "active"})
    r = _post(handler, {"client_version": "1.0", "last_error": None})
    assert r.status_code == 200
    req = seen["req"]
    assert str(req.url) == "https://cip.example.com/api/v1/sync/status"
    assert req.headers["x-cip-installation"] == str(INSTALL)
    assert req.headers["x-cip-counter"] == "5" and seen["db_counter"] == 5
    assert req.headers["x-cip-timestamp"].isdigit()
    assert len(base64.b64decode(req.headers["x-cip-signature"])) == 64


def test_every_call_gets_new_counter(env):
    import httpx
    counters = []

    def handler(req: httpx.Request):
        counters.append(req.headers["x-cip-counter"])
        return httpx.Response(200, json={})
    _post(handler, {})
    _post(handler, {})
    assert counters == ["5", "6"] and _counter() == 6


def test_body_hashed_is_body_sent(env):
    import httpx

    from worker.cip_client import canonical
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    seen = {}

    def handler(req: httpx.Request):
        seen["req"] = req
        return httpx.Response(200, json={})
    _post(handler, {"b": "é", "a": None})
    req = seen["req"]
    assert req.content == rb'{"b":"\u00e9","a":null}'  # compact, key order kept, ASCII-escaped
    c = canonical("POST", "/api/v1/sync/status", int(req.headers["x-cip-timestamp"]),
                  int(req.headers["x-cip-counter"]), req.content)
    assert c.endswith(hashlib.sha256(req.content).hexdigest())
    Ed25519PrivateKey.from_private_bytes(SEED).public_key().verify(
        base64.b64decode(req.headers["x-cip-signature"]), c.encode())


def test_non_2xx_raises_cip_error(env):
    import httpx

    from worker.cip_client import CipError

    def handler(req):
        return httpx.Response(409, json={"error": {"code": "identity_conflict", "message": "frozen"}})
    with pytest.raises(CipError) as ei:
        _post(handler, {})
    assert ei.value.status == 409 and ei.value.code == "identity_conflict"


def test_non_json_error_body(env):
    import httpx

    from worker.cip_client import CipError

    def handler(req):
        return httpx.Response(502, text="bad gateway")
    with pytest.raises(CipError) as ei:
        _post(handler, {})
    assert ei.value.status == 502 and ei.value.code == "unknown"


def test_get_sends_exact_query_and_empty_body_hash(env):
    import httpx

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from worker.cip_client import canonical, signed_request
    from worker.database import AsyncSessionLocal
    seen = {}

    def handler(req: httpx.Request):
        seen["req"] = req
        return httpx.Response(200, json={})

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            async with AsyncSessionLocal() as db:
                return await signed_request(db, "GET", "/api/v1/sync/community?cursor=42", client=client)
    _run(go())
    req = seen["req"]
    assert req.method == "GET"
    assert req.url.raw_path == b"/api/v1/sync/community?cursor=42"
    assert req.content == b""
    c = canonical("GET", "/api/v1/sync/community?cursor=42", int(req.headers["x-cip-timestamp"]),
                  int(req.headers["x-cip-counter"]), b"")
    assert c.endswith(hashlib.sha256(b"").hexdigest())
    Ed25519PrivateKey.from_private_bytes(SEED).public_key().verify(
        base64.b64decode(req.headers["x-cip-signature"]), c.encode())


def test_default_client_uses_tls_verify(env, monkeypatch):
    import httpx

    from worker.cip_client import signed_request
    from worker.database import AsyncSessionLocal
    monkeypatch.setenv("CIP_CA_FILE", "/etc/adsiem/cip-ca.pem")
    real = httpx.AsyncClient
    made = {}

    def factory(*a, **kw):
        made.update(kw)
        return real(transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})))
    monkeypatch.setattr(httpx, "AsyncClient", factory)

    async def go():
        async with AsyncSessionLocal() as db:
            return await signed_request(db, "GET", "/api/v1/sync/community?cursor=1")
    _run(go())
    assert made["verify"] == "/etc/adsiem/cip-ca.pem"
