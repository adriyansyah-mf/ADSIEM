"""cip_sync against a real Postgres and a mock CIP transport.

Needs TEST_DATABASE_URL = DATABASE_URL (worker.database binds its engine at import).
"""
import asyncio
import base64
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
                                private_key=base64.b64encode(SEED).decode(), counter=0,
                                status="connected"))
            await s.commit()
    _run(setup())
    yield
    _run(engine.dispose())


def _sync(handler, **kw):
    import httpx

    from worker.cip_sync import sync_once
    from worker.database import AsyncSessionLocal

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            async with AsyncSessionLocal() as db:
                await sync_once(db, client=client, retry_delay=0, **kw)
    _run(go())


def _row():
    from sqlalchemy import select

    from worker.database import AsyncSessionLocal
    from worker.models import CipConnection

    async def go():
        async with AsyncSessionLocal() as s:
            return (await s.execute(select(CipConnection))).scalar_one()
    return _run(go())


def _set(**values):
    from sqlalchemy import update

    from worker.database import AsyncSessionLocal
    from worker.models import CipConnection

    async def go():
        async with AsyncSessionLocal() as s:
            await s.execute(update(CipConnection).values(**values))
            await s.commit()
    _run(go())


def _err(status, code, message="x"):
    import httpx
    return httpx.Response(status, json={"error": {"code": code, "message": message}})


def test_status_ok_updates_times(env):
    import httpx
    seen = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, json={"server_time": "2026-12-21T00:00:00Z", "status": "active"})
    _set(last_error="old")
    _sync(handler)
    r = _row()
    assert r.last_sync_at is not None and r.last_ok_at is not None and r.last_error is None
    assert r.status == "connected"
    import json
    assert json.loads(seen[0].content) == {"client_version": "1.0.0", "last_error": "old"}
    assert seen[0].url.path == "/api/v1/sync/status"


def test_revoked_sets_status(env):
    _sync(lambda req: _err(401, "revoked", "org revoked"))
    r = _row()
    assert r.status == "revoked" and "org revoked" in r.last_error


def test_unknown_installation_sets_revoked(env):
    _sync(lambda req: _err(401, "unknown_installation", "gone"))
    assert _row().status == "revoked"


def test_identity_conflict_freezes(env):
    _sync(lambda req: _err(409, "identity_conflict"))
    r = _row()
    assert r.status == "frozen" and r.last_error == "Identitas dipakai ganda, enroll ulang"


def test_clock_skew_keeps_status(env):
    _sync(lambda req: _err(401, "clock_skew"))
    r = _row()
    assert r.status == "connected"
    assert r.last_error == "Jam server berbeda lebih dari 5 menit dengan Central Intel"


def test_network_error_keeps_status(env):
    import httpx
    calls = []

    def handler(req):
        calls.append(req)
        raise httpx.ConnectError("down")
    _sync(handler)
    r = _row()
    assert r.status == "connected" and r.last_error and r.last_sync_at is not None
    assert r.last_ok_at is None
    assert len(calls) == 2  # one retry


def test_5xx_retries_once_then_ok(env):
    import httpx
    calls = []

    def handler(req):
        calls.append(req)
        if len(calls) == 1:
            return _err(503, "unavailable")
        return httpx.Response(200, json={"status": "active"})
    _sync(handler)
    r = _row()
    assert len(calls) == 2 and r.last_error is None and r.last_ok_at is not None


def test_timeout_is_not_retried(env):
    import httpx
    calls = []

    def handler(req):
        calls.append(req)
        raise httpx.ReadTimeout("slow")
    _sync(handler)
    r = _row()
    assert len(calls) == 1
    assert r.status == "connected" and r.last_error and r.last_sync_at is not None


def test_read_error_and_protocol_error_are_not_retried(env):
    import httpx
    for exc in (httpx.ReadError("reset"), httpx.RemoteProtocolError("eof"), httpx.WriteError("pipe")):
        calls = []

        def handler(req, exc=exc):
            calls.append(req)
            raise exc
        _sync(handler)
        r = _row()
        assert len(calls) == 1, type(exc).__name__
        assert r.status == "connected" and r.last_error and r.last_sync_at is not None


def test_retry_uses_new_counter(env):
    import httpx
    counters = []

    def handler(req):
        counters.append(int(req.headers["x-cip-counter"]))
        if len(counters) == 1:
            raise httpx.ConnectError("down")
        return httpx.Response(200, json={"status": "active"})
    _sync(handler)
    assert len(counters) == 2 and counters[1] > counters[0]


def test_counter_increment_is_atomic(env):
    import httpx

    from worker.cip_client import signed_post
    from worker.database import AsyncSessionLocal
    counters = []

    def handler(req):
        counters.append(int(req.headers["x-cip-counter"]))
        return httpx.Response(200, json={})

    async def one(client):
        async with AsyncSessionLocal() as db:
            await signed_post(db, "/api/v1/sync/status", {}, client=client)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            await asyncio.gather(*[one(client) for _ in range(20)])
    _run(go())
    assert len(counters) == 20 and len(set(counters)) == 20


def test_disconnected_does_nothing(env):
    calls = []

    def handler(req):
        calls.append(req)
        raise AssertionError("must not be called")
    _set(status="disconnected")
    _sync(handler)
    assert calls == [] and _row().last_sync_at is None


def test_not_connected_identity_is_noop(env):
    _set(private_key=None)
    _sync(lambda req: _err(500, "x"))
    r = _row()
    assert r.status == "connected" and r.last_sync_at is None and r.last_error is None


def test_loop_registered_as_once():
    from worker import loop_modes
    assert loop_modes.MODES["cip_sync"] == "once"
