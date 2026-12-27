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

    from app.core.database import Base as AppBase
    from app.models import models as _app_models  # noqa: F401  (registers the tables)
    from worker.database import AsyncSessionLocal, engine
    from worker.models import Base, CipConnection

    async def setup():
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
            await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
            await conn.run_sync(Base.metadata.create_all)
            # the cip_* IOC tables (sent log, cursors, feedback, community) live in server-api's models
            await conn.run_sync(AppBase.metadata.create_all)
        async with AsyncSessionLocal() as s:
            s.add(CipConnection(id=1, cip_url="https://cip.example.com", installation_id=INSTALL,
                                private_key=base64.b64encode(SEED).decode(), counter=0,
                                status="connected"))
            await s.commit()
    _run(setup())
    yield
    _run(engine.dispose())


def _ok(req):
    """Default answers of the IOC steps, so the status-only tests see just the status call."""
    import httpx
    path = req.url.path
    if path == "/api/v1/sync/iocs":
        return httpx.Response(200, json={"accepted": 0, "rejected": []})
    if path == "/api/v1/sync/feedback":
        return httpx.Response(200, json={})
    return httpx.Response(200, json={"cursor": 0, "reset": False, "more": False, "items": []})


def _sync_all(handler, **kw):
    import httpx

    from worker.cip_sync import sync_once
    from worker.database import AsyncSessionLocal

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            async with AsyncSessionLocal() as db:
                await sync_once(db, client=client, retry_delay=0, **kw)
    _run(go())


def _sync(handler, **kw):
    def routed(req):
        return handler(req) if req.url.path == "/api/v1/sync/status" else _ok(req)
    _sync_all(routed, **kw)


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


def _status_ok():
    import httpx
    return httpx.Response(200, json={"status": "active"})


def _routed(overrides, seen=None):
    def handler(req):
        if seen is not None:
            seen.append(req)
        fn = overrides.get(req.url.path)
        if fn is not None:
            return fn(req)
        if req.url.path == "/api/v1/sync/status":
            return _status_ok()
        return _ok(req)
    return handler


def test_cycle_order_status_upload_feedback_community(env):
    from sqlalchemy import text

    from worker.database import AsyncSessionLocal

    async def queue():
        async with AsyncSessionLocal() as s:
            await s.execute(text("INSERT INTO cip_pending_feedback (ioc_type, value, created_at) VALUES ('ip', '203.0.113.9', now())"))
            await s.commit()
    _run(queue())
    seen = []
    _sync_all(_routed({}, seen))
    assert [r.url.path for r in seen] == ["/api/v1/sync/status", "/api/v1/sync/iocs",
                                          "/api/v1/sync/feedback", "/api/v1/sync/community"]


def test_upload_sent_every_cycle_even_empty(env):
    import json
    for _ in range(2):
        seen = []
        _sync_all(_routed({}, seen))
        posts = [r for r in seen if r.url.path == "/api/v1/sync/iocs"]
        assert len(posts) == 1 and json.loads(posts[0].content)["items"] == []


def test_sharing_stale_sets_flag_not_error(env):
    seen = []
    _sync_all(_routed({"/api/v1/sync/community": lambda r: _err(403, "sharing_stale")}, seen))
    r = _row()
    assert r.sharing_stale is True and r.last_error is None and r.status == "connected"
    assert r.last_ok_at is not None


def test_stale_cleared_after_successful_pull(env):
    _set(sharing_stale=True)
    _sync_all(_routed({}))
    assert _row().sharing_stale is False


def test_revoked_during_upload_stops_cycle(env):
    seen = []
    _sync_all(_routed({"/api/v1/sync/iocs": lambda r: _err(401, "revoked", "org revoked")}, seen))
    r = _row()
    assert r.status == "revoked" and "org revoked" in r.last_error
    assert [x.url.path for x in seen] == ["/api/v1/sync/status", "/api/v1/sync/iocs"]


def test_frozen_during_pull_freezes(env):
    _sync_all(_routed({"/api/v1/sync/community": lambda r: _err(409, "identity_conflict")}))
    assert _row().status == "frozen"


def test_upload_5xx_still_pulls_community(env):
    seen = []
    _sync_all(_routed({"/api/v1/sync/iocs": lambda r: _err(503, "unavailable")}, seen))
    paths = [r.url.path for r in seen]
    assert paths[-1] == "/api/v1/sync/community"
    r = _row()
    assert r.status == "connected" and r.last_error and r.last_ok_at is not None


def test_status_failure_skips_ioc_steps(env):
    seen = []
    _sync_all(_routed({"/api/v1/sync/status": lambda r: _err(401, "clock_skew")}, seen))
    assert [r.url.path for r in seen] == ["/api/v1/sync/status"]


def test_upload_retry_reuses_batch_id_new_counter(env):
    import json
    import httpx
    posts = []

    def iocs(req):
        posts.append(req)
        if len(posts) == 1:
            raise httpx.ConnectError("down")
        return httpx.Response(200, json={"accepted": 0, "rejected": []})
    _sync_all(_routed({"/api/v1/sync/iocs": iocs}))
    assert len(posts) == 2
    assert json.loads(posts[0].content)["batch_id"] == json.loads(posts[1].content)["batch_id"]
    assert int(posts[1].headers["x-cip-counter"]) > int(posts[0].headers["x-cip-counter"])
    assert _row().last_error is None


def test_upload_failure_after_retry_is_not_retried_again_in_cycle(env):
    seen = []
    _sync_all(_routed({"/api/v1/sync/iocs": lambda r: _err(503, "unavailable")}, seen))
    assert len([r for r in seen if r.url.path == "/api/v1/sync/iocs"]) == 2  # upload's own retry only


def test_second_runner_skips_while_lock_is_held(env):
    from sqlalchemy import text

    from worker.cip_sync import CIP_SYNC_LOCK
    from worker.database import engine
    seen = []

    async def locked_run():
        import httpx

        from worker.cip_sync import sync_once
        from worker.database import AsyncSessionLocal
        async with engine.connect() as holder:
            await holder.execute(text("SELECT pg_advisory_lock(:k)"), {"k": CIP_SYNC_LOCK})
            async with httpx.AsyncClient(transport=httpx.MockTransport(_routed({}, seen))) as client:
                async with AsyncSessionLocal() as db:
                    await sync_once(db, client=client, retry_delay=0)
            await holder.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": CIP_SYNC_LOCK})
    _run(locked_run())
    assert seen == [] and _row().last_sync_at is None


def test_lock_released_after_cycle_and_after_error(env):
    from sqlalchemy import text

    from worker.cip_sync import CIP_SYNC_LOCK
    from worker.database import engine

    def boom(req):
        raise RuntimeError("bug")
    seen = []
    try:
        _sync_all(_routed({"/api/v1/sync/iocs": boom}, seen))
    except RuntimeError:
        pass

    async def free():
        async with engine.connect() as c:
            got = (await c.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": CIP_SYNC_LOCK})).scalar_one()
            await c.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": CIP_SYNC_LOCK})
            return got
    assert _run(free()) is True
    seen.clear()
    _sync_all(_routed({}, seen))
    assert _run(free()) is True and len(seen) == 3  # no feedback queued


@pytest.mark.parametrize("mode", ["false", "raise"])
def test_failed_unlock_does_not_leave_a_pooled_lock(env, monkeypatch, mode):
    """An unlock that fails or returns false must not put the connection back in the pool
    still holding the session lock: a later cycle has to get the lock and run."""
    import sqlalchemy.ext.asyncio as sa_asyncio
    from sqlalchemy import text

    from worker.database import engine

    real = sa_asyncio.AsyncConnection.execute

    async def patched(self, statement, *a, **kw):
        if "pg_advisory_unlock" in str(statement):
            if mode == "raise":
                raise RuntimeError("unlock failed")
            return type("R", (), {"scalar_one": lambda _s: False})()
        return await real(self, statement, *a, **kw)
    monkeypatch.setattr(sa_asyncio.AsyncConnection, "execute", patched)
    _sync_all(_routed({}))
    monkeypatch.undo()
    seen = []
    _sync_all(_routed({}, seen))
    assert len(seen) == 3


def test_cycle_runs_upload_samples_after_community(env, monkeypatch):
    calls = []

    async def fake(db, **kw):
        calls.append("samples")
        return 0
    monkeypatch.setattr("worker.cip_sync.upload_samples", fake)
    seen = []
    _sync_all(_routed({}, seen))
    assert [r.url.path for r in seen][-1] == "/api/v1/sync/community"
    assert calls == ["samples"]


def test_samples_failure_does_not_change_status(env, monkeypatch):
    from worker.cip_client import CipError

    async def boom(db, **kw):
        raise CipError(500, "internal", "boom")
    monkeypatch.setattr("worker.cip_sync.upload_samples", boom)
    _sync_all(_routed({}))
    r = _row()
    assert r.status == "connected" and r.last_error  # recorded like any step failure, cycle survives
