"""Content settings and apply endpoints of the Central Intel route, called as functions against a
real Postgres. Needs TEST_DATABASE_URL; skipped otherwise."""
import asyncio
import base64
import os
from types import SimpleNamespace

import pytest

DB_URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="needs TEST_DATABASE_URL (Postgres with pgvector)")

_LOOP = asyncio.new_event_loop()
KEY = base64.b64encode(b"\x07" * 32).decode()


def _run(coro):
    return _LOOP.run_until_complete(coro)


class FakeRedis:
    def __init__(self):
        self.keys = {}

    async def set(self, key, value, ex=None):
        self.keys[key] = value


@pytest.fixture(scope="module")
def sm():
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    import app.models.models  # noqa: F401
    from app.core.database import Base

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


USER = SimpleNamespace(id=None, username="root", group_id="default")


def test_settings_pin_keys_and_change_mode(sm):
    from app.api.routes import central_intel as r

    async def go():
        async with sm() as db:
            assert (await r.content_state(USER, db))["content_keys"] == []
            out = await r.content_settings(r.ContentSettingsIn(mode="staged", content_keys=[KEY]), USER, db)
            assert out["mode"] == "staged" and out["content_keys"] == [KEY] and out["channel"] == "stable"
        async with sm() as db:
            assert (await r.content_state(USER, db))["content_keys"] == [KEY]
    _run(go())


def test_a_malformed_key_is_refused():
    from pydantic import ValidationError

    from app.api.routes import central_intel as r
    for bad in ("not base64!", base64.b64encode(b"short").decode()):
        with pytest.raises(ValidationError):
            r.ContentSettingsIn(content_keys=[bad])


def test_apply_needs_a_staged_package_then_queues(sm):
    from fastapi import HTTPException
    from sqlalchemy import text

    from app.api.routes import central_intel as r

    async def go():
        redis = FakeRedis()
        async with sm() as db:
            with pytest.raises(HTTPException) as exc:
                await r.content_apply(USER, db, redis)
            assert exc.value.status_code == 409
            await db.execute(text("UPDATE cip_content_state SET staged_package = :p, staged_version = 'stable@1'"),
                             {"p": b"x"})
            await db.commit()
            db.expire_all()  # the raw UPDATE bypassed the identity map
            out = await r.content_apply(USER, db, redis)
            assert out == {"queued": True, "version": "stable@1"}
            assert redis.keys == {r.svc.CONTENT_APPLY_KEY: "1"}
            assert (await r.content_state(USER, db))["staged_version"] == "stable@1"
    _run(go())


def test_a_key_change_writes_an_audit_row_with_fingerprints(sm):
    import hashlib

    from sqlalchemy import text

    from app.api.routes import central_intel as r

    async def go():
        async with sm() as db:
            await r.content_settings(r.ContentSettingsIn(content_keys=[KEY]), USER, db)
        async with sm() as db:
            rows = (await db.execute(text(
                "SELECT detail, outcome FROM audit_logs WHERE action = 'central_intel.content_settings' "
                "ORDER BY created_at DESC LIMIT 1"))).mappings().all()
        return rows
    rows = _run(go())
    assert rows and rows[0]["outcome"] == "success"
    assert rows[0]["detail"]["content_key_fingerprints"] == [hashlib.sha256(base64.b64decode(KEY)).hexdigest()]
    assert "content_keys" not in rows[0]["detail"]
