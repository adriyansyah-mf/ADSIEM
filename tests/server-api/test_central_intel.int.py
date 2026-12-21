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
