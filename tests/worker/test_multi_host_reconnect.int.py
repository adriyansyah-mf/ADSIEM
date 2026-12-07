"""CI only: reconnect behaviour against real Postgres and Redis."""
import asyncio
import os

import pytest
from sqlalchemy import text
from sqlalchemy.engine import make_url

from worker.db_engine import build_engine
from worker.redis_factory import make_client

DB_URL = os.environ.get("TEST_DATABASE_URL")
REDIS_URL = os.environ.get("TEST_REDIS_URL")

needs_db = pytest.mark.skipif(not DB_URL, reason="TEST_DATABASE_URL not set")
needs_redis = pytest.mark.skipif(not REDIS_URL, reason="TEST_REDIS_URL not set")


@needs_db
async def test_pg_reconnects_after_backend_is_terminated():
    u = make_url(DB_URL)
    hosts = f"127.0.0.1:1,{u.host}:{u.port or 5432}"
    eng = build_engine(DB_URL, hosts)
    killer = build_engine(DB_URL, f"{u.host}:{u.port or 5432}")
    try:
        async with eng.connect() as conn:
            assert (await conn.execute(text("SELECT 1"))).scalar() == 1
            pid = (await conn.execute(text("SELECT pg_backend_pid()"))).scalar()
        # The connection is back in the pool; kill its backend from outside.
        async with killer.connect() as other:
            killed = (await other.execute(text("SELECT pg_terminate_backend(:pid)"), {"pid": pid})).scalar()
            assert killed is True
            # The signal is asynchronous: wait until the old backend is really gone.
            for _ in range(50):
                alive = (await other.execute(
                    text("SELECT count(*) FROM pg_stat_activity WHERE pid = :pid"), {"pid": pid})).scalar()
                if alive == 0:
                    break
                await asyncio.sleep(0.1)
            assert alive == 0, "old backend still alive after 5s"
        async with eng.connect() as conn:
            assert (await conn.execute(text("SELECT 1"))).scalar() == 1
            new_pid = (await conn.execute(text("SELECT pg_backend_pid()"))).scalar()
        assert new_pid != pid
    finally:
        await eng.dispose()
        await killer.dispose()


@needs_redis
async def test_redis_plain_url_pings_and_reconnects_after_disconnect():
    client = make_client(REDIS_URL, "", "mymaster", decode_responses=True)
    try:
        assert await client.ping()
        # Drop every pooled connection; the next command must open a new one.
        await client.connection_pool.disconnect()
        assert await client.ping()
    finally:
        await client.aclose()
