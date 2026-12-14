# tests/worker/test_singleton_pg.int.py
"""worker.singleton against a real Postgres: two lease connections stand in for two
worker processes. Needs TEST_DATABASE_URL."""
import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import asyncpg
import pytest

from worker.singleton import LeaseConnection, hold, run_singleton

DB_URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="needs TEST_DATABASE_URL (Postgres)")
DSN = (DB_URL or "").replace("postgresql+asyncpg://", "postgresql://", 1)


def _loop(started: list, me: str, cancelled: list | None = None):
    async def loop():
        started.append(me)
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            if cancelled is not None:
                cancelled.append(me)
            raise
    return loop


async def _stop(*tasks):
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def test_one_holder_across_connections():
    a, b = LeaseConnection(DSN), LeaseConnection(DSN)
    started: list[str] = []
    ta = asyncio.create_task(run_singleton("t-one", _loop(started, "a"), lease=a, retry=0.05, ping=0.05))
    tb = asyncio.create_task(run_singleton("t-one", _loop(started, "b"), lease=b, retry=0.05, ping=0.05))
    try:
        await asyncio.sleep(0.5)
        assert len(started) == 1
    finally:
        await _stop(ta, tb)
        await a.close()
        await b.close()


async def test_takeover_after_backend_killed():
    a, b = LeaseConnection(DSN), LeaseConnection(DSN)
    started: list[str] = []
    cancelled: list[str] = []
    ta = asyncio.create_task(run_singleton("t-kill", _loop(started, "a", cancelled), lease=a, retry=0.05, ping=0.05))
    await asyncio.sleep(0.2)  # a takes the lease first
    tb = asyncio.create_task(run_singleton("t-kill", _loop(started, "b"), lease=b, retry=0.05, ping=0.05))
    admin = await asyncpg.connect(DSN)
    try:
        await asyncio.sleep(0.2)
        assert started == ["a"]
        pid = a._conn.get_server_pid()
        await admin.execute("SELECT pg_terminate_backend($1)", pid)
        for _ in range(20):
            if len(started) == 2:
                break
            await asyncio.sleep(0.05)
        # a's loop stopped when its session died; then exactly one of the two took the
        # lease again (either may win the race), and nobody runs it twice
        assert cancelled == ["a"]
        assert len(started) == 2
        await asyncio.sleep(0.3)
        assert len(started) == 2
        assert not ta.done() and not tb.done()
    finally:
        await _stop(ta, tb)
        await admin.close()
        await a.close()
        await b.close()


async def test_hold_second_waits_until_first_exits():
    a, b = LeaseConnection(DSN), LeaseConnection(DSN)
    events: list[str] = []
    first_in, first_may_exit = asyncio.Event(), asyncio.Event()

    async def first():
        async with hold("t-hold", timeout=5, lease=a, poll=0.05):
            events.append("a-in")
            first_in.set()
            await first_may_exit.wait()
            events.append("a-out")

    async def second():
        async with hold("t-hold", timeout=5, lease=b, poll=0.05):
            events.append("b-in")

    ta = asyncio.create_task(first())
    try:
        await asyncio.wait_for(first_in.wait(), 5)
        tb = asyncio.create_task(second())
        await asyncio.sleep(0.3)
        assert events == ["a-in"]  # b is still polling
        first_may_exit.set()
        await asyncio.wait_for(asyncio.gather(ta, tb), 5)
        assert events == ["a-in", "a-out", "b-in"]
    finally:
        await _stop(ta)
        await a.close()
        await b.close()
