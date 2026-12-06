"""worker.singleton: a loop runs only while its process holds a Postgres advisory lock
on the dedicated lease connection. A fake asyncpg stands in for Postgres here;
test_singleton.int.py runs the same against a real one."""
import asyncio

import pytest

from worker import singleton
from worker.singleton import LeaseConnection, lease_key, run_singleton


class FakeServer:
    """Postgres as the lease sees it: session advisory locks die with their session."""

    def __init__(self, grant=True):
        self.grant = grant          # bool, or a list of answers consumed in order
        self.connect_failures = 0   # next N connects raise OSError
        self.connects = 0
        self.queries: list[tuple[str, tuple]] = []
        self.current: "FakeConn | None" = None

    async def connect(self, dsn):
        if self.connect_failures:
            self.connect_failures -= 1
            raise OSError("connection refused")
        self.connects += 1
        self.current = FakeConn(self)
        return self.current


class FakeConn:
    def __init__(self, server):
        self.server = server
        self.closed = False
        self.fail_ping = False

    async def fetchval(self, query, *args, timeout=None):
        if self.closed:
            raise ConnectionError("closed")
        self.server.queries.append((query, args))
        if "pg_try_advisory_lock" in query:
            g = self.server.grant
            return g.pop(0) if isinstance(g, list) else g
        if "SELECT 1" in query:
            if self.fail_ping:
                raise ConnectionError("server closed the connection")
            return 1
        if "pg_advisory_unlock" in query:
            return True
        raise AssertionError(query)

    async def close(self):
        self.closed = True

    def is_closed(self):
        return self.closed


def _lease(server):
    return LeaseConnection("postgresql://x/y", connect=server.connect)


def _unlocks(server, name):
    return [a for q, a in server.queries if "pg_advisory_unlock" in q and a == (lease_key(name),)]


def _held(name):
    return singleton.held_gauge.labels(loop=name)._value.get()


def test_lease_key_stable_and_distinct():
    assert lease_key("maintenance") == lease_key("maintenance")
    assert lease_key("maintenance") != lease_key("report")
    assert -2**63 <= lease_key("x") < 2**63


async def test_runs_factory_when_acquired():
    server = FakeServer()
    ran = asyncio.Event()

    async def loop():
        ran.set()

    await asyncio.wait_for(run_singleton("t-run", loop, lease=_lease(server)), 1)
    assert ran.is_set()
    assert _unlocks(server, "t-run")


async def test_waits_when_lock_taken():
    server = FakeServer(grant=[False, False, True])
    runs = 0

    async def loop():
        nonlocal runs
        runs += 1

    await asyncio.wait_for(run_singleton("t-wait", loop, lease=_lease(server), retry=0.01), 1)
    assert runs == 1
    assert sum("pg_try_advisory_lock" in q for q, _ in server.queries) == 3


async def test_waits_when_database_down():
    server = FakeServer()
    server.connect_failures = 2
    runs = 0

    async def loop():
        nonlocal runs
        runs += 1

    await asyncio.wait_for(run_singleton("t-down", loop, lease=_lease(server), retry=0.01), 1)
    assert runs == 1


async def test_cancels_loop_when_connection_lost():
    server = FakeServer()
    starts, cancelled = 0, asyncio.Event()
    second_start = asyncio.Event()

    async def loop():
        nonlocal starts
        starts += 1
        if starts == 1:
            server.current.fail_ping = True  # the lease connection dies under the running loop
        else:
            second_start.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            if starts == 1:
                cancelled.set()
            raise

    task = asyncio.create_task(run_singleton("t-lost", loop, lease=_lease(server), retry=0.01, ping=0.01))
    try:
        await asyncio.wait_for(cancelled.wait(), 1)
        await asyncio.wait_for(second_start.wait(), 1)  # lock granted again on a new connection
        assert server.connects == 2
        assert _held("t-lost") == 1
    finally:
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    assert _held("t-lost") == 0


async def test_reconnect_does_not_revive_old_leases():
    server = FakeServer()
    lease = _lease(server)
    gen = await lease.try_acquire("t-gen")
    assert gen is not None and await lease.alive(gen)
    server.current.fail_ping = True
    assert not await lease.alive(gen)       # connection dropped: the session's locks are gone
    newer = await lease.try_acquire("other")  # opens a fresh connection
    assert newer is not None and newer != gen
    assert await lease.alive(newer)
    assert not await lease.alive(gen)        # SELECT 1 works again, but not for the old session


async def test_release_on_crash():
    server = FakeServer()
    seen_unlock_before_raise = None

    async def loop():
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        try:
            await asyncio.wait_for(run_singleton("t-crash", loop, lease=_lease(server)), 1)
        except RuntimeError:
            seen_unlock_before_raise = bool(_unlocks(server, "t-crash"))
            raise
    assert seen_unlock_before_raise
    assert _held("t-crash") == 0
