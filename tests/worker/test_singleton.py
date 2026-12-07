"""worker.singleton: a loop runs only while its process holds a Postgres advisory lock
on the dedicated lease connection. A fake asyncpg stands in for Postgres here;
test_singleton_pg.int.py runs the same against a real one."""
import asyncio

import pytest

from worker import singleton
from worker.singleton import LeaseConnection, hold, lease_key, run_singleton


class FakeServer:
    """Postgres as the lease sees it: session advisory locks die with their session."""

    def __init__(self, grant=True):
        self.grant = grant          # bool, or a list of answers consumed in order
        self.connect_failures = 0   # next N connects raise OSError
        self.connects = 0
        self.queries: list[tuple[str, tuple]] = []
        self.current: "FakeConn | None" = None
        self.hang: asyncio.Event | None = None  # set: connect waits until it fires
        self.connect_kwargs: list[dict] = []
        self.try_gate: asyncio.Event | None = None  # set: pg_try_advisory_lock answers once it fires

    async def connect(self, dsn, **kwargs):
        self.connect_kwargs.append(kwargs)
        if self.hang is not None:
            await self.hang.wait()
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
        self.listeners = []

    def add_termination_listener(self, cb):
        self.listeners.append(cb)

    def terminate(self):
        """The server ends the session (restart, pg_terminate_backend, cut link)."""
        self.closed = True
        for cb in self.listeners:
            cb(self)

    async def fetchval(self, query, *args, timeout=None):
        if self.closed:
            raise ConnectionError("closed")
        self.server.queries.append((query, args))
        if "pg_try_advisory_lock" in query:
            if self.server.try_gate is not None:
                await self.server.try_gate.wait()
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


async def test_termination_cancels_loop_before_next_ping():
    server = FakeServer()
    started, cancelled = asyncio.Event(), asyncio.Event()

    async def loop():
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise

    task = asyncio.create_task(run_singleton("t-term", loop, lease=_lease(server), retry=10, ping=10))
    try:
        await asyncio.wait_for(started.wait(), 1)
        server.current.terminate()
        await asyncio.wait_for(cancelled.wait(), 0.5)  # not after the 10 s ping
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def test_stale_generation_not_alive_while_connect_blocks():
    server = FakeServer()
    lease = _lease(server)
    gen = await lease.try_acquire("t-stale")
    await lease.close()                        # another loop dropped the connection
    server.hang = asyncio.Event()
    pending = asyncio.create_task(lease.try_acquire("other"))  # holds the lock in connect
    await asyncio.sleep(0)
    try:
        assert await asyncio.wait_for(lease.alive(gen), 0.2) is False
    finally:
        server.hang.set()
        await pending


async def test_connect_has_timeout(monkeypatch):
    monkeypatch.setattr(singleton, "PING_TIMEOUT", 0.05)
    server = FakeServer()
    server.hang = asyncio.Event()              # database host blackholed
    assert await asyncio.wait_for(_lease(server).try_acquire("t-hang"), 1) is None


async def test_hold_waits_until_free():
    server = FakeServer(grant=[False, False, True])
    async with hold("t-hold-wait", timeout=1, lease=_lease(server), poll=0.01):
        assert sum("pg_try_advisory_lock" in q for q, _ in server.queries) == 3


async def test_hold_timeout_raises():
    server = FakeServer(grant=False)
    with pytest.raises(TimeoutError):
        async with hold("t-hold-to", timeout=0.05, lease=_lease(server), poll=0.01):
            pytest.fail("entered without the lock")
    assert not _unlocks(server, "t-hold-to")


async def test_hold_releases_on_exit():
    server = FakeServer()
    with pytest.raises(RuntimeError):
        async with hold("t-hold-rel", timeout=1, lease=_lease(server)):
            assert not _unlocks(server, "t-hold-rel")
            raise RuntimeError("boom")
    assert len(_unlocks(server, "t-hold-rel")) == 1


async def test_lease_connect_sets_keepalives():
    server = FakeServer()
    await _lease(server).try_acquire("t-ka")
    assert server.connect_kwargs == [{"server_settings": {
        "tcp_keepalives_idle": "15", "tcp_keepalives_interval": "5", "tcp_keepalives_count": "3"}}]


async def test_hold_cancelled_mid_acquire_does_not_leak_the_lock():
    server = FakeServer()
    server.try_gate = asyncio.Event()
    lease = _lease(server)

    async def run():
        async with hold("t-hold-leak", timeout=None, lease=lease):
            pytest.fail("entered after cancel")

    task = asyncio.create_task(run())
    for _ in range(5):
        await asyncio.sleep(0)  # the lock query is now pending
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    server.try_gate.set()  # Postgres had granted it all along
    for _ in range(10):
        await asyncio.sleep(0.01)
    assert len(_unlocks(server, "t-hold-leak")) == 1


@pytest.mark.asyncio
async def test_lease_connects_to_database_hosts_primary(monkeypatch):
    from worker import config
    monkeypatch.setattr(config, "DATABASE_URL", "postgresql+asyncpg://soc:pw@db:5432/soc_platform")
    monkeypatch.setattr(config, "DATABASE_HOSTS", "127.0.0.1:5433,127.0.0.2")
    server = FakeServer()
    seen = []
    orig = server.connect

    async def spy(dsn, **kw):
        seen.append(dsn)
        return await orig(dsn, **kw)

    await LeaseConnection(connect=spy).try_acquire("x")
    kw = server.connect_kwargs[0]
    assert kw["host"] == ["127.0.0.1", "127.0.0.2"]
    assert kw["port"] == [5433, 5432]
    assert kw["target_session_attrs"] == "read-write"
    assert kw["server_settings"] == singleton.KEEPALIVES
    assert "db" not in seen[0] and seen[0].startswith("postgresql://soc:pw@")


@pytest.mark.asyncio
async def test_lease_dsn_unchanged_without_database_hosts(monkeypatch):
    from worker import config
    monkeypatch.setattr(config, "DATABASE_URL", "postgresql+asyncpg://soc:pw@db:5432/soc_platform")
    monkeypatch.setattr(config, "DATABASE_HOSTS", "")
    server = FakeServer()
    seen = []
    orig = server.connect

    async def spy(dsn, **kw):
        seen.append(dsn)
        return await orig(dsn, **kw)

    await LeaseConnection(connect=spy).try_acquire("x")
    assert seen == ["postgresql://soc:pw@db:5432/soc_platform"]
    assert server.connect_kwargs[0] == {"server_settings": singleton.KEEPALIVES}
