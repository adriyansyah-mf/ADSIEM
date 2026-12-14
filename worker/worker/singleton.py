"""Cluster-wide leases so a background loop runs in one worker process at a time,
across replicas and hosts (docs/superpowers/specs/2026-12-06-multi-node-design.md).

A lease is a Postgres session advisory lock held on one dedicated connection per
process, opened with asyncpg directly so ~20 held leases do not drain the
SQLAlchemy pool. Postgres drops a session's locks when the session ends, so a
dead process or a cut connection frees its leases for another replica. The other
side of that: the moment this process loses the connection it must stop its
leased loops, because someone else may already hold them. `generation` counts
connections, so a lease taken on an older connection is never seen as alive
again after a reconnect. Not Redis SET NX: a Sentinel failover can lose the key
and let two holders run."""
from __future__ import annotations

import asyncio
import hashlib
from contextlib import asynccontextmanager
from typing import AsyncIterator, Awaitable, Callable

import asyncpg
import structlog
from prometheus_client import Gauge

log = structlog.get_logger()

held_gauge = Gauge("siem_worker_singleton_held", "1 while this process holds the loop's lease", ["loop"])

PING_TIMEOUT = 5.0
# a cut link (no FIN) is noticed by the OS in ~30 s, so a dead holder's session ends
KEEPALIVES = {"tcp_keepalives_idle": "15", "tcp_keepalives_interval": "5", "tcp_keepalives_count": "3"}


def lease_key(name: str) -> int:
    digest = hashlib.sha256(b"adsiem:singleton:" + name.encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def _target() -> tuple[str, dict]:
    """(dsn, extra connect kwargs) for the same primary the SQLAlchemy engine uses:
    with DATABASE_HOSTS set, the host/port lists and target_session_attrs=read-write."""
    from worker.config import DATABASE_HOSTS, DATABASE_URL
    from worker.db_engine import engine_args
    url, extra = engine_args(DATABASE_URL, DATABASE_HOSTS)
    if not isinstance(url, str):
        url = url.render_as_string(hide_password=False)
    return url.replace("postgresql+asyncpg://", "postgresql://", 1), extra.get("connect_args", {})


def _dsn() -> str:
    return _target()[0]


class LeaseConnection:
    def __init__(self, dsn: str | None = None, connect=asyncpg.connect):
        self._dsn = dsn
        self._connect = connect
        self._conn = None
        self._lock = asyncio.Lock()
        self.generation = 0
        self._lost = asyncio.Event()  # set when the current generation's session ends

    def lost_event(self, generation: int) -> asyncio.Event:
        """An event set as soon as the session behind `generation` is gone."""
        if generation != self.generation:
            gone = asyncio.Event()
            gone.set()
            return gone
        return self._lost

    def _on_terminated(self, conn) -> None:
        if conn is self._conn:
            self._lost.set()

    async def _drop(self) -> None:
        """Forget the connection; every lease taken on it is gone."""
        conn, self._conn = self._conn, None
        self._lost.set()
        self.generation += 1
        self._lost = asyncio.Event()
        if conn is not None:
            try:
                await conn.close()
            except Exception:  # noqa: BLE001 — it is already broken
                pass

    async def _ensure(self):
        if self._conn is None or self._conn.is_closed():
            if self._conn is not None:
                await self._drop()
            dsn, extra = (self._dsn, {}) if self._dsn else _target()
            conn = await asyncio.wait_for(
                self._connect(dsn, server_settings=KEEPALIVES, **extra), PING_TIMEOUT)
            conn.add_termination_listener(self._on_terminated)
            self._conn = conn
        return self._conn

    async def try_acquire(self, name: str) -> int | None:
        async with self._lock:
            try:
                conn = await self._ensure()
                got = await conn.fetchval("SELECT pg_try_advisory_lock($1)", lease_key(name),
                                          timeout=PING_TIMEOUT)
            except Exception as exc:  # noqa: BLE001 — database down: the caller retries
                log.warning("singleton_lease_unavailable", loop=name, error=str(exc))
                await self._drop()
                return None
            return self.generation if got else None

    async def alive(self, generation: int) -> bool:
        if generation != self.generation:
            return False  # no need to queue behind a reconnect for a session already gone
        async with self._lock:
            if generation != self.generation or self._conn is None or self._conn.is_closed():
                return False
            try:
                await self._conn.fetchval("SELECT 1", timeout=PING_TIMEOUT)
                return True
            except Exception:  # noqa: BLE001
                await self._drop()
                return False

    async def release(self, name: str, generation: int) -> None:
        async with self._lock:
            if generation != self.generation or self._conn is None:
                return  # that session is gone, and its lock with it
            try:
                await self._conn.fetchval("SELECT pg_advisory_unlock($1)", lease_key(name),
                                          timeout=PING_TIMEOUT)
            except Exception:  # noqa: BLE001
                await self._drop()

    async def close(self) -> None:
        async with self._lock:
            await self._drop()


_default: LeaseConnection | None = None


def default_lease() -> LeaseConnection:
    global _default
    if _default is None:
        _default = LeaseConnection()
    return _default


async def _try_acquire_once(lease: LeaseConnection, name: str) -> int | None:
    """try_acquire that a cancel cannot orphan: if the query was already granted when
    the cancel landed, the lock is released instead of staying on the shared session."""
    fut = asyncio.ensure_future(lease.try_acquire(name))
    try:
        return await asyncio.shield(fut)
    except BaseException:
        def done(f: asyncio.Future) -> None:
            if not f.cancelled() and f.exception() is None and f.result() is not None:
                asyncio.ensure_future(lease.release(name, f.result()))
        fut.add_done_callback(done)
        raise


@asynccontextmanager
async def hold(name: str, *, timeout: float | None, lease: LeaseConnection | None = None,
               poll: float = 1.0) -> AsyncIterator[None]:
    """Hold the lease `name` for the block, polling until it is free. Raises
    TimeoutError when `timeout` passes first (nothing was held then); `timeout=None`
    waits forever. The lock is released on exit, however the block ends. Advisory
    locks are re-entrant within a session and a process shares one, so callers in
    one process must serialise among themselves before calling this.

    Losing the lease inside the block (the session ending) is not detected here. The
    archive relies on its create-if-absent .sum and claim puts, plus the 900 s claim
    rule, so a second writer gets ChainConflict instead of forking the chain."""
    lease = lease or default_lease()
    loop = asyncio.get_running_loop()
    deadline = None if timeout is None else loop.time() + timeout
    while True:
        gen = await _try_acquire_once(lease, name)
        if gen is not None:
            break
        wait = poll
        if deadline is not None:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise TimeoutError(f"lease {name} not acquired in {timeout}s")
            wait = min(poll, remaining)
        await asyncio.sleep(wait)
    try:
        yield
    finally:
        await lease.release(name, gen)


async def run_singleton(name: str, factory: Callable[[], Awaitable[None]], *,
                        lease: LeaseConnection | None = None, retry: float = 15.0,
                        ping: float = 10.0) -> None:
    """Run `factory()` only while this process holds the lease `name`. Returns or
    raises as the loop does (after releasing the lease); a lost lease cancels the
    loop and goes back to waiting."""
    lease = lease or default_lease()
    while True:
        gen = await lease.try_acquire(name)
        if gen is None:
            await asyncio.sleep(retry)
            continue
        log.info("singleton_acquired", loop=name)
        held_gauge.labels(loop=name).set(1)
        task = asyncio.ensure_future(factory())
        # the session ending (or another loop dropping it) stops the loop at once,
        # not at the next ping
        lost = asyncio.ensure_future(lease.lost_event(gen).wait())
        try:
            while True:
                done, _ = await asyncio.wait({task, lost}, timeout=ping,
                                             return_when=asyncio.FIRST_COMPLETED)
                if task in done or lost in done:
                    break
                if not await lease.alive(gen):
                    break
            if task.done():
                await lease.release(name, gen)
                held_gauge.labels(loop=name).set(0)
                task.result()  # re-raises the loop's exception
                return
            task.cancel()
            # asyncio.wait never raises the loop's own CancelledError, so a shutdown
            # cancel arriving here still propagates instead of being swallowed
            await asyncio.wait({task})
            if not task.cancelled() and task.exception() is not None:
                log.warning("singleton_loop_error_on_stop", loop=name, error=str(task.exception()))
            held_gauge.labels(loop=name).set(0)
            log.warning("singleton_lost", loop=name)
        except asyncio.CancelledError:
            task.cancel()
            try:
                await task
            except BaseException:  # noqa: BLE001
                pass
            held_gauge.labels(loop=name).set(0)
            try:
                await lease.release(name, gen)
            except BaseException:  # noqa: BLE001
                pass
            raise
        finally:
            lost.cancel()
