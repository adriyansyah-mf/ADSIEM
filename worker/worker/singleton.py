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
from typing import Awaitable, Callable

import asyncpg
import structlog
from prometheus_client import Gauge

log = structlog.get_logger()

held_gauge = Gauge("siem_worker_singleton_held", "1 while this process holds the loop's lease", ["loop"])

PING_TIMEOUT = 5.0


def lease_key(name: str) -> int:
    digest = hashlib.sha256(b"adsiem:singleton:" + name.encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def _dsn() -> str:
    from worker.config import DATABASE_URL
    return DATABASE_URL.replace("postgresql+asyncpg://", "postgresql://", 1)


class LeaseConnection:
    def __init__(self, dsn: str | None = None, connect=asyncpg.connect):
        self._dsn = dsn
        self._connect = connect
        self._conn = None
        self._lock = asyncio.Lock()
        self.generation = 0

    async def _drop(self) -> None:
        """Forget the connection; every lease taken on it is gone."""
        conn, self._conn = self._conn, None
        self.generation += 1
        if conn is not None:
            try:
                await conn.close()
            except Exception:  # noqa: BLE001 — it is already broken
                pass

    async def _ensure(self):
        if self._conn is None or self._conn.is_closed():
            if self._conn is not None:
                await self._drop()
            self._conn = await self._connect(self._dsn or _dsn())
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
        try:
            while True:
                done, _ = await asyncio.wait({task}, timeout=ping)
                if done:
                    break
                if not await lease.alive(gen):
                    break
            if task.done():
                await lease.release(name, gen)
                held_gauge.labels(loop=name).set(0)
                task.result()  # re-raises the loop's exception
                return
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            except Exception as exc:  # noqa: BLE001 — it is being stopped anyway
                log.warning("singleton_loop_error_on_stop", loop=name, error=str(exc))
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
