"""One archive writer per chain, across worker replicas.

Every replica runs maintenance and the disk guard against the same archive
directory, so an in-process lock is not enough: two writers would read the same
chain head and both write the next seq. `archive_lock(root, chain)` takes a
per-chain asyncio.Lock (so tasks of one process queue up without threads), then
an exclusive lock on `<root>/.lock-<chain>`: flock on POSIX, msvcrt.locking on
Windows. The file lock is tried without blocking and polled from a thread, so
the event loop never blocks and a timed-out or cancelled waiter leaves no lock
behind. flock needs a filesystem that honours it: local disks do, NFS may not.

When several chains are needed, take them in CHAIN_ORDER (alerts, then logs)."""
from __future__ import annotations

import asyncio
import os
import threading
import weakref
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

CHAIN_ORDER = ("alerts", "logs")
POLL_SECONDS = 0.05

try:
    import fcntl

    def _try_lock(fd: int) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False

    def _unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)
except ImportError:  # Windows: the local test runs
    import msvcrt

    def _try_lock(fd: int) -> bool:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False

    def _unlock(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)


class LockTimeout(TimeoutError):
    pass


# asyncio locks belong to one loop; key them by loop so tests with several loops work
_LOCAL: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict]" = weakref.WeakKeyDictionary()


def _key(root: Path, chain: str) -> tuple[str, str]:
    return os.path.normcase(os.path.abspath(root)), chain


def _local(root: Path, chain: str) -> asyncio.Lock:
    locks = _LOCAL.setdefault(asyncio.get_running_loop(), {})
    return locks.setdefault(_key(root, chain), asyncio.Lock())


def locked(root: Path, chain: str) -> bool:
    """Whether a task of this process holds the chain's lock."""
    return _local(root, chain).locked()


def _wait_file(fd: int, stop: threading.Event) -> bool:
    while not stop.is_set():
        if _try_lock(fd):
            return True
        stop.wait(POLL_SECONDS)
    return False


def _release_file(fd: int) -> None:
    try:
        _unlock(fd)
    finally:
        os.close(fd)


async def _acquire_file(path: Path) -> int:
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    stop = threading.Event()
    fut = asyncio.ensure_future(asyncio.to_thread(_wait_file, fd, stop))
    try:
        if await asyncio.shield(fut):
            return fd
        raise RuntimeError("file lock wait stopped")  # not reached: only we set stop
    except BaseException:
        stop.set()  # cancelled or timed out: the thread gives up; release if it got there first

        def done(f: asyncio.Future) -> None:
            if not f.cancelled() and f.exception() is None and f.result():
                _release_file(fd)
            else:
                os.close(fd)
        fut.add_done_callback(done)
        raise


@asynccontextmanager
async def archive_lock(root: Path, chain: str, *, timeout: float | None = None) -> AsyncIterator[None]:
    """Hold the chain's lock in this process and on disk. With `timeout`, raise
    LockTimeout when it cannot be had in time."""
    local = _local(root, chain)
    held: dict = {}

    async def acquire() -> None:
        await local.acquire()
        try:
            held["fd"] = await _acquire_file(Path(root) / f".lock-{chain}")
        except BaseException:
            local.release()
            raise

    try:
        if timeout is None:
            await acquire()
        else:
            await asyncio.wait_for(acquire(), timeout)
    except asyncio.TimeoutError:
        if "fd" in held:  # acquired just as the timeout hit
            _release_file(held["fd"])
            local.release()
        raise LockTimeout(f"archive lock {chain} not acquired in {timeout}s") from None
    try:
        yield
    finally:
        try:
            _release_file(held["fd"])
        finally:
            local.release()
