"""worker/archive/lock.py: one archive writer per chain, across worker replicas.
Two OS processes (spawn, like two containers) write the same chain at once and
must still get seq 1 and 2 and a clean chain."""
import asyncio
import multiprocessing
import os
from datetime import date
from pathlib import Path

import pytest

from worker.archive import chain
from worker.archive.lock import LockTimeout, archive_lock, locked


REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))


@pytest.fixture(autouse=True)
def _repo_first(monkeypatch):
    """Spawned children import this module as tests.worker.test_archive_lock. Other test
    modules put worker/ first on sys.path, and worker/tests would shadow the repo's tests."""
    monkeypatch.syspath_prepend(REPO)


async def _slow(tag, n=5):
    for i in range(n):
        await asyncio.sleep(0.05)  # widen the window between head read and .sum write
        yield [{"t": f"{tag}-{i}", "tag": tag}]


def _writer(root: str, chain_name: str, day_iso: str, tag: str, barrier) -> None:
    async def main():
        barrier.wait(timeout=60)
        async with archive_lock(Path(root), chain_name):
            await chain.write(Path(root), chain_name, date.fromisoformat(day_iso), _slow(tag), lambda r: r["t"])
    asyncio.run(main())


def _race(root, jobs):
    ctx = multiprocessing.get_context("spawn")
    barrier = ctx.Barrier(len(jobs))
    procs = [ctx.Process(target=_writer, args=(str(root), c, d, t, barrier)) for c, d, t in jobs]
    for p in procs:
        p.start()
    for p in procs:
        p.join(120)
    assert [p.exitcode for p in procs] == [0] * len(procs)


def test_two_processes_writing_logs_get_seq_1_and_2(tmp_path):
    _race(tmp_path, [("logs", "2026-11-12", "a"), ("logs", "2026-11-13", "b")])
    s = chain.sums(tmp_path, "logs")
    assert [x.seq for x in s] == [1, 2]
    assert chain.verify(tmp_path, "logs", hashes=True, until=date(2026, 11, 13)).problems == []
    assert all(x.records == 5 for x in s)


def test_two_processes_writing_alerts_same_day_get_two_parts(tmp_path):
    _race(tmp_path, [("alerts", "2026-12-01", "a"), ("alerts", "2026-12-01", "b")])
    s = chain.sums(tmp_path, "alerts")
    assert [x.seq for x in s] == [1, 2] and sorted(x.part for x in s) == [1, 2]
    assert sorted(sorted({r["tag"] for r in chain.read(x)}) for x in s) == [["a"], ["b"]]
    assert all(x.records == 5 for x in s)
    assert chain.verify(tmp_path, "alerts", hashes=True).problems == []


def test_lock_is_per_chain_and_released(tmp_path):
    async def main():
        async with archive_lock(tmp_path, "logs"):
            assert locked(tmp_path, "logs") and not locked(tmp_path, "alerts")
            async with archive_lock(tmp_path, "alerts"):  # another chain never waits
                assert locked(tmp_path, "alerts")
        assert not locked(tmp_path, "logs") and not locked(tmp_path, "alerts")
        async with archive_lock(tmp_path, "logs"):  # free again
            pass
    asyncio.run(main())


def _hold(root: str, ready, release) -> None:
    async def main():
        async with archive_lock(Path(root), "logs"):
            ready.set()
            await asyncio.to_thread(release.wait, 60)
    asyncio.run(main())


def test_timeout_when_another_process_holds_it_and_nothing_leaks(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    ready, release = ctx.Event(), ctx.Event()
    p = ctx.Process(target=_hold, args=(str(tmp_path), ready, release))
    p.start()
    try:
        assert ready.wait(30)

        async def main():
            with pytest.raises(LockTimeout):
                async with archive_lock(tmp_path, "logs", timeout=0.3):
                    pass
            assert not locked(tmp_path, "logs")  # the in-process lock was given back
        asyncio.run(main())
    finally:
        release.set()
        p.join(60)
    assert p.exitcode == 0

    async def again():
        async with archive_lock(tmp_path, "logs", timeout=5):
            return True
    assert asyncio.run(again())  # the timed-out waiter left no file lock behind


class _RemoteStore:
    name = "fake-remote"


def test_s3_archive_lock_uses_lease(monkeypatch):
    from contextlib import asynccontextmanager
    from worker import singleton
    events: list[str] = []

    @asynccontextmanager
    async def fake_hold(name, *, timeout, lease=None, poll=1.0):
        events.append(f"in:{name}")
        try:
            yield
        finally:
            events.append(f"out:{name}")

    monkeypatch.setattr(singleton, "hold", fake_hold)

    async def job(tag):
        async with archive_lock(_RemoteStore(), "logs"):
            events.append(f"start:{tag}")
            await asyncio.sleep(0.02)
            events.append(f"end:{tag}")

    async def main():
        await asyncio.gather(job(1), job(2))
    asyncio.run(main())
    assert events == ["in:archive:logs", "start:1", "end:1", "out:archive:logs",
                      "in:archive:logs", "start:2", "end:2", "out:archive:logs"]
