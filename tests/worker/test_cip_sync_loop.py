"""cip_sync_loop's handling of the admin's content-apply request (siem:cip_content:apply):
re-armed when the lock is busy or the apply raises, left alone after a successful apply.
No database: redis, the session factory and the steps are fakes."""
import asyncio

import pytest

from worker import cip_sync


class FakeRedis:
    def __init__(self, keys):
        self.keys, self.sets = set(keys), []

    async def getdel(self, key):
        if key in self.keys:
            self.keys.discard(key)
            return b"1"
        return None

    async def set(self, key, value, ex=None):
        self.sets.append((key, value, ex))


class Session:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


async def run_one_pass(monkeypatch, redis, apply):
    import sys
    import types
    monkeypatch.setitem(sys.modules, "worker.database", types.SimpleNamespace(AsyncSessionLocal=Session))

    async def get_redis():
        return redis

    async def due(db, flag):
        return False

    async def sleep(seconds):
        raise asyncio.CancelledError

    monkeypatch.setattr(cip_sync, "get_redis", get_redis)
    monkeypatch.setattr(cip_sync, "_due", due)
    monkeypatch.setattr(cip_sync, "apply_content_now", apply)
    monkeypatch.setattr(cip_sync.asyncio, "sleep", sleep)
    with pytest.raises(asyncio.CancelledError):
        await cip_sync.cip_sync_loop()


async def test_busy_lock_puts_the_request_back(monkeypatch):
    redis = FakeRedis({cip_sync.CONTENT_APPLY_KEY})

    async def apply(db):
        return False
    await run_one_pass(monkeypatch, redis, apply)
    assert redis.sets == [(cip_sync.CONTENT_APPLY_KEY, "1", 600)]


async def test_successful_apply_does_not_re_arm(monkeypatch):
    redis = FakeRedis({cip_sync.CONTENT_APPLY_KEY})
    calls = []

    async def apply(db):
        calls.append(1)
        return True
    await run_one_pass(monkeypatch, redis, apply)
    assert calls == [1] and redis.sets == []


async def test_no_request_means_no_apply(monkeypatch):
    redis = FakeRedis(set())
    calls = []

    async def apply(db):
        calls.append(1)
        return True
    await run_one_pass(monkeypatch, redis, apply)
    assert calls == [] and redis.sets == []


async def test_an_apply_that_raises_puts_the_request_back(monkeypatch):
    redis = FakeRedis({cip_sync.CONTENT_APPLY_KEY})

    async def apply(db):
        raise RuntimeError("boom")
    await run_one_pass(monkeypatch, redis, apply)  # the loop logs the error and goes on
    assert redis.sets == [(cip_sync.CONTENT_APPLY_KEY, "1", 600)]
