"""Heartbeat and restart request: a replica restarts only for a request made after it started."""
import json

from worker import control


class FakeRedis:
    def __init__(self, now=1000.0):
        self.now, self.store, self.ttl = now, {}, {}

    async def time(self):
        return int(self.now), int((self.now % 1) * 1_000_000)

    async def set(self, key, value, ex=None):
        self.store[key], self.ttl[key] = value, ex

    async def get(self, key):
        return self.store.get(key)


async def test_heartbeat_lists_the_replica_with_a_ttl():
    r = FakeRedis(1000.0)
    assert await control.tick(r, "w1", started_at=900.0) is False
    beat = json.loads(r.store[control.HEARTBEAT_PREFIX + "w1"])
    assert beat["hostname"] == "w1" and beat["started_at"] == 900.0 and beat["seen_at"] == 1000.0
    assert r.ttl[control.HEARTBEAT_PREFIX + "w1"] == control.TTL


async def test_request_after_start_restarts():
    r = FakeRedis(1000.0)
    r.store[control.RESTART_KEY] = "950.5"
    assert await control.tick(r, "w1", started_at=900.0) is True


async def test_request_before_start_is_ignored():
    r = FakeRedis(1000.0)
    r.store[control.RESTART_KEY] = "950.5"
    assert await control.tick(r, "w1", started_at=960.0) is False


async def test_broken_request_value_is_ignored():
    r = FakeRedis(1000.0)
    r.store[control.RESTART_KEY] = "soon"
    assert await control.tick(r, "w1", started_at=900.0) is False
