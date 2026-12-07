"""One Redis client factory: plain URL without Sentinel, master_for with it."""
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

from worker import redis_factory  # noqa: E402

OPTS = dict(decode_responses=True, socket_timeout=30.0, socket_connect_timeout=5.0,
            health_check_interval=30)


class FakeSentinel:
    instances = []

    def __init__(self, hosts, **kwargs):
        self.hosts, self.kwargs, self.masters = hosts, kwargs, []
        FakeSentinel.instances.append(self)

    def master_for(self, name, **kwargs):
        self.masters.append((name, kwargs))
        return "master-client"


def test_no_sentinels_uses_url(monkeypatch):
    calls = []
    monkeypatch.setattr(redis_factory.aioredis, "from_url", lambda url, **o: calls.append((url, o)) or "url-client")
    monkeypatch.setattr(redis_factory, "Sentinel", FakeSentinel)
    FakeSentinel.instances.clear()
    assert redis_factory.make_client("redis://x:6379/0", "", "mymaster", **OPTS) == "url-client"
    assert calls == [("redis://x:6379/0", OPTS)]
    assert FakeSentinel.instances == []


def test_sentinels_use_master_for(monkeypatch):
    monkeypatch.setattr(redis_factory.aioredis, "from_url", lambda *a, **k: pytest.fail("from_url used"))
    monkeypatch.setattr(redis_factory, "Sentinel", FakeSentinel)
    FakeSentinel.instances.clear()
    client = redis_factory.make_client("redis://x/0", "s1,s2:26400", "primary", **OPTS)
    assert client == "master-client"
    (s,) = FakeSentinel.instances
    assert s.hosts == [("s1", 26379), ("s2", 26400)]
    assert s.kwargs["sentinel_kwargs"]["socket_timeout"] == 30.0
    assert s.masters == [("primary", OPTS)]


async def test_get_client_is_a_singleton(monkeypatch):
    monkeypatch.setattr(redis_factory, "_client", None)
    monkeypatch.setattr(redis_factory.config, "REDIS_SENTINELS", "")
    a = await redis_factory.get_client()
    b = await redis_factory.get_client()
    assert a is b
    kwargs = a.connection_pool.connection_kwargs
    assert kwargs["decode_responses"] is True and kwargs["socket_timeout"] == 30.0
    monkeypatch.setattr(redis_factory, "_client", None)
