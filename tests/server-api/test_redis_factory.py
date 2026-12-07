"""server-api's own Redis factory: plain URL without Sentinel, master_for with it."""
import pytest

from app.core import redis_factory

OPTS = dict(decode_responses=True)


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
    assert s.masters == [("primary", OPTS)]


@pytest.mark.asyncio
async def test_get_client_is_a_singleton(monkeypatch):
    monkeypatch.setattr(redis_factory, "_client", None)
    monkeypatch.setattr(redis_factory.settings, "REDIS_SENTINELS", "")
    a = await redis_factory.get_client()
    b = await redis_factory.get_client()
    assert a is b
    assert a.connection_pool.connection_kwargs["decode_responses"] is True
    monkeypatch.setattr(redis_factory, "_client", None)


def test_call_sites_share_the_factory():
    import pathlib
    root = pathlib.Path(redis_factory.__file__).parents[1]
    offenders = [str(p) for p in root.rglob("*.py")
                 if "from_url(" in p.read_text(encoding="utf-8") and p.name != "redis_factory.py"]
    assert offenders == []


def test_sentinel_discovery_has_a_connect_timeout(monkeypatch):
    monkeypatch.setattr(redis_factory, "Sentinel", FakeSentinel)
    FakeSentinel.instances.clear()
    redis_factory.make_client("redis://x/0", "s1", "primary", **OPTS)
    assert FakeSentinel.instances[0].kwargs["sentinel_kwargs"]["socket_connect_timeout"] == 5.0
