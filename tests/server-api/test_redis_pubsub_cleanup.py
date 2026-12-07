"""A pubsub borrowed from the shared Redis client must always be aclosed, even
when unsubscribe or subscribe fails, or its connection never returns to the pool."""
import asyncio
from types import SimpleNamespace

from app.api.routes import stream
from app import main
from app.core import redis_factory


class FakePubSub:
    def __init__(self, fail_unsubscribe=False, fail_subscribe=False):
        self.fail_unsubscribe, self.fail_subscribe = fail_unsubscribe, fail_subscribe
        self.closed = False

    async def subscribe(self, *a):
        if self.fail_subscribe:
            raise RuntimeError("subscribe down")

    async def unsubscribe(self, *a):
        if self.fail_unsubscribe:
            raise RuntimeError("connection dropped")

    async def get_message(self, **k):
        return None

    async def listen(self):
        raise asyncio.CancelledError
        yield

    async def aclose(self):
        self.closed = True


class FakeRedis:
    def __init__(self, ps):
        self.ps = ps

    def pubsub(self):
        return self.ps


class Request:
    def __init__(self, disconnect_after=1):
        self.n = disconnect_after

    async def is_disconnected(self):
        self.n -= 1
        return self.n < 0


async def run_stream(monkeypatch, ps):
    async def get_client():
        return FakeRedis(ps)
    monkeypatch.setattr(stream, "get_client", get_client)
    monkeypatch.setattr(stream, "decode_token", lambda t: {"type": "access", "sub": "u"})
    user = SimpleNamespace(role=SimpleNamespace(name="superadmin"), group_id=None)
    db = SimpleNamespace(execute=lambda *a, **k: _Res(user))
    resp = await stream.stream_events(Request(), topics="alerts", token="t", db=db)
    frames = []
    try:
        async for f in resp.body_iterator:
            frames.append(f)
    except Exception:
        pass
    return frames


class _Res:
    def __init__(self, u):
        self.u = u

    def __await__(self):
        async def r():
            return self
        return r().__await__()

    def scalar_one_or_none(self):
        return self.u


async def test_stream_closes_pubsub_when_unsubscribe_raises(monkeypatch):
    ps = FakePubSub(fail_unsubscribe=True)
    await run_stream(monkeypatch, ps)
    assert ps.closed


async def test_stream_closes_pubsub_when_subscribe_raises(monkeypatch):
    ps = FakePubSub(fail_subscribe=True)
    await run_stream(monkeypatch, ps)
    assert ps.closed


async def test_ws_listener_closes_pubsub_when_unsubscribe_raises(monkeypatch):
    ps = FakePubSub(fail_unsubscribe=True)

    async def get_client():
        return FakeRedis(ps)
    monkeypatch.setattr(redis_factory, "get_client", get_client)
    await main._ws_redis_listener()
    assert ps.closed
