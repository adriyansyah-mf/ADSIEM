import httpx
import pytest

from worker import es_client
from worker.es_hosts import HostPool, RotatingClient, request


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def _pool(handlers: dict, clock=None, cooldown=30.0):
    def factory(base):
        return httpx.AsyncClient(transport=httpx.MockTransport(handlers[base]), base_url=base)
    return HostPool(list(handlers), cooldown=cooldown, clock=clock or Clock(), client_factory=factory)


def _down(request_):
    raise httpx.ConnectError("refused")


async def test_request_moves_to_next_host_when_one_is_down():
    pool = _pool({"http://a": _down, "http://b": lambda r: httpx.Response(200)})
    resp = await request(pool, "GET", "/x")
    assert resp.status_code == 200
    assert pool.order()[-1] == "http://a"


async def test_down_host_is_skipped_until_cooldown_passes():
    clock = Clock()
    calls = []

    def a(r):
        calls.append("a")
        raise httpx.ConnectError("refused")

    pool = _pool({"http://a": a, "http://b": lambda r: httpx.Response(200)}, clock=clock)
    await request(pool, "GET", "/x")
    assert calls == ["a"]
    clock.t = 10
    for _ in range(3):
        await request(pool, "GET", "/x")
    assert calls == ["a"]
    clock.t = 31
    for _ in range(2):
        await request(pool, "GET", "/x")
    assert calls == ["a", "a"]


async def test_all_hosts_down_raises_last_error():
    pool = _pool({"http://a": _down, "http://b": _down})
    with pytest.raises(httpx.ConnectError):
        await request(pool, "GET", "/x")


async def test_4xx_is_returned_not_retried():
    b_calls = []
    pool = _pool({"http://a": lambda r: httpx.Response(404),
                  "http://b": lambda r: b_calls.append(1) or httpx.Response(200)})
    resp = await request(pool, "GET", "/x")
    assert resp.status_code == 404
    assert b_calls == []
    assert pool._down_until == {}


async def test_503_marks_down_and_moves_on():
    pool = _pool({"http://a": lambda r: httpx.Response(503), "http://b": lambda r: httpx.Response(200)})
    assert (await request(pool, "GET", "/x")).status_code == 200
    assert "http://a" in pool._down_until


async def test_healthy_hosts_rotate_round_robin():
    pool = _pool({"http://a": lambda r: httpx.Response(200), "http://b": lambda r: httpx.Response(200)})
    firsts = [pool.order()[0] for _ in range(4)]
    assert firsts == ["http://a", "http://b", "http://a", "http://b"]


async def test_rotating_client_has_client_verbs():
    pool = _pool({"http://a": lambda r: httpx.Response(200, json={"m": r.method})})
    c = RotatingClient(pool)
    assert (await c.head("/x")).status_code == 200
    assert (await c.put("/x", json={})).json() == {"m": "PUT"}


def test_get_client_is_plain_without_hosts(monkeypatch):
    monkeypatch.setattr(es_client, "_client", None)
    monkeypatch.setattr(es_client, "ELASTICSEARCH_HOSTS", "")
    assert isinstance(es_client._get_client(), httpx.AsyncClient)


def test_get_client_rotates_with_hosts(monkeypatch):
    monkeypatch.setattr(es_client, "_client", None)
    monkeypatch.setattr(es_client, "ELASTICSEARCH_HOSTS", "http://es1:9200, http://es2:9200")
    c = es_client._get_client()
    assert isinstance(c, RotatingClient)
    assert c.pool.urls == ["http://es1:9200", "http://es2:9200"]
