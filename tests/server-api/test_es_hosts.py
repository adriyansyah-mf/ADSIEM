import httpx

from app.core import es_client
from app.core.es_hosts import HostPool, RotatingClient, request


def _pool(handlers):
    def factory(base):
        return httpx.AsyncClient(transport=httpx.MockTransport(handlers[base]), base_url=base)
    return HostPool(list(handlers), clock=lambda: 0.0, client_factory=factory)


def _down(r):
    raise httpx.ConnectError("refused")


async def test_request_moves_to_next_host_when_one_is_down():
    pool = _pool({"http://a": _down, "http://b": lambda r: httpx.Response(200)})
    assert (await request(pool, "GET", "/x")).status_code == 200


def test_get_client_plain_without_hosts(monkeypatch):
    monkeypatch.setattr(es_client, "_client", None)
    monkeypatch.setattr(es_client.settings, "ELASTICSEARCH_HOSTS", "")
    assert isinstance(es_client._get_client(), httpx.AsyncClient)


def test_get_client_rotates_with_hosts(monkeypatch):
    monkeypatch.setattr(es_client, "_client", None)
    monkeypatch.setattr(es_client.settings, "ELASTICSEARCH_HOSTS", "http://es1:9200,http://es2:9200")
    c = es_client._get_client()
    assert isinstance(c, RotatingClient) and c.pool.urls == ["http://es1:9200", "http://es2:9200"]
