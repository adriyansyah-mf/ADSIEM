"""URLhaus TI lookups must send the abuse.ch Auth-Key header, or abuse.ch answers 401."""
import httpx
import pytest

from worker.ti.config import TIConfig
from worker.ti.providers import urlhaus


def _settings(monkeypatch, values):
    async def get_setting(key, default=""):
        return values.get(key, default)

    monkeypatch.setattr(urlhaus, "get_setting", get_setting)


def _client(monkeypatch, seen, status=200):
    real = httpx.AsyncClient

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(status, json={"query_status": "ok"})

    monkeypatch.setattr(urlhaus.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handler), **kw))


async def test_lookup_sends_abusech_key(monkeypatch):
    _settings(monkeypatch, {"abusech_auth_key": "dedicated-key", "malwarebazaar_api_key": "mb-key"})
    seen = []
    _client(monkeypatch, seen)
    out = await urlhaus.URLhausProvider(TIConfig()).lookup_ip("203.0.113.9")
    assert out == {"query_status": "ok"}
    assert seen[0].headers["Auth-Key"] == "dedicated-key"


async def test_lookup_falls_back_to_malwarebazaar_key(monkeypatch):
    _settings(monkeypatch, {"abusech_auth_key": "", "malwarebazaar_api_key": "mb-key"})
    seen = []
    _client(monkeypatch, seen)
    await urlhaus.URLhausProvider(TIConfig()).lookup_url("http://evil.example/a.exe")
    assert seen[0].headers["Auth-Key"] == "mb-key"


async def test_no_key_sends_no_header(monkeypatch):
    _settings(monkeypatch, {})
    seen = []
    _client(monkeypatch, seen, status=401)
    out = await urlhaus.URLhausProvider(TIConfig()).lookup_domain("evil.example")
    assert out == {"skipped": True, "reason": "unauthorized"}
    assert "Auth-Key" not in seen[0].headers
