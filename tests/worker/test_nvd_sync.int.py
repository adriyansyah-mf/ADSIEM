"""NVD mirror: page parser, paging with retry and pacing, resume after an
interrupted sync, and (with TEST_DATABASE_URL) the match rows of a CVE being
replaced as a whole."""
import json
import os
import uuid

import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from worker import nvd_sync


def _cve(cve_id, score=9.8, status="Analyzed", matches=None):
    return {"cve": {
        "id": cve_id, "vulnStatus": status,
        "published": "2024-01-02T10:00:00.000", "lastModified": "2024-02-03T11:00:00.000",
        "descriptions": [{"lang": "es", "value": "Hola."},
                         {"lang": "en", "value": "Buffer overflow in Foo. Allows remote code execution."}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]},
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": matches if matches is not None else [
            {"vulnerable": True, "criteria": "cpe:2.3:a:acme:foo:*:*:*:*:*:*:*:*",
             "versionStartIncluding": "1.0", "versionEndExcluding": "1.4.2"},
            {"vulnerable": False, "criteria": "cpe:2.3:o:acme:os:2.0:sp1:*:*:*:*:*:*"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:acme:bar:2.1:beta:*:*:*:*:*:*"},
        ]}]}],
    }}


def _page(items, start=0, total=None, per_page=2000):
    return {"resultsPerPage": per_page, "startIndex": start,
            "totalResults": total if total is not None else len(items), "vulnerabilities": items}


def test_parse_page_keeps_vulnerable_matches_only():
    parsed = nvd_sync.parse_page(_page([_cve("CVE-2024-0001")]))
    assert len(parsed) == 1
    row, matches = parsed[0]
    assert row["cve_id"] == "CVE-2024-0001"
    assert row["cvss"] == 9.8 and row["severity"] == "critical"
    assert row["title"] == "Buffer overflow in Foo."
    assert len(matches) == 2
    foo = matches[0]
    assert (foo["vendor"], foo["product"], foo["version"], foo["update"]) == ("acme", "foo", "*", "*")
    assert foo["version_start_incl"] == "1.0" and foo["version_end_excl"] == "1.4.2"
    assert foo["version_start_excl"] is None and foo["version_end_incl"] is None
    bar = matches[1]
    assert (bar["product"], bar["version"], bar["update"]) == ("bar", "2.1", "beta")


def test_parse_page_cvss_fallbacks_and_skips():
    v30 = _cve("CVE-2024-0002")
    v30["cve"]["metrics"] = {"cvssMetricV30": [{"cvssData": {"baseScore": 7.5}}]}
    v40 = _cve("CVE-2024-0003")
    v40["cve"]["metrics"] = {"cvssMetricV40": [{"cvssData": {"baseScore": 5.0}}]}
    none = _cve("CVE-2024-0004")
    none["cve"]["metrics"] = {}
    noid = _cve("CVE-2024-0005")
    del noid["cve"]["id"]
    rejected = _cve("CVE-2024-0006", status="Rejected")
    payload = _page([v30, v40, none, noid, rejected])
    parsed = nvd_sync.parse_page(payload)
    by_id = {r["cve_id"]: r for r, _ in parsed}
    assert set(by_id) == {"CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0004"}
    assert (by_id["CVE-2024-0002"]["cvss"], by_id["CVE-2024-0002"]["severity"]) == (7.5, "high")
    assert (by_id["CVE-2024-0003"]["cvss"], by_id["CVE-2024-0003"]["severity"]) == (5.0, "medium")
    assert by_id["CVE-2024-0004"]["cvss"] is None and by_id["CVE-2024-0004"]["severity"] is None
    assert nvd_sync.rejected_ids(payload) == ["CVE-2024-0006"]


# ─── sync_nvd with a fake NVD, Redis and store ───

class FakeRedis:
    def __init__(self):
        self.kv = {}

    async def get(self, k):
        return self.kv.get(k)

    async def set(self, k, v, ex=None):
        self.kv[k] = v

    async def delete(self, *ks):
        for k in ks:
            self.kv.pop(k, None)


class FakeResponse:
    def __init__(self, status, data=None):
        self.status_code, self._data = status, data or {}

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("x", request=httpx.Request("GET", "http://x"),
                                        response=httpx.Response(self.status_code))


class FakeNvd:
    """Scripted responses in order; records every request."""
    def __init__(self, script):
        self.script, self.calls = list(script), []

    async def get(self, url, params=None, headers=None):
        self.calls.append((url, dict(params or {}), dict(headers or {})))
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


SETTINGS: dict = {}


@pytest.fixture
def env(monkeypatch):
    sleeps, stored, deleted = [], {}, []

    async def fake_sleep(s):
        sleeps.append(s)

    async def fake_store(db_factory, parsed, rejected):
        for row, matches in parsed:
            stored[row["cve_id"]] = (row, matches)
        deleted.extend(rejected)

    async def fake_setting(key, default=""):
        return SETTINGS.get(key, default)

    monkeypatch.setattr(nvd_sync.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(nvd_sync, "_store", fake_store)
    monkeypatch.setattr(nvd_sync, "get_setting", fake_setting)
    SETTINGS.clear()
    return sleeps, stored, deleted


def _three_pages():
    return [FakeResponse(200, _page([_cve("CVE-2024-0001"), _cve("CVE-2024-0002")], 0, 5, 2)),
            FakeResponse(429),
            FakeResponse(200, _page([_cve("CVE-2024-0003"), _cve("CVE-2024-0004")], 2, 5, 2)),
            FakeResponse(200, _page([_cve("CVE-2024-0005")], 4, 5, 2))]


async def test_sync_pages_retries_and_paces(env):
    sleeps, stored, _ = env
    client = FakeNvd(_three_pages())
    redis = FakeRedis()
    out = await nvd_sync.sync_nvd(redis, client=client)
    assert out["status"] == "ok" and out["pages"] == 3 and out["cves"] == 5
    assert out["last_modified"]
    assert len(stored) == 5
    assert len(client.calls) == 4
    assert all(c[0] == "https://services.nvd.nist.gov/rest/json/cves/2.0" for c in client.calls)
    assert client.calls[0][1]["resultsPerPage"] == 2000
    assert [c[1]["startIndex"] for c in client.calls] == [0, 2, 2, 4]
    assert "apiKey" not in client.calls[0][2]
    assert 5 in sleeps          # first retry backoff after the 429
    assert sleeps.count(6) >= 2  # 6 s between requests without a key
    assert "siem:nvd:progress" not in redis.kv  # finished
    assert redis.kv["siem:nvd:state"] == out["last_modified"]


async def test_sync_with_api_key_paces_faster_and_sends_header(env):
    sleeps, _, _ = env
    SETTINGS["nvd_api_key"] = "k-123"
    client = FakeNvd([FakeResponse(200, _page([_cve("CVE-2024-0001")], 0, 2, 1)),
                      FakeResponse(200, _page([_cve("CVE-2024-0002")], 1, 2, 1))])
    await nvd_sync.sync_nvd(FakeRedis(), client=client)
    assert client.calls[0][2]["apiKey"] == "k-123"
    assert 0.6 in sleeps and 6 not in sleeps


async def test_retry_delays_then_gives_up(env):
    sleeps, _, _ = env
    client = FakeNvd([FakeResponse(503)] * 4)
    with pytest.raises(Exception):
        await nvd_sync.sync_nvd(FakeRedis(), client=client)
    assert [s for s in sleeps if s in (5, 20, 60)] == [5, 20, 60]
    assert len(client.calls) == 4


async def test_transport_error_is_retried(env):
    sleeps, stored, _ = env
    client = FakeNvd([httpx.ConnectError("boom"), FakeResponse(200, _page([_cve("CVE-2024-0001")]))])
    out = await nvd_sync.sync_nvd(FakeRedis(), client=client)
    assert out["cves"] == 1 and 5 in sleeps


async def test_interrupted_sync_resumes_from_saved_index(env):
    _, stored, _ = env
    redis = FakeRedis()
    first = FakeNvd([FakeResponse(200, _page([_cve("CVE-2024-0001"), _cve("CVE-2024-0002")], 0, 5, 2))]
                    + [FakeResponse(500)] * 4)
    with pytest.raises(Exception):
        await nvd_sync.sync_nvd(redis, client=first)
    assert json.loads(redis.kv["siem:nvd:progress"])["start"] == 2
    assert "siem:nvd:state" not in redis.kv  # not finished: no new watermark
    second = FakeNvd([FakeResponse(200, _page([_cve("CVE-2024-0003"), _cve("CVE-2024-0004")], 2, 5, 2)),
                      FakeResponse(200, _page([_cve("CVE-2024-0005")], 4, 5, 2))])
    out = await nvd_sync.sync_nvd(redis, client=second)
    assert [c[1]["startIndex"] for c in second.calls] == [2, 4]
    assert out["status"] == "ok"
    assert sorted(stored) == [f"CVE-2024-000{i}" for i in range(1, 6)]
    assert "siem:nvd:progress" not in redis.kv


async def test_incremental_window_uses_last_state(env):
    redis = FakeRedis()
    from datetime import datetime, timedelta, timezone
    redis.kv["siem:nvd:state"] = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
    client = FakeNvd([FakeResponse(200, _page([]))])
    await nvd_sync.sync_nvd(redis, client=client)
    params = client.calls[0][1]
    assert "lastModStartDate" in params and "lastModEndDate" in params
    # older than 120 days: a full sync
    redis.kv["siem:nvd:state"] = (datetime.now(timezone.utc) - timedelta(days=200)).isoformat()
    client = FakeNvd([FakeResponse(200, _page([]))])
    await nvd_sync.sync_nvd(redis, client=client)
    assert "lastModStartDate" not in client.calls[0][1]


# ─── Postgres: matches replaced as a whole, rejected CVEs deleted ───

@pytest.fixture
async def sessions():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("needs disposable PostgreSQL TEST_DATABASE_URL")
    from app.core.database import Base
    from app.models import models as api

    schema = "nvd_test_" + uuid.uuid4().hex
    admin = create_async_engine(url)
    async with admin.begin() as c:
        await c.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(url, connect_args={"server_settings": {"search_path": f"{schema},public"}},
                                 execution_options={"schema_translate_map": {None: schema}})
    async with engine.begin() as c:
        await c.run_sync(lambda conn: Base.metadata.create_all(
            conn, tables=[api.NvdCve.__table__, api.NvdCpeMatch.__table__]))
    try:
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()
        async with admin.begin() as c:
            await c.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


async def test_store_replaces_matches_and_deletes_rejected(sessions):
    from worker.models import NvdCpeMatch, NvdCve
    await nvd_sync._store(sessions, nvd_sync.parse_page(_page([_cve("CVE-2024-0001"), _cve("CVE-2024-0009")])), [])
    changed = _cve("CVE-2024-0001", score=5.0, matches=[
        {"vulnerable": True, "criteria": "cpe:2.3:a:acme:foo:3.0:*:*:*:*:*:*:*"}])
    await nvd_sync._store(sessions, nvd_sync.parse_page(_page([changed])), ["CVE-2024-0009"])
    async with sessions() as db:
        cves = (await db.execute(select(NvdCve))).scalars().all()
        assert [(c.cve_id, c.cvss, c.severity) for c in cves] == [("CVE-2024-0001", 5.0, "medium")]
        ms = (await db.execute(select(NvdCpeMatch))).scalars().all()
        assert [(m.cve_id, m.product, m.version) for m in ms] == [("CVE-2024-0001", "foo", "3.0")]


async def test_heartbeat_once_per_stored_page(env):
    """The caller's lock is refreshed after every page, so a long first sync keeps it."""
    _, stored, _ = env
    beats = []

    async def heartbeat():
        beats.append(len(stored))
    out = await nvd_sync.sync_nvd(FakeRedis(), client=FakeNvd(_three_pages()), heartbeat=heartbeat)
    assert out["pages"] == 3
    assert beats == [2, 4, 5]  # after each page is stored
