"""The worker (re)creates the snapshot repository and SLM policy, and degrades
quietly when path.repo isn't configured."""
import json

import httpx
import pytest

from worker import es_snapshots


@pytest.fixture(autouse=True)
def _no_settings_db(monkeypatch):
    async def default(key, default, minimum=0):
        return default
    monkeypatch.setattr(es_snapshots, "int_setting", default)


def _client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://es")


async def test_registers_repository_then_policy():
    calls = []

    def handler(request):
        calls.append((request.method, request.url.path, json.loads(request.content or b"{}")))
        return httpx.Response(200, json={"acknowledged": True})

    async with _client(handler) as c:
        assert await es_snapshots.ensure(c)
    (m1, p1, repo), (m2, p2, policy) = calls
    assert (m1, p1) == ("PUT", f"/_snapshot/{es_snapshots.REPOSITORY}")
    assert repo == {"type": "fs", "settings": {"location": es_snapshots.REPOSITORY_PATH, "compress": True}}
    assert (m2, p2) == ("PUT", f"/_slm/policy/{es_snapshots.POLICY}")
    assert policy["repository"] == es_snapshots.REPOSITORY
    assert set(policy["config"]["indices"]) == {"logs", "alert_iocs"}
    assert policy["retention"]["expire_after"] == f"{es_snapshots.RETAIN_DAYS}d"
    assert policy["retention"]["min_count"] >= 1


async def test_retention_follows_the_setting(monkeypatch):
    async def thirty(key, default, minimum=0):
        return 30 if key == "es_snapshot_retain_days" else default
    monkeypatch.setattr(es_snapshots, "int_setting", thirty)
    sent = []

    def handler(request):
        sent.append(json.loads(request.content or b"{}"))
        return httpx.Response(200, json={"acknowledged": True})

    async with _client(handler) as c:
        assert await es_snapshots.ensure(c)
    assert sent[1]["retention"] == {"expire_after": "30d", "min_count": 3, "max_count": 60}


async def test_missing_path_repo_is_reported_not_raised():
    def handler(request):
        return httpx.Response(500, json={"error": {"type": "repository_exception",
                                                    "reason": "location [...] doesn't match any of the locations "
                                                              "specified by path.repo"}})

    async with _client(handler) as c:
        assert await es_snapshots.ensure(c) is False


async def test_can_be_switched_off(monkeypatch):
    monkeypatch.setenv("ES_SNAPSHOTS", "off")

    def handler(request):
        raise AssertionError("no request expected")

    async with _client(handler) as c:
        assert await es_snapshots.ensure(c) is False


async def test_last_status_reads_the_policy():
    def handler(request):
        return httpx.Response(200, json={es_snapshots.POLICY: {
            "last_success": {"snapshot_name": "adsiem-2026.11.12-a", "time_string": "2026-11-12T01:30:02.123Z"},
        }})

    async with _client(handler) as c:
        assert await es_snapshots.last_status(c) == {"last_success": "2026-11-12T01:30:02.123Z",
                                                      "last_failure": None}


async def test_last_status_converts_epoch_millis():
    # Elasticsearch 8.15 reports `time` only, as epoch milliseconds (seen live)
    def handler(request):
        return httpx.Response(200, json={es_snapshots.POLICY: {
            "last_success": {"snapshot_name": "s", "time": 1794468159083},
            "last_failure": {"snapshot_name": "f", "time": 1794381759083},
        }})

    async with _client(handler) as c:
        st = await es_snapshots.last_status(c)
    assert st["last_success"].startswith("2026-11-12T") and st["last_failure"].startswith("2026-11-11T")


def _recording_client(bodies):
    def handler(request):
        bodies.append((request.method, request.url.path, json.loads(request.content or b"{}")))
        return httpx.Response(200, json={"acknowledged": True})
    return _client(handler)


def _s3(monkeypatch):
    from worker import config
    monkeypatch.setattr(config, "ES_SNAPSHOT_REPO", "s3", raising=False)
    monkeypatch.setattr(config, "ES_SNAPSHOT_BUCKET", "adsiem-snapshots", raising=False)
    monkeypatch.setattr(config, "ES_SNAPSHOT_BASE_PATH", "adsiem", raising=False)


async def test_s3_repository_body_has_no_keys(monkeypatch):
    _s3(monkeypatch)
    calls = []
    async with _recording_client(calls) as c:
        assert await es_snapshots.ensure(c)
    method, path, body = calls[0]
    assert (method, path) == ("PUT", f"/_snapshot/{es_snapshots.REPOSITORY}")
    assert body == {"type": "s3", "settings": {"bucket": "adsiem-snapshots", "base_path": "adsiem", "compress": True}}
    assert "access_key" not in json.dumps(calls) and "secret_key" not in json.dumps(calls)
    assert calls[1][2]["repository"] == es_snapshots.REPOSITORY


async def test_s3_repository_registration_is_idempotent(monkeypatch):
    _s3(monkeypatch)
    calls = []
    async with _recording_client(calls) as c:
        assert await es_snapshots.ensure(c)
        assert await es_snapshots.ensure(c)
    repos = [b for m, p, b in calls if p.startswith("/_snapshot/")]
    assert len(repos) == 2 and repos[0] == repos[1]


async def test_fs_default_is_unchanged():
    from worker import config
    assert config.ES_SNAPSHOT_REPO == "fs"
    assert config.ES_SNAPSHOT_BASE_PATH == "adsiem"
    calls = []
    async with _recording_client(calls) as c:
        assert await es_snapshots.ensure(c)
    assert calls[0][2] == {"type": "fs", "settings": {"location": es_snapshots.REPOSITORY_PATH, "compress": True}}
