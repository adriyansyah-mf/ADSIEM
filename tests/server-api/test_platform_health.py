"""Platform health page: grading of each component and the restart request."""
from types import SimpleNamespace

import pytest
from fastapi import BackgroundTasks, HTTPException

from app.api.routes import platform_health as ph


def test_queue_is_ok_when_small():
    q = ph.grade_queue(10, 500, 3)
    assert q["status"] == "ok" and q["metrics"]["dlq"] == 3


@pytest.mark.parametrize("pending,dlq,word", [(60_000, 0, "behind"), (0, 5_000, "dead-letter")])
def test_queue_warns_on_backlog_or_dlq(pending, dlq, word):
    q = ph.grade_queue(pending, 0, dlq)
    assert q["status"] == "warn" and word in q["detail"]


def test_unreadable_stream_is_an_error():
    assert ph.grade_queue(None, None, None)["status"] == "error"


def test_no_worker_heartbeat_is_an_error():
    assert ph.grade_workers([], 1000.0)["status"] == "error"


def test_workers_list_replicas_with_uptime():
    w = ph.grade_workers([{"hostname": "b", "started_at": 900.0}, {"hostname": "a", "started_at": 990.0}], 1000.0)
    assert w["status"] == "ok" and w["metrics"]["replicas"] == [
        {"hostname": "a", "uptime_seconds": 10}, {"hostname": "b", "uptime_seconds": 100}]


def test_overall_takes_the_worst():
    ok, warn, err = {"status": "ok"}, {"status": "warn"}, {"status": "error"}
    assert ph.overall([ok, ok]) == "ok" and ph.overall([ok, warn]) == "warn" and ph.overall([warn, err, ok]) == "error"


class FakeRedis:
    def __init__(self, last=None):
        self.store = {} if last is None else {ph.RESTART_KEY: str(last)}

    async def time(self):
        return 2000, 500_000

    async def get(self, key):
        return self.store.get(key)

    async def set(self, key, value, ex=None):
        self.store[key] = value

    async def scan_iter(self, match=None, count=None):
        return
        yield


async def _restart(monkeypatch, redis):
    async def get_redis():
        return redis
    monkeypatch.setattr(ph, "get_redis", get_redis)
    return await ph.restart_worker(BackgroundTasks(), SimpleNamespace(id=None))


async def test_restart_records_redis_time(monkeypatch):
    r = FakeRedis()
    out = await _restart(monkeypatch, r)
    assert out["requested_at"] == 2000.5 and float(r.store[ph.RESTART_KEY]) == 2000.5


async def test_second_restart_within_cooldown_is_refused(monkeypatch):
    with pytest.raises(HTTPException) as exc:
        await _restart(monkeypatch, FakeRedis(last=1990.0))
    assert exc.value.status_code == 409


async def test_restart_after_cooldown_is_allowed(monkeypatch):
    r = FakeRedis(last=1900.0)
    await _restart(monkeypatch, r)
    assert float(r.store[ph.RESTART_KEY]) == 2000.5
