"""worker/es_disk_guard.py against a fake Elasticsearch: when the disk is at or
above the threshold it deletes the oldest days of logs (as polled tasks) and
expunges them, stops once below, never touches the protected newest days,
and its health events raise the siem rules."""
import asyncio
import glob
import json
import os
from datetime import datetime, timedelta, timezone

import httpx
import pytest
import yaml

from worker import es_disk_guard as guard_mod
from worker.agent_health import health_line
from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

NOW = datetime(2026, 11, 15, 12, 0, tzinfo=timezone.utc)
ROOT = os.path.join(os.path.dirname(__file__), "../..")
_LOOP = asyncio.new_event_loop()


class FakeES:
    """Logs per day; disk usage is a base plus 2% per day still on disk. A
    delete only marks documents: the disk is freed by forcemerge."""

    def __init__(self, days: int, base: float = 70.0, per_day: float = 2.0, other: float = 0.0):
        self.on_disk = {(NOW - timedelta(days=d)).date(): 1000 for d in range(days)}
        self.live = dict(self.on_disk)
        self.base, self.per_day, self.other = base, per_day, other
        self.tasks: dict[str, dict] = {}
        self.calls: list[str] = []

    def percent(self) -> float:
        return self.base + self.other + self.per_day * len(self.on_disk)

    def handler(self, request: httpx.Request) -> httpx.Response:
        path, params = request.url.path, dict(request.url.params)
        self.calls.append(f"{request.method} {path}")
        if path == "/_cat/allocation":
            return httpx.Response(200, json=[{"node": "es1", "disk.percent": str(round(self.percent()))},
                                             {"node": "UNASSIGNED", "disk.percent": None}])
        if path == "/logs/_search":
            if not self.live:
                return httpx.Response(200, json={"aggregations": {"oldest": {"value": None}}})
            oldest = min(self.live)
            ms = datetime(oldest.year, oldest.month, oldest.day, 6, tzinfo=timezone.utc).timestamp() * 1000
            return httpx.Response(200, json={"aggregations": {"oldest": {"value": ms}}})
        if path == "/logs/_delete_by_query":
            assert params.get("wait_for_completion") == "false" and params.get("conflicts") == "proceed"
            cutoff = datetime.fromisoformat(json.loads(request.content)["query"]["range"]["created_at"]["lt"])
            gone = [d for d in self.live if d < cutoff.date()]
            deleted = sum(self.live.pop(d) for d in gone)
            return self._task({"deleted": deleted})
        if path == "/logs/_forcemerge":
            assert params.get("only_expunge_deletes") == "true"
            self.on_disk = dict(self.live)
            return self._task({})
        if path.startswith("/_tasks/"):
            task = self.tasks[path.rsplit("/", 1)[1]]
            task["polls"] += 1
            done = task["polls"] >= 2  # running on the first poll
            return httpx.Response(200, json={"completed": done, "response": task["response"] if done else None})
        raise AssertionError(f"unexpected call {request.method} {path}")

    def _task(self, response: dict) -> httpx.Response:
        tid = f"node:{len(self.tasks) + 1}"
        self.tasks[tid] = {"response": response, "polls": 0}
        return httpx.Response(200, json={"task": tid})


@pytest.fixture(autouse=True)
def fast_poll(monkeypatch):
    monkeypatch.setattr(guard_mod, "TASK_POLL_SECONDS", 0.0)


def run(es: FakeES, threshold=85.0, keep_days=3, max_days=3):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(es.handler), base_url="http://es") as client:
            return await guard_mod.guard(client, threshold, keep_days, max_days=max_days, now=NOW)
    return _LOOP.run_until_complete(go())


def test_below_threshold_touches_nothing():
    es = FakeES(days=5)  # 80%
    result = run(es)
    assert result["status"] == "ok" and result["days_deleted"] == 0
    assert not any("delete_by_query" in c for c in es.calls)


def test_deletes_oldest_days_until_below_threshold():
    es = FakeES(days=10)  # 90%: two days must go to reach 86, three for 84
    result = run(es)
    assert result["status"] == "freed" and result["days_deleted"] == 3
    assert result["percent_before"] == 90 and result["percent_after"] == 84
    assert result["documents_deleted"] == 3000
    oldest_left = min(es.live)
    assert oldest_left == (NOW - timedelta(days=6)).date()  # the three oldest days are gone
    assert es.calls.count("POST /logs/_forcemerge") == 3  # disk is freed after each day


def test_the_newest_days_are_never_deleted():
    es = FakeES(days=5, base=80)  # 90% with 5 days of logs; the newest 3 days are protected
    result = run(es, keep_days=3)
    # the 4-day-old day goes; the 3-day-old day reaches into the protected window and stays
    assert result["status"] == "blocked" and result["days_deleted"] == 1
    assert len(es.live) == 4
    assert min(es.live) == (NOW - timedelta(days=3)).date()


def test_a_disk_filled_by_something_else_is_reported_not_emptied():
    es = FakeES(days=0, other=20)  # 90% and no logs at all
    result = run(es)
    assert result["status"] == "blocked" and result["days_deleted"] == 0


def test_one_run_deletes_at_most_max_days():
    es = FakeES(days=20, base=60)  # 100%
    result = run(es, max_days=2)
    assert result["status"] == "still_full" and result["days_deleted"] == 2
    assert len(es.live) == 18


def test_a_failed_task_raises():
    class Failing(FakeES):
        def handler(self, request):
            if request.url.path.startswith("/_tasks/"):
                return httpx.Response(200, json={"completed": True, "error": {"type": "search_phase_execution"}})
            return super().handler(request)
    with pytest.raises(RuntimeError, match="failed"):
        run(Failing(days=10))


def _load(pattern):
    return [open(p).read() for p in sorted(glob.glob(os.path.join(ROOT, pattern)))]


@pytest.mark.parametrize("event,title,level", [
    ("es_disk_pressure", "Elasticsearch Disk Full - Old Logs Deleted Early", "medium"),
    ("es_disk_full", "Elasticsearch Disk Full - Ingest At Risk", "critical"),
])
def test_health_events_raise_alerts(event, title, level):
    dec = DecoderEngine()
    dec.load_from_yaml_list(sorted(_load("decoders/*.yaml"), key=lambda c: yaml.safe_load(c).get("priority", 100)))
    sig = SigmaEngine()
    sig.load_from_yaml_list(_load("rules/*.yaml"))
    assert not sig.load_errors, sig.load_errors
    line = health_line(event, status="freed", threshold=85.0, percent_before=90.0, percent_after=84.0,
                       days_deleted=3, deleted_before="2026-11-09T00:00:00+00:00", cause="other_data",
                       es_size="1.6GB", disk_used="169.1GB", disk_total="194.8GB")
    fields, _ = dec.decode_named("siem_agent", line)
    view = dict(fields, raw_message=line, log_type="siem_agent", hostname="elasticsearch")
    got = {m["title"]: m["level"] for m in _LOOP.run_until_complete(sig.evaluate(view))}
    assert got.get(title) == level


# --- the archive hook ---------------------------------------------------------

def _run_hook(es: FakeES, hook, max_days=3):
    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(es.handler), base_url="http://es") as client:
            return await guard_mod.guard(client, 85.0, 3, max_days=max_days, now=NOW, before_delete=hook)
    return _LOOP.run_until_complete(go())


def test_guard_calls_hook_before_each_delete():
    es = FakeES(days=10)
    seen = []

    async def hook(day):
        seen.append((day, es.calls.count("POST /logs/_delete_by_query")))
    result = _run_hook(es, hook)
    assert result["days_deleted"] == 3
    oldest = (NOW - timedelta(days=9)).date()
    assert [d for d, _ in seen] == [oldest + timedelta(days=i) for i in range(3)]
    assert [n for _, n in seen] == [0, 1, 2]  # each call precedes its own delete


def test_hook_error_does_not_stop_delete():
    es = FakeES(days=10)

    async def hook(day):
        raise RuntimeError("boom")
    result = _run_hook(es, hook)
    assert result["status"] == "freed" and result["days_deleted"] == 3


class _HookES:
    """ES calls archive_before_delete makes: stats, total count, day count."""

    def __init__(self, store=8 * 2**30, day=100, total=1000):
        self.store, self.day, self.total = store, day, total

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/logs/_stats/store":
            return httpx.Response(200, json={"_all": {"primaries": {"store": {"size_in_bytes": self.store}}}})
        if request.url.path == "/logs/_count":
            body = json.loads(request.content or b"{}")
            return httpx.Response(200, json={"count": self.day if "filter" in json.dumps(body) else self.total})
        raise AssertionError(request.url.path)


def _archive(monkeypatch, tmp_path, free, es=None, usable=True, export=None):
    from worker.archive import es as arch_es, run as arun
    from worker import config
    monkeypatch.setattr(config, "ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setattr(arun, "root_usable", lambda root: usable)
    monkeypatch.setattr("shutil.disk_usage", lambda p: type("U", (), {"free": free})())
    events, exported = [], []
    async def report(event, **f):
        events.append((event, f))
    async def export_day(root, client, day):
        exported.append(day)
    monkeypatch.setattr(arun, "report", report)
    monkeypatch.setattr(arun, "export_day", export or export_day)
    es = es or _HookES()

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(es.handler), base_url="http://es") as client:
            monkeypatch.setattr(guard_mod.es_client, "_get_client", lambda: client)
            await arun.archive_before_delete(datetime(2026, 11, 6, tzinfo=timezone.utc).date())
    _LOOP.run_until_complete(go())
    return events, exported


def test_archive_skipped_when_backup_disk_lacks_room(tmp_path, monkeypatch):
    # estimate = 8 GiB * 100/1000 / 8 = 0.1 GiB; free is 100 MB: not enough with the 1 GiB margin
    events, exported = _archive(monkeypatch, tmp_path, free=100 * 10**6)
    assert exported == []
    assert events[0][0] == "archive_skipped_disk_full"
    assert events[0][1]["day"] == "2026-11-06" and events[0][1]["estimate_bytes"] == 2**30 // 10


def test_archives_when_there_is_room(tmp_path, monkeypatch):
    events, exported = _archive(monkeypatch, tmp_path, free=5 * 2**30)
    assert events == [] and len(exported) == 1


def test_archive_failure_reports_archive_failed(tmp_path, monkeypatch):
    async def boom(root, client, day):
        raise RuntimeError("disk exploded")
    events, _ = _archive(monkeypatch, tmp_path, free=5 * 2**30, export=boom)
    assert events == [("archive_failed", {"day": "2026-11-06", "reason": "disk exploded"})]


def test_unusable_archive_dir_reports(tmp_path, monkeypatch):
    events, exported = _archive(monkeypatch, tmp_path, free=5 * 2**30, usable=False)
    assert exported == [] and events == [("archive_failed", {"reason": "archive_dir_unavailable", "day": "2026-11-06"})]


def test_a_day_with_a_file_gets_export_late_not_a_count_check(tmp_path, monkeypatch):
    from worker.archive import run as arun
    late = []

    async def export_late(root, client, day):
        late.append(day)

    async def sums(root, day):
        return ["a file"]
    monkeypatch.setattr(arun, "export_late", export_late)
    monkeypatch.setattr(arun, "_day_sums", sums)
    events, exported = _archive(monkeypatch, tmp_path, free=0)
    assert len(late) == 1 and exported == [] and events == []


def test_hook_gives_up_on_a_held_lock_and_the_guard_still_deletes(tmp_path, monkeypatch):
    from worker import config
    from worker.archive import run as arun
    from worker.archive.lock import archive_lock
    monkeypatch.setattr(config, "ARCHIVE_DIR", str(tmp_path))
    monkeypatch.setattr(arun, "LOCK_TIMEOUT", 0.2)
    events = []

    async def report(event, **f):
        events.append((event, f))
    monkeypatch.setattr(arun, "report", report)
    es = FakeES(days=10)

    async def go():
        async with archive_lock(tmp_path, "logs"):  # a backfill elsewhere holds it
            async with httpx.AsyncClient(transport=httpx.MockTransport(es.handler), base_url="http://es") as client:
                return await guard_mod.guard(client, 85.0, 3, max_days=3, now=NOW,
                                             before_delete=arun.archive_before_delete)
    result = _LOOP.run_until_complete(go())
    assert result["days_deleted"] == 3
    oldest = (NOW - timedelta(days=9)).date()
    assert events == [("archive_failed", {"reason": "lock_timeout", "day": (oldest + timedelta(days=i)).isoformat()})
                      for i in range(3)]


def test_default_lock_timeout_is_300s():
    from worker.archive import run as arun
    assert arun.LOCK_TIMEOUT == 300


@pytest.mark.parametrize("enabled,expect_hook", [("raise", False), (True, True), (False, False)])
def test_loop_passes_the_hook_only_when_archive_enabled(monkeypatch, enabled, expect_hook):
    from worker.archive import run as arun
    calls = []

    async def fake_guard(client, threshold, keep_days, **kw):
        calls.append(kw.get("before_delete"))
        return {"status": "ok"}

    async def fake_enabled():
        if enabled == "raise":
            raise RuntimeError("settings down")
        return enabled

    async def fake_setting(key, default=None):
        return "85" if "percent" in key else "3"

    class Stop(BaseException):
        pass

    sleeps = []

    async def fake_sleep(n):
        sleeps.append(n)
        if len(sleeps) >= 2:  # the startup delay, then the end of the first iteration
            raise Stop

    monkeypatch.setattr(guard_mod, "guard", fake_guard)
    monkeypatch.setattr(guard_mod, "get_setting", fake_setting)
    monkeypatch.setattr(guard_mod.es_client, "_get_client", lambda: object())
    monkeypatch.setattr(guard_mod.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(arun, "enabled", fake_enabled)
    with pytest.raises(Stop):
        _LOOP.run_until_complete(guard_mod.es_disk_guard_loop())
    assert len(calls) == 1
    assert (calls[0] is arun.archive_before_delete) == expect_hook and (calls[0] is not None) == expect_hook


# --- what fills the disk, and one alert per episode ---------------------------

class SharedDiskES(FakeES):
    """A disk shared with other data: Elasticsearch's own indices are small."""

    def handler(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/_cat/allocation":
            assert request.url.params.get("bytes") == "b"
            total = 200 * 2**30
            used = int(total * self.percent() / 100)
            return httpx.Response(200, json=[{"node": "es1", "disk.percent": str(round(self.percent())),
                                              "disk.indices": str(2 * 2**30), "disk.used": str(used),
                                              "disk.total": str(total)},
                                             {"node": "UNASSIGNED", "disk.percent": None}])
        return super().handler(request)


def test_the_result_says_what_fills_the_disk():
    # 2026-12-28: 86% of a 195 GB disk, Elasticsearch 1.6 GB of it, the rest
    # other projects and backups; the alert blamed Elasticsearch every hour
    es = SharedDiskES(days=0, other=86)
    result = run(es)
    assert result["status"] == "blocked"
    assert result["es_bytes"] == 2 * 2**30 and result["disk_total_bytes"] == 200 * 2**30
    assert result["cause"] == "other_data"
    logs = SharedDiskES(days=5, base=80)
    logs_result = run(logs)
    assert logs_result["cause"] == "other_data"  # 2 GB of 180 GB: still not the logs

    class FullOfLogs(SharedDiskES):
        def handler(self, request):
            resp = super().handler(request)
            if request.url.path == "/_cat/allocation":
                rows = resp.json()
                rows[0]["disk.indices"] = str(int(rows[0]["disk.used"]) * 3 // 4)
                return httpx.Response(200, json=rows)
            return resp
    assert run(FullOfLogs(days=0, other=90))["cause"] == "logs"
    # a cluster that reports only percentages (older versions, the plain fake) has no cause
    assert run(FakeES(days=0, other=20)).get("cause") is None


class FakeRedis:
    def __init__(self):
        self.kv = {}

    async def get(self, key):
        return self.kv.get(key)

    async def set(self, key, value, ex=None):
        self.kv[key] = str(value)

    async def delete(self, key):
        self.kv.pop(key, None)


def test_disk_full_is_reported_once_per_episode():
    r = FakeRedis()

    def needed(status, percent, days_deleted=0):
        return _LOOP.run_until_complete(guard_mod.report_needed(
            r, {"status": status, "percent_before": percent, "days_deleted": days_deleted}))
    assert needed("blocked", 86.0) is True
    # the same state an hour later, or after a worker restart: no new alert
    assert needed("blocked", 86.0) is False
    assert needed("blocked", 87.0) is False
    # climbing toward the 95% flood stage: reported again
    assert needed("blocked", 89.0) is True
    assert needed("blocked", 90.0) is False
    # deleting logs early is an action: always reported
    assert needed("freed", 86.0, days_deleted=1) is True
    # back under the threshold ends the episode; the next one is reported at once
    assert needed("ok", 78.0) is False
    assert needed("blocked", 86.0) is True
    assert guard_mod.REPORT_KEY in r.kv
