"""worker/archive/run.py and its place in maintenance: archive finished days, purge
only what the archive holds, late parts, the off switch, restored-log expiry,
chain checks and the three health events as SIEM alerts."""
import asyncio
import glob
import json
import os
from datetime import date, datetime, timedelta, timezone

import httpx
import pytest
import yaml

from tests.worker.test_archive_es import D13, D14, FakeES as BaseES, _ts
from worker import maintenance
from worker.agent_health import health_line
from worker.archive import chain, es as arch_es, lock as arch_lock, run as arun
from worker.decoder_engine import DecoderEngine
from worker.sigma_engine import SigmaEngine

D15, D16 = date(2026, 11, 15), date(2026, 11, 16)
NOW = datetime(2026, 11, 16, 1, 0, tzinfo=timezone.utc)
ROOT = os.path.join(os.path.dirname(__file__), "../..")
_LOOP = asyncio.new_event_loop()


def go(coro):
    return _LOOP.run_until_complete(coro)


async def _ret(v):
    return v


class FakeES(BaseES):
    """The Task 2 fake plus oldest_log, index stats (for the room check) and a
    delete_by_query that really deletes."""

    store = 8000  # bytes of the logs index: a tiny estimate unless a test sets more

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/logs/_stats/store":
            return httpx.Response(200, json={"_all": {"primaries": {"store": {"size_in_bytes": self.store}}}})
        if path == "/logs/_count" and "filter" not in json.loads(request.content)["query"]["bool"]:
            return httpx.Response(200, json={"count": sum(1 for s in self.docs.values() if "restored_at" not in s)})
        if path == "/logs/_search":
            live = [s["created_at"] for s in self.docs.values() if "restored_at" not in s]
            value = min((datetime.fromisoformat(c).timestamp() * 1000 for c in live), default=None)
            return httpx.Response(200, json={"aggregations": {"oldest": {"value": value}}})
        if path == "/logs/_delete_by_query":
            q = json.loads(request.content)["query"]
            self.calls.append(f"POST {path}")
            if "range" in q:  # purge_restored
                cut = datetime.fromisoformat(q["range"]["restored_at"]["lt"])
                gone = [i for i, s in self.docs.items()
                        if "restored_at" in s and datetime.fromisoformat(s["restored_at"]) < cut]
            else:
                rng = q["bool"]["filter"][0]["range"]["created_at"]
                cut = datetime.fromisoformat(rng["lt"])
                lo = datetime.fromisoformat(rng["gte"]) if "gte" in rng else datetime.min.replace(tzinfo=timezone.utc)
                keep = any(m.get("exists", {}).get("field") == "restored_at" for m in q["bool"]["must_not"])
                gone = [i for i, s in self.docs.items() if lo <= datetime.fromisoformat(s["created_at"]) < cut
                        and not (keep and "restored_at" in s)]
            for i in gone:
                del self.docs[i]
            return httpx.Response(200, json={"deleted": len(gone)})
        return super().handler(request)

    def days_left(self) -> set[date]:
        return {datetime.fromisoformat(s["created_at"]).date() for s in self.docs.values()
                if "restored_at" not in s}


@pytest.fixture(autouse=True)
def _no_cluster_lease(monkeypatch):
    """A non-local store takes a Postgres lease; no database here, so grant it at once."""
    from contextlib import asynccontextmanager
    from worker import singleton

    @asynccontextmanager
    async def hold(name, *, timeout, lease=None, poll=1.0):
        yield

    monkeypatch.setattr(singleton, "hold", hold)


@pytest.fixture
def env(tmp_path, monkeypatch):
    settings = {"archive_enabled": "true", "retention_logs_days": "1", "retention_archive_days": "365",
                "retention_restored_days": "7", "retention_alerts_days": "180"}

    async def fake_get(key, default=""):
        return settings.get(key, default)

    events: list[tuple[str, dict]] = []

    async def fake_report(event, **fields):
        events.append((event, fields))

    for mod in (arun, maintenance):
        monkeypatch.setattr(mod, "get_setting", fake_get)
    monkeypatch.setattr(arun, "report", fake_report)
    monkeypatch.setattr("worker.config.ARCHIVE_DIR", str(tmp_path))
    return type("Env", (), {"root": tmp_path, "settings": settings, "events": events})


def test_finished_days_archived_but_not_today_or_last_2h(env):
    es = FakeES({D13: 3, D14: 3, D15: 3})
    n = go(arun.archive_finished_days(env.root, es.client(), NOW))
    assert n == 2
    assert {s.day for s in chain.sums(env.root, "logs")} == {D13, D14}  # D15 ended 1h before NOW


def _free(monkeypatch, *values):
    """shutil.disk_usage returns these free sizes in turn, then the last one."""
    left = list(values)
    monkeypatch.setattr("shutil.disk_usage",
                        lambda p: type("U", (), {"free": left.pop(0) if len(left) > 1 else left[0]})())


def test_backfill_stops_when_backup_disk_is_low(env, monkeypatch):
    es = FakeES({D13: 3, D14: 3, D15: 3}, restored=0)
    es.store = 8 * 2**30
    estimate = int(es.store * 3 / 9 / arun.GZIP_RATIO)  # a third of the index, gzipped
    _free(monkeypatch, 5 * 2**30, arun.ROOM_MARGIN + estimate - 1)
    n = go(arun.archive_finished_days(env.root, es.client(), NOW))
    assert n == 1 and {s.day for s in chain.sums(env.root, "logs")} == {D13}
    assert env.events == [("archive_failed", {"day": "2026-11-14", "reason": "backup_disk_low",
                                              "estimate_bytes": estimate})]


def test_low_backup_disk_keeps_the_gate_closed(env, monkeypatch):
    es = FakeES({D13: 3, D14: 3, D15: 3}, restored=0)
    es.store = 8 * 2**30
    _free(monkeypatch, 5 * 2**30, 0)
    out = go(arun.archive_and_purge(es.client(), NOW))
    assert out["days_written"] == 1 and out["logs_deleted"] == 3
    assert es.days_left() == {D14, D15}  # D14 has no file: it stays in ES
    assert [e for e, _ in env.events] == ["archive_failed"]


def test_backfill_with_room_writes_every_day(env, monkeypatch):
    es = FakeES({D13: 3, D14: 3}, restored=0)
    es.store = 8 * 2**30
    _free(monkeypatch, arun.ROOM_MARGIN + 2**30)
    assert go(arun.archive_finished_days(env.root, es.client(), NOW)) == 2 and env.events == []


def test_purge_deletes_only_archived_whole_days(env):
    es = FakeES({D13: 3, D14: 3, D15: 3})
    go(arun.archive_finished_days(env.root, es.client(), NOW))
    for s in chain.day_sums(env.root, "logs", D14):  # D14 has no file after all
        s.path.unlink()
        s.gz.unlink()
    cutoff = datetime(2026, 11, 16, tzinfo=timezone.utc)
    go(arun.purge_logs_archived(env.root, es.client(), cutoff))
    assert es.days_left() == {D14, D15}


def test_late_docs_get_part_2_before_purge(env):
    es = FakeES({D13: 3, D14: 2})
    go(arun.archive_finished_days(env.root, es.client(), NOW))
    es.add("late-1", {"created_at": _ts(D13, 5000), "raw_message": "late"})
    cutoff = datetime(2026, 11, 14, tzinfo=timezone.utc)
    deleted = go(arun.purge_logs_archived(env.root, es.client(), cutoff))
    assert deleted == 4  # 3 + the late one: nothing lost
    assert [s.part for s in chain.day_sums(env.root, "logs", D13)] == [1, 2]
    assert chain.day_records(env.root, "logs", D13) == 4
    assert es.days_left() == {D14}


def test_empty_day_does_not_block_purge(env):
    es = FakeES({D13: 2, D15: 2}, restored=0)  # D14 has no documents at all
    go(arun.archive_finished_days(env.root, es.client(), datetime(2026, 11, 17, tzinfo=timezone.utc)))
    assert {s.day for s in chain.sums(env.root, "logs")} == {D13, D15}
    go(arun.purge_logs_archived(env.root, es.client(), datetime(2026, 11, 16, tzinfo=timezone.utc)))
    assert es.days_left() == set()


def test_disabled_archive_purges_without_gate(env, monkeypatch):
    env.settings["archive_enabled"] = "false"
    calls = []

    async def logs(days):
        calls.append(("logs", days))
        return 5

    async def alerts(days, *, archive_root):
        calls.append(("alerts", days, archive_root))
        return 2

    async def boom(*a, **k):
        raise AssertionError("archive code ran while disabled")

    monkeypatch.setattr(maintenance, "_purge_logs", logs)
    monkeypatch.setattr(maintenance, "_purge_alerts", alerts)
    monkeypatch.setattr(maintenance, "purge_tables", lambda: _ret({}))
    monkeypatch.setattr(maintenance, "_snapshot_status", lambda: _ret({}))
    for name in ("archive_and_purge", "check_links", "prune_archive"):
        monkeypatch.setattr(arun, name, boom)
    out = go(maintenance.maintenance_run())
    assert calls == [("logs", 1), ("alerts", 180, None)]
    assert out["logs_deleted"] == 5 and list(env.root.iterdir()) == []


def test_restored_docs_survive_log_purge(env):
    es = FakeES({D13: 2}, restored=3)
    go(arun.archive_finished_days(env.root, es.client(), NOW))
    go(arun.purge_logs_archived(env.root, es.client(), datetime(2026, 11, 14, tzinfo=timezone.utc)))
    assert len(es.docs) == 3 and all("restored_at" in s for s in es.docs.values())
    for s in es.docs.values():
        s["restored_at"] = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
    assert go(arch_es.purge_restored(es.client(), 7)) == 3 and es.docs == {}


def test_bad_archive_days_keeps_files(env, monkeypatch):
    env.settings["retention_archive_days"] = "abc"
    called = []
    monkeypatch.setattr(chain, "prune", lambda *a, **k: called.append(a) or 0)
    client = FakeES({}).client()  # no logs left: no clamp
    assert go(arun.prune_archive(env.root, NOW, client)) == 0 and called == []
    env.settings["retention_archive_days"] = "0"
    assert go(arun.prune_archive(env.root, NOW, client)) == 0 and called == []
    env.settings["retention_archive_days"] = "10"
    go(arun.prune_archive(env.root, NOW, client))
    assert len(called) == 2 and called[0][2] == date(2026, 11, 6)  # both chains, today - 10 days


def test_prune_never_passes_the_oldest_log_in_es(env, monkeypatch):
    env.settings["retention_archive_days"] = "1"
    called = []
    monkeypatch.setattr(chain, "prune", lambda *a, **k: called.append(a) or 0)
    go(arun.prune_archive(env.root, NOW, FakeES({D13: 2}, restored=0).client()))
    got = {a[1]: a[2] for a in called}
    assert got == {"logs": D13, "alerts": D15}  # logs wait for D13 in ES; alerts go by age alone


def test_prune_takes_both_locks_alerts_first(env, monkeypatch):
    from contextlib import asynccontextmanager
    taken = []

    @asynccontextmanager
    async def fake_lock(root, name, **kw):
        taken.append(("enter", name))
        yield
        taken.append(("exit", name))
    monkeypatch.setattr(arun, "archive_lock", fake_lock)
    monkeypatch.setattr(chain, "prune", lambda *a, **k: taken.append(("prune", a[1])) or 0)
    go(arun.prune_archive(env.root, NOW, FakeES({}).client()))
    assert taken == [("enter", "alerts"), ("enter", "logs"), ("prune", "logs"), ("prune", "alerts"),
                     ("exit", "logs"), ("exit", "alerts")]


def test_writers_hold_the_logs_lock(env, monkeypatch):
    seen = []
    real = chain.write

    async def spy(root, name, *a, **k):
        seen.append((name, arch_lock.locked(root, name)))
        return await real(root, name, *a, **k)
    monkeypatch.setattr(chain, "write", spy)
    es = FakeES({D13: 2, D14: 2})
    go(arun.archive_finished_days(env.root, es.client(), NOW))
    es.add("late-1", {"created_at": _ts(D13, 5000), "raw_message": "late"})
    go(arun.purge_logs_archived(env.root, es.client(), datetime(2026, 11, 14, tzinfo=timezone.utc)))
    assert len(seen) == 3 and seen == [("logs", True)] * 3


def test_prune_skipped_when_es_unreachable(env, monkeypatch):
    called = []
    monkeypatch.setattr(chain, "prune", lambda *a, **k: called.append(a) or 0)
    broken = httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(500)), base_url="http://es")
    assert go(arun.prune_archive(env.root, NOW, broken)) == 0 and called == []


def test_late_doc_in_an_already_purged_day_is_archived_before_it_goes(env):
    es = FakeES({D13: 3}, restored=0)
    go(arun.archive_finished_days(env.root, es.client(), NOW))
    cutoff = datetime(2026, 11, 14, tzinfo=timezone.utc)
    assert go(arun.purge_logs_archived(env.root, es.client(), cutoff)) == 3
    es.add("late-1", {"created_at": _ts(D13, 9000), "raw_message": "late"})  # count 1 < 3 archived
    assert go(arun.purge_logs_archived(env.root, es.client(), cutoff)) == 1
    assert [s.part for s in chain.day_sums(env.root, "logs", D13)] == [1, 2]
    assert "late-1" in {r["_id"] for r in chain.read(chain.day_sums(env.root, "logs", D13)[1])}
    assert es.docs == {}


def test_late_doc_is_deleted_only_after_it_is_written(env, monkeypatch):
    es = FakeES({D13: 2}, restored=0)
    go(arun.archive_finished_days(env.root, es.client(), NOW))
    es.add("late-1", {"created_at": _ts(D13, 9000)})
    seen = []
    real = arun.delete_day

    async def spy(client, day):
        seen.append(chain.day_records(env.root, "logs", day))
        return await real(client, day)

    monkeypatch.setattr(arun, "delete_day", spy)
    go(arun.purge_logs_archived(env.root, es.client(), datetime(2026, 11, 14, tzinfo=timezone.utc)))
    assert seen == [3]  # the late doc was in the archive when the delete ran


def test_delete_is_bounded_to_the_day(env):
    es = FakeES({D13: 2, D15: 2}, restored=0)
    go(arun.archive_finished_days(env.root, es.client(), datetime(2026, 11, 17, tzinfo=timezone.utc)))
    es.add("early-1", {"created_at": _ts(D14, 5)})  # lands in the empty day between, unarchived
    go(arun.purge_logs_archived(env.root, es.client(), datetime(2026, 11, 16, tzinfo=timezone.utc)))
    assert "early-1" in es.docs and es.days_left() == {D14, D15}  # D14 has no file: gate closed, D15 kept too
    assert go(arch_es.delete_day(es.client(), D15)) == 2  # a direct day delete never reaches D14
    assert "early-1" in es.docs


def test_over_delete_after_an_earlier_purge_is_reported(env, monkeypatch):
    es = FakeES({D13: 3}, restored=0)
    go(arun.archive_finished_days(env.root, es.client(), NOW))
    cutoff = datetime(2026, 11, 14, tzinfo=timezone.utc)
    go(arun.purge_logs_archived(env.root, es.client(), cutoff))  # archive now holds 3 for D13, ES none
    es.add("late-1", {"created_at": _ts(D13, 9000)})

    async def greedy(client, day):
        return 3  # the archive total (3) would hide this: ES held only 1

    monkeypatch.setattr(arun, "delete_day", greedy)
    go(arun.purge_logs_archived(env.root, es.client(), cutoff))
    assert env.events == [("archive_failed", {"day": "2026-11-13", "reason": "deleted_more_than_archived",
                                              "shortfall": 2})]


def test_deleting_more_than_archived_is_reported(env, monkeypatch):
    es = FakeES({D13: 2}, restored=0)
    go(arun.archive_finished_days(env.root, es.client(), NOW))

    async def greedy(client, day):
        return 5

    monkeypatch.setattr(arun, "delete_day", greedy)
    go(arun.purge_logs_archived(env.root, es.client(), datetime(2026, 11, 14, tzinfo=timezone.utc)))
    assert env.events == [("archive_failed", {"day": "2026-11-13", "reason": "deleted_more_than_archived",
                                              "shortfall": 3})]


def test_broken_chain_reports_event(env):
    es = FakeES({D13: 2, D14: 2, D15: 2})
    go(arun.archive_finished_days(env.root, es.client(), datetime(2026, 11, 17, tzinfo=timezone.utc)))
    chain.day_sums(env.root, "logs", D14)[0].path.unlink()
    go(arun.check_links(env.root, datetime.now(timezone.utc)))
    assert [e for e, _ in env.events] == ["archive_chain_broken"]
    assert env.events[0][1]["chain"] == "logs" and env.events[0][1]["problem"]


def test_export_count_mismatch_reports_failed_and_stops(env):
    es = FakeES({D13: 2, D14: 2}, count_extra=1)
    n = go(arun.archive_finished_days(env.root, es.client(), NOW))
    assert n == 0 and env.events[0][0] == "archive_failed" and chain.sums(env.root, "logs") == []


def test_unavailable_dir_reports_and_purges_nothing(env, monkeypatch, tmp_path):
    monkeypatch.setattr("worker.config.ARCHIVE_DIR", str(tmp_path / "missing"))
    es = FakeES({D13: 2})
    out = go(arun.archive_and_purge(es.client(), NOW))
    assert out == {"days_written": 0, "logs_deleted": 0, "late_parts": 0}
    assert env.events == [("archive_failed", {"reason": "archive_dir_unavailable"})]
    assert es.days_left() == {D13}


def test_archive_and_purge_end_to_end(env):
    es = FakeES({D13: 3, D14: 3, D15: 3}, restored=0)
    out = go(arun.archive_and_purge(es.client(), NOW))
    assert out["days_written"] == 2 and out["late_parts"] == 0
    assert out["logs_deleted"] == 6 and es.days_left() == {D15}  # 1-day retention: D13, D14 archived and gone


def test_maintenance_enabled_order(env, monkeypatch):
    order = []

    async def a(client, now):
        order.append("archive")
        return {"days_written": 1, "logs_deleted": 2, "late_parts": 0}

    async def alerts(days, *, archive_root):
        order.append(("alerts", archive_root, arch_lock.locked(archive_root, "alerts")))
        return 0

    async def rest(client, days):
        order.append("restored")
        return 4

    async def prune(root, now, client):
        order.append("prune")
        return 2

    async def links(root, now):
        order.append("links")

    async def tables():
        order.append("tables")
        return {}

    monkeypatch.setattr(arun, "archive_and_purge", a)
    monkeypatch.setattr(maintenance, "_purge_alerts", alerts)
    monkeypatch.setattr(maintenance, "purge_restored", rest)
    monkeypatch.setattr(arun, "prune_archive", prune)
    monkeypatch.setattr(arun, "check_links", links)
    monkeypatch.setattr(maintenance, "purge_tables", tables)
    monkeypatch.setattr(maintenance, "_snapshot_status", lambda: _ret({}))
    monkeypatch.setattr(maintenance.es_client, "_get_client", lambda: None)
    out = go(maintenance.maintenance_run())
    assert order == ["archive", ("alerts", env.root, True), "restored", "prune", "links", "tables"]
    assert out["archive_days_written"] == 1 and out["restored_deleted"] == 4 and out["archive_files_pruned"] == 2


def test_maintenance_alert_archive_failure_is_reported_and_the_run_goes_on(env, monkeypatch):
    order = []

    async def a(client, now):
        return {"days_written": 0, "logs_deleted": 0, "late_parts": 0}

    async def alerts(days, *, archive_root):
        raise OSError(28, "No space left on device")

    async def rest(client, days):
        order.append("restored")
        return 0

    async def prune(root, now, client):
        order.append("prune")
        return 0

    async def links(root, now):
        order.append("links")

    async def tables():
        order.append("tables")
        return {}

    async def snap():
        order.append("snapshot")
        return {}

    monkeypatch.setattr(arun, "archive_and_purge", a)
    monkeypatch.setattr(maintenance, "_purge_alerts", alerts)
    monkeypatch.setattr(maintenance, "purge_restored", rest)
    monkeypatch.setattr(arun, "prune_archive", prune)
    monkeypatch.setattr(arun, "check_links", links)
    monkeypatch.setattr(maintenance, "purge_tables", tables)
    monkeypatch.setattr(maintenance, "_snapshot_status", snap)
    monkeypatch.setattr(maintenance.es_client, "_get_client", lambda: None)
    out = go(maintenance.maintenance_run())
    assert order == ["restored", "prune", "links", "tables", "snapshot"]
    assert out["alerts_deleted"] == 0
    assert env.events == [("archive_failed", {"chain": "alerts", "reason": "[Errno 28] No space left on device"})]


def test_maintenance_alert_failure_without_message_names_the_error(env, monkeypatch):
    async def alerts(days, *, archive_root):
        raise ValueError()
    monkeypatch.setattr(arun, "archive_and_purge",
                        lambda c, n: _ret({"days_written": 0, "logs_deleted": 0, "late_parts": 0}))
    monkeypatch.setattr(maintenance, "_purge_alerts", alerts)
    monkeypatch.setattr(maintenance, "purge_restored", lambda c, d: _ret(0))
    monkeypatch.setattr(arun, "prune_archive", lambda r, n, c: _ret(0))
    monkeypatch.setattr(arun, "check_links", lambda r, n: _ret(None))
    monkeypatch.setattr(maintenance, "purge_tables", lambda: _ret({}))
    monkeypatch.setattr(maintenance, "_snapshot_status", lambda: _ret({}))
    monkeypatch.setattr(maintenance.es_client, "_get_client", lambda: None)
    go(maintenance.maintenance_run())
    assert env.events == [("archive_failed", {"chain": "alerts", "reason": "ValueError"})]


def test_maintenance_unavailable_dir_skips_log_and_alert_purge(env, monkeypatch, tmp_path):
    monkeypatch.setattr("worker.config.ARCHIVE_DIR", str(tmp_path / "missing"))
    ran = []

    async def alerts(days, *, archive_root):
        ran.append("alerts")
        return 0

    async def tables():
        ran.append("tables")
        return {}

    monkeypatch.setattr(maintenance, "_purge_alerts", alerts)
    monkeypatch.setattr(maintenance, "purge_tables", tables)
    monkeypatch.setattr(maintenance, "_snapshot_status", lambda: _ret({}))
    monkeypatch.setattr(maintenance.es_client, "_get_client", lambda: FakeES({}).client())
    go(maintenance.maintenance_run())
    assert "alerts" not in ran and "tables" in ran
    assert env.events == [("archive_failed", {"reason": "archive_dir_unavailable"})]


def test_maintenance_bad_archive_config_reports_and_still_purges_tables(env, monkeypatch):
    monkeypatch.setattr("worker.config.ARCHIVE_BACKEND", "bogus")
    ran = []

    async def alerts(days, *, archive_root):
        ran.append("alerts")
        return 0

    async def a(client, now):
        ran.append("archive")
        return {"days_written": 0, "logs_deleted": 0, "late_parts": 0}

    async def tables():
        ran.append("tables")
        return {"logs": 1}

    monkeypatch.setattr(arun, "archive_and_purge", a)
    monkeypatch.setattr(maintenance, "_purge_alerts", alerts)
    monkeypatch.setattr(maintenance, "purge_restored", lambda c, d: _ret(0))
    monkeypatch.setattr(maintenance, "purge_tables", tables)
    monkeypatch.setattr(maintenance, "_snapshot_status", lambda: _ret({}))
    monkeypatch.setattr(maintenance.es_client, "_get_client", lambda: None)
    out = go(maintenance.maintenance_run())
    assert ran == ["tables"]
    assert out["rows_deleted"] == {"logs": 1} and out["alerts_deleted"] == 0 and out["logs_deleted"] == 0
    assert len(env.events) == 1 and env.events[0][0] == "archive_failed"
    assert "bogus" in env.events[0][1]["reason"]


def test_report_failure_is_swallowed(monkeypatch):
    async def bad():
        raise RuntimeError("redis down")
    monkeypatch.setattr("worker.redis_client.get_redis", bad)
    go(arun.report("archive_failed", reason="x"))  # must not raise


def _load(pattern):
    return [open(p, encoding="utf-8").read() for p in sorted(glob.glob(os.path.join(ROOT, pattern)))]


@pytest.mark.parametrize("event,title", [
    ("archive_failed", "Log Archive Write Failed"),
    ("archive_skipped_disk_full", "Logs Deleted Without Archive (Backup Disk Full)"),
    ("archive_chain_broken", "Log Archive Chain Broken"),
])
def test_archive_events_raise_alerts(event, title):
    dec = DecoderEngine()
    dec.load_from_yaml_list(sorted(_load("decoders/*.yaml"), key=lambda c: yaml.safe_load(c).get("priority", 100)))
    sig = SigmaEngine()
    sig.load_from_yaml_list(_load("rules/*.yaml"))
    assert not sig.load_errors, sig.load_errors
    line = health_line(event, day="2026-11-13", reason="x", chain="logs", problem="logs-14.sum: missing")
    fields, _ = dec.decode_named("siem_agent", line)
    view = dict(fields, raw_message=line, log_type="siem_agent", hostname="archive")
    got = {m["title"]: m["level"] for m in _LOOP.run_until_complete(sig.evaluate(view))}
    assert got.get(title) == "high"


class _FakeStore:
    """A Store with no disk behind it: only what the run code asks of it."""
    name = "fake"

    def __init__(self, *, usable=True, free=None):
        self._usable, self._free = usable, free

    def usable(self):
        return self._usable

    def free_bytes(self):
        return self._free

    def sum_keys(self, chain_name):
        return []


def test_unusable_store_purges_nothing(env, monkeypatch):
    monkeypatch.setattr("worker.archive.store.from_config", lambda: _FakeStore(usable=False))
    es = FakeES({D13: 2})
    out = go(arun.archive_and_purge(es.client(), NOW))
    assert out == {"days_written": 0, "logs_deleted": 0, "late_parts": 0}
    assert env.events == [("archive_failed", {"reason": "archive_dir_unavailable"})]
    assert es.days_left() == {D13} and "POST /logs/_delete_by_query" not in es.calls


def test_store_without_disk_limit_skips_room_check(env, monkeypatch):
    exported = []

    async def export_day(store, client, day):
        exported.append(day)
        return type("S", (), {"records": 0})()

    monkeypatch.setattr("worker.archive.store.from_config", lambda: _FakeStore(free=None))
    monkeypatch.setattr(arun, "export_day", export_day)
    es = FakeES({D13: 2}, restored=0)
    es.store = 8000 * 2**40  # an estimate no disk could hold
    out = go(arun.archive_and_purge(es.client(), NOW))
    assert exported == [D13] and out["days_written"] == 1
    assert all(e != "archive_failed" for e, _ in env.events)


def test_room_is_unlimited_when_free_bytes_is_none():
    es = FakeES({D13: 2}, restored=0)
    assert go(arun._room(_FakeStore(free=None), es.client(), D13))[0::2] == (True, -1)


def test_from_config_picks_the_backend(monkeypatch, tmp_path):
    from worker import config
    from worker.archive import store as st
    monkeypatch.setattr(config, "ARCHIVE_DIR", str(tmp_path))
    got = st.from_config()
    assert isinstance(got, st.LocalStore) and got.root == tmp_path
    monkeypatch.setattr(config, "ARCHIVE_BACKEND", "s3")
    with pytest.raises(ValueError):  # no bucket named
        st.from_config()
    monkeypatch.setattr(config, "ARCHIVE_S3_BUCKET", "b")
    monkeypatch.setattr(config, "ARCHIVE_S3_PREFIX", "pre")
    monkeypatch.setattr(config, "ARCHIVE_S3_ACCESS_KEY", "x")
    monkeypatch.setattr(config, "ARCHIVE_S3_SECRET_KEY", "x")
    monkeypatch.setattr(config, "ARCHIVE_S3_OBJECT_LOCK_DAYS", 5)
    got = st.from_config()
    assert isinstance(got, st.S3Store) and (got.bucket, got.prefix, got.lock_days) == ("b", "pre/", 5)
    monkeypatch.setattr(config, "ARCHIVE_BACKEND", "nope")
    with pytest.raises(ValueError):
        st.from_config()


def test_lock_on_a_non_local_store_queues_in_process(tmp_path):
    async def run():
        async with arch_lock.archive_lock(_FakeStore(), "logs"):
            assert arch_lock.locked(_FakeStore(), "logs")
            with pytest.raises(arch_lock.LockTimeout):
                async with arch_lock.archive_lock(_FakeStore(), "logs", timeout=0.1):
                    pass
        assert not arch_lock.locked(_FakeStore(), "logs")
    go(run())
