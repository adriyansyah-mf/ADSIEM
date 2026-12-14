"""The netflow collector's cluster-wide loops (detection, retention, the silent-exporter
check) run under a lease, so several collectors do not alert or purge twice."""
import asyncio

import pytest

from worker.netflow import collector, detect, enrich


class _Table:
    def lookup(self, ip):
        return None


async def test_housekeeping_no_longer_checks_silent(monkeypatch):
    checked = []

    async def check_silent(*a, **k):
        checked.append(1)

    async def table(_sf):
        return _Table()

    async def iocs(_sf):
        class S:
            size = 0
        return S()

    async def nothing(*a, **k):
        return None

    async def stop(_):
        raise asyncio.CancelledError

    import worker.syslog_receiver as sr
    monkeypatch.setattr(detect, "check_silent", check_silent)
    monkeypatch.setattr(sr, "load_table", table)
    monkeypatch.setattr(enrich, "load_iocs", iocs)
    monkeypatch.setattr(collector, "load_internal_networks", nothing)
    monkeypatch.setattr(collector.asyncio, "sleep", stop)
    c = collector.Collector()
    monkeypatch.setattr(c, "publish_stats", nothing)
    with pytest.raises(asyncio.CancelledError):
        await collector.housekeeping_loop(c, None, None)
    assert checked == []


async def test_main_wraps_cluster_loops(monkeypatch):
    leased = []

    async def fake_run_singleton(name, factory):
        leased.append(name)

    async def nothing(*a, **k):
        return None

    class _Transport:
        def close(self):
            pass

    async def endpoint(*a, **k):
        return _Transport(), None

    async def redis():
        return None

    monkeypatch.setattr(collector, "run_singleton", fake_run_singleton)
    monkeypatch.setattr(collector, "start_http_server", lambda *a, **k: None)
    monkeypatch.setattr(collector.store, "ensure_template", nothing)
    monkeypatch.setattr(collector, "flush_loop", nothing)
    monkeypatch.setattr(collector, "housekeeping_loop", nothing)
    monkeypatch.setattr(asyncio.get_running_loop(), "create_datagram_endpoint", endpoint)
    import worker.redis_client as rc
    monkeypatch.setattr(rc, "get_redis", redis)
    await asyncio.wait_for(collector.main(), 2)
    assert set(leased) == {"netflow_detect", "netflow_retention", "netflow_silent"}
