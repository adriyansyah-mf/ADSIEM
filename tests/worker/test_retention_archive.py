# tests/worker/test_retention_archive.py
"""_purge_alerts with a fake session: alerts reach the archive before any DELETE,
a failed write deletes nothing, and archive_root=None keeps the old behaviour.

These tests prove control flow only (write before delete, no delete on failure). The
fake session never validates SQL: the SQL and the reopened-alert behaviour are verified
only by tests/worker/test_retention_pg.int.py against PostgreSQL."""
import json
import os
import sys
from uuid import uuid4

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest  # noqa: E402

from worker import maintenance  # noqa: E402
from worker.archive import chain  # noqa: E402

CREATED = "2025-01-01T00:00:00+00:00"


class Result:
    def __init__(self, rows):
        self.rows = rows

    def all(self):
        return self.rows

    def scalars(self):
        return self

    def __getattr__(self, name):
        raise AttributeError(name)


class Env(tuple):
    def __new__(cls, items, state):
        self = super().__new__(cls, items)
        self.state = state
        return self


@pytest.fixture
def env(monkeypatch):
    ids = [str(uuid4()) for _ in range(3)]
    events: list[str] = []
    state = {"selectable": list(ids)}

    class Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def commit(self):
            pass

        async def execute(self, stmt, params=None):
            sql = str(stmt)
            if sql.startswith("SELECT"):
                after = (params or {}).get("after")
                rows = [(i, json.dumps({"id": i, "created_at": CREATED, "notes": []}))
                        for i in sorted(state["selectable"]) if after is None or i > after]
                return Result(rows[:params["n"]])
            events.append("DELETE")
            if "ids" in (params or {}):
                return Result([i for i in params["ids"]])
            gone, state["selectable"] = state["selectable"][:params["n"]], state["selectable"][params["n"]:]
            return Result(gone)

    deleted_iocs: list = []

    async def fake_iocs(ids_):
        deleted_iocs.extend(ids_)

    monkeypatch.setattr(maintenance, "AsyncSessionLocal", Session)
    monkeypatch.setattr(maintenance.alert_iocs, "delete_for_alerts", fake_iocs)
    monkeypatch.setattr(maintenance, "BATCH", 2)
    return Env((ids, events, deleted_iocs), state)


async def test_file_is_written_before_any_delete(env, tmp_path, monkeypatch):
    ids, events, iocs = env
    real = chain.write

    async def spy(*a, **kw):
        out = await real(*a, **kw)
        events.append("WRITE")
        return out

    monkeypatch.setattr(maintenance.chain, "write", spy)

    n = await maintenance._purge_alerts(30, archive_root=tmp_path)

    assert n == 3 and events[0] == "WRITE" and set(events[1:]) == {"DELETE"}
    rows = [r for s in chain.sums(tmp_path, "alerts") for r in chain.read(s)]
    assert {r["id"] for r in rows} == set(ids) and set(iocs) == set(ids)


async def test_alert_pages_are_parsed_off_the_event_loop(env, tmp_path, monkeypatch):
    import threading
    threads = []
    real = json.loads

    def spy(s, *a, **kw):
        threads.append(threading.current_thread() is threading.main_thread())
        return real(s, *a, **kw)
    monkeypatch.setattr(maintenance.json, "loads", spy)
    assert await maintenance._purge_alerts(30, archive_root=tmp_path) == 3
    assert len(threads) == 3 and not any(threads)  # every alert row parsed in a worker thread


async def test_write_failure_deletes_nothing(env, tmp_path, monkeypatch):
    _, events, iocs = env

    async def boom(*a, **kw):
        raise OSError("disk full")

    monkeypatch.setattr(maintenance.chain, "write", boom)

    with pytest.raises(OSError):
        await maintenance._purge_alerts(30, archive_root=tmp_path)

    assert events == [] and iocs == []


async def test_no_archive_root_writes_nothing_and_deletes(env, tmp_path):
    ids, events, iocs = env

    n = await maintenance._purge_alerts(30, archive_root=None)

    assert n == 3 and "DELETE" in events and set(iocs) == set(ids)
    assert list(tmp_path.iterdir()) == []


async def test_nothing_to_archive_writes_no_file(env, tmp_path):
    _, events, _ = env
    env.state["selectable"] = []

    assert await maintenance._purge_alerts(30, archive_root=tmp_path) == 0

    assert events == [] and list(tmp_path.iterdir()) == []
