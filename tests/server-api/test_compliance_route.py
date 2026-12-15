"""/api/compliance routes (app/api/routes/compliance.py), with the DB loader stubbed."""
import asyncio
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.routes import compliance as route
from app.core.database import get_db
from app.core.deps import get_current_user, get_scoped_group


def _client(monkeypatch, group="", calls=None, truncated=False):
    async def fake_load(db, group_filter, days):
        if calls is not None:
            calls.append((group_filter, days))
        return [], [], truncated

    monkeypatch.setattr(route, "_load", fake_load)
    app = FastAPI()
    app.include_router(route.router)
    app.dependency_overrides[get_db] = lambda: None
    app.dependency_overrides[get_current_user] = lambda: {"id": "u"}
    app.dependency_overrides[get_scoped_group] = lambda: group
    return TestClient(app)


def test_frameworks_list(monkeypatch):
    r = _client(monkeypatch).get("/api/compliance/frameworks")
    assert r.status_code == 200
    assert [f["id"] for f in r.json()] == ["pci_dss", "iso27001", "nist_800_53"]
    assert {"id", "name", "version"} <= set(r.json()[0])


def test_summary_ok_and_days_bounds(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/api/compliance/pci_dss/summary?days=30").status_code == 200
    assert c.get("/api/compliance/pci_dss/summary?days=0").status_code == 422
    assert c.get("/api/compliance/pci_dss/summary?days=366").status_code == 422


def test_unknown_framework_404(monkeypatch):
    assert _client(monkeypatch).get("/api/compliance/nope/summary").status_code == 404


def test_unknown_control_404(monkeypatch):
    c = _client(monkeypatch)
    assert c.get("/api/compliance/pci_dss/controls/does-not-exist").status_code == 404
    assert c.get("/api/compliance/nope/controls/x").status_code == 404


def test_group_filter_passed_to_loader(monkeypatch):
    calls = []
    c = _client(monkeypatch, group="g1", calls=calls)
    c.get("/api/compliance/pci_dss/summary?days=7")
    assert calls == [("g1", 7)]


class _Result:
    def __init__(self, rows):
        self._rows = rows

    def all(self):
        return self._rows


class _FakeDB:
    def __init__(self, *results):
        self._results = list(results)

    async def execute(self, _q):
        return _Result(self._results.pop(0))


def test_load_stringifies_ids_and_makes_created_at_aware():
    rid = uuid.uuid4()
    rules = [SimpleNamespace(id=rid, title="r", source="sigma", is_enabled=True, tags=None, mitre_tags=None)]
    aid = uuid.uuid4()
    alerts = [SimpleNamespace(id=aid, title="a", severity="high", created_at=datetime(2026, 1, 1),
                              mitre_techniques=None, rule_id=rid),
              SimpleNamespace(id=uuid.uuid4(), title="b", severity="low",
                              created_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
                              mitre_techniques=["T1059"], rule_id=None)]
    a, r, truncated = asyncio.run(route._load(_FakeDB(alerts, rules), None, 30))
    assert r[0].id == str(rid) and a[0].rule_id == str(rid) and a[0].id == str(aid)
    assert a[0].rule_id == r[0].id
    assert a[1].rule_id is None
    assert all(x.created_at.tzinfo is not None for x in a)
    assert a[0].mitre_techniques == [] and r[0].tags == []
    assert truncated is False


def test_summary_truncated_flag(monkeypatch):
    assert _client(monkeypatch).get("/api/compliance/pci_dss/summary").json()["truncated"] is False
    c = _client(monkeypatch, truncated=True)
    assert c.get("/api/compliance/pci_dss/summary").json()["truncated"] is True


def test_load_reports_cap_hit(monkeypatch):
    monkeypatch.setattr(route, "MAX_ALERTS", 2)
    mk = lambda: SimpleNamespace(id=uuid.uuid4(), title="a", severity="low", created_at=datetime(2026, 1, 1),
                                 mitre_techniques=["T1059"], rule_id=None)
    _, _, truncated = asyncio.run(route._load(_FakeDB([mk(), mk()], []), None, 30))
    assert truncated is True
