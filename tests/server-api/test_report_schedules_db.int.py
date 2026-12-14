"""Report schedules (routes/reports.py, services/report_schedules.py): CRUD in
the caller's group, run now, and the scheduler claiming each due run once."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select, update

from app.api.routes import reports
from app.core.database import get_db
from app.core.deps import get_current_user
from app.models.models import ReportRun, ReportSchedule
from app.services import report_schedules


def _person(group="blue"):
    return SimpleNamespace(id=uuid4(), username=f"ana-{group}", group_id=group,
                           role=SimpleNamespace(name="analyst", permissions=[SimpleNamespace(name=p)
                                                                             for p in ("alerts:read", "alerts:update")]))


@pytest.fixture
async def env(evidence_api, monkeypatch):
    async def database():
        async with evidence_api.sessions() as db:
            yield db

    async def no_audit(*a, **kw):
        return None
    monkeypatch.setattr(reports, "audit_log", no_audit)
    app = FastAPI()
    app.include_router(reports.router)
    app.dependency_overrides[get_db] = database
    evidence_api.user = _person()
    app.dependency_overrides[get_current_user] = lambda: evidence_api.user
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        evidence_api.api = client
        yield evidence_api


WEEKLY = {"name": "Monday digest", "cadence": "weekly", "weekday": 0, "hour": 7, "tz": "Asia/Jakarta",
          "language": "English", "use_ai": False}


async def test_schedule_crud_stays_in_the_group(env):
    created = await env.api.post("/api/reports/schedules", json=WEEKLY)
    assert created.status_code == 201, created.text
    s = created.json()
    assert s["description"] == "Every Monday at 07:00, covering the 7 days before"
    assert datetime.fromisoformat(s["next_run_at"]) > datetime.now(timezone.utc)

    off = await env.api.patch(f"/api/reports/schedules/{s['id']}", json={"is_enabled": False})
    assert off.json()["is_enabled"] is False and off.json()["next_run_at"] is None
    assert (await env.api.post("/api/reports/schedules", json={**WEEKLY, "tz": "Mars/Base"})).status_code == 422
    assert (await env.api.post("/api/reports/schedules", json={**WEEKLY, "day_of_month": 31})).status_code == 422

    env.user = _person("red")
    assert (await env.api.get("/api/reports/schedules")).json() == []
    assert (await env.api.delete(f"/api/reports/schedules/{s['id']}")).status_code == 404
    env.user = _person("blue")
    assert (await env.api.delete(f"/api/reports/schedules/{s['id']}")).status_code == 204
    assert (await env.api.get("/api/reports/schedules")).json() == []


async def test_run_now_adds_a_report_to_the_history(env):
    s = (await env.api.post("/api/reports/schedules", json=WEEKLY)).json()
    ran = await env.api.post(f"/api/reports/schedules/{s['id']}/run")
    assert ran.status_code == 200, ran.text
    history = (await env.api.get("/api/reports/history")).json()
    assert [h["id"] for h in history] == [ran.json()["report_id"]]
    assert history[0]["created_by_name"] == "Schedule · Monday digest"
    assert ran.json()["next_run_at"] == s["next_run_at"]  # the timetable is unchanged


async def test_scheduler_claims_a_due_run_once(env):
    s = (await env.api.post("/api/reports/schedules", json=WEEKLY)).json()
    due = datetime.now(timezone.utc) - timedelta(minutes=1)
    async with env.sessions() as db:
        await db.execute(update(ReportSchedule).values(next_run_at=due))
        await db.commit()

    assert await report_schedules.run_due(env.sessions) == 1
    assert await report_schedules.run_due(env.sessions) == 0  # already moved forward
    async with env.sessions() as db:
        schedule = await db.get(ReportSchedule, s["id"])
        runs = (await db.execute(select(ReportRun))).scalars().all()
    assert len(runs) == 1 and schedule.last_report_id == runs[0].id and schedule.last_error is None
    assert schedule.next_run_at > datetime.now(timezone.utc)


async def test_a_failing_run_is_recorded_and_the_timetable_moves_on(env, monkeypatch):
    s = (await env.api.post("/api/reports/schedules", json=WEEKLY)).json()

    async def broken(*a, **kw):
        raise RuntimeError("renderer crashed")
    monkeypatch.setattr(report_schedules, "build_report", broken)
    ran = await env.api.post(f"/api/reports/schedules/{s['id']}/run")
    assert ran.status_code == 502 and "renderer crashed" in ran.json()["detail"]
    listed = (await env.api.get("/api/reports/schedules")).json()[0]
    assert listed["last_error"] == "renderer crashed" and listed["last_report_id"] is None
