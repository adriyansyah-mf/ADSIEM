# tests/server-api/test_shift_roster.int.py
"""Shift hours and roster (routes/shifts.py, worker/shifts.py) and their effect
on case auto-assignment: with a roster, only analysts on shift get new cases."""
import asyncio
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import func, select

from app.api.routes import case_assignment, cases, shifts as shifts_route
from app.core.database import get_db
from app.core.deps import get_current_user
from app.models import models
from worker import shifts

MONDAY = date(2026, 11, 30)


@pytest.fixture(autouse=True)
def _current_event_loop(event_loop):
    asyncio.set_event_loop(event_loop)
    yield


@pytest.fixture
async def roster_env(evidence_api, monkeypatch):
    """Blue: ana (analyst, 2 open cases), budi (analyst, none), dodi (viewer),
    root (settings admin, not an analyst). Red: eko."""
    env = evidence_api
    now = datetime.now(timezone.utc)
    async with env.sessions() as db:
        manage = models.Permission(name="cases:manage")
        settings = models.Permission(name="settings:manage")
        analyst = models.Role(name="analyst", permissions=[manage])
        admin = models.Role(name="admin", permissions=[settings])
        viewer = models.Role(name="viewer")
        db.add_all([manage, settings, analyst, admin, viewer, models.PlatformSetting(key="case_auto_assign", value="true")])
        await db.flush()
        users = {}
        for name, role, group in (("ana", analyst, "blue"), ("budi", analyst, "blue"), ("dodi", viewer, "blue"),
                                  ("root", admin, "blue"), ("eko", analyst, "red")):
            u = models.User(username=name, email=f"{name}@example.test", password_hash="x", role_id=role.id,
                            group_id=group, is_active=True, available=True)
            db.add(u)
            await db.flush()
            users[name] = u.id
        for i in range(2):
            db.add(models.Case(title=f"old {i}", status="open", group_id="blue", assignee_id=users["ana"],
                               created_at=now - timedelta(days=2 - i)))
        await db.commit()

    async def audit(*a, **kw):
        env.audits.append(a)

    monkeypatch.setattr(cases, "audit_log", audit)
    monkeypatch.setattr(case_assignment, "audit_log", audit)
    monkeypatch.setattr(shifts_route, "audit_log", audit)

    clock = {"now": datetime(MONDAY.year, MONDAY.month, MONDAY.day, 10, 0)}
    monkeypatch.setattr(shifts, "local_now", lambda tz_name, now=None: clock["now"])

    def act_as(name: str):
        perms = {"root": ["settings:manage"], "dodi": []}.get(name, ["cases:manage"])
        role = {"root": "admin", "dodi": "viewer"}.get(name, "analyst")
        env.user = SimpleNamespace(id=users[name], username=name, group_id="red" if name == "eko" else "blue",
                                   available=True, role=SimpleNamespace(name=role,
                                   permissions=[SimpleNamespace(name=p) for p in perms]))

    def at(hour: int, day: date = MONDAY):
        clock["now"] = datetime(day.year, day.month, day.day, hour, 0)

    async def database():
        async with env.sessions() as db:
            yield db

    app = FastAPI()
    for router in (cases.router, case_assignment.router, shifts_route.router):
        app.include_router(router)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: env.user
    act_as("root")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        env.client, env.users, env.act_as, env.at = client, users, act_as, at
        yield env


async def _define(env, *hours):
    """hours: (name, start, end) ... returns {name: id}."""
    r = await env.client.put("/api/shifts/definitions", json={
        "shifts": [{"name": n, "start": s, "end": e} for n, s, e in hours]})
    assert r.status_code == 200, r.text
    return {s["name"]: s["id"] for s in r.json()["shifts"]}


async def _roster(env, weekly=(), dates=()):
    r = await env.client.put("/api/shifts/roster", json={
        "weekly": [{"user_id": str(env.users[u]), "weekday": d, "shift_id": s} for u, d, s in weekly],
        "dates": [{"user_id": str(env.users[u]), "on_date": on.isoformat(), "shift_id": s} for u, on, s in dates]})
    assert r.status_code == 200, r.text
    return r.json()


async def _new_case(env, title: str) -> dict:
    env.act_as("ana")
    r = await env.client.post("/api/cases", json={"title": title, "severity": "high"})
    assert r.status_code == 201, r.text
    env.act_as("root")
    return r.json()


def _everyday(user, shift_id):
    return [(user, d, shift_id) for d in range(7)]


async def test_no_roster_leaves_assignment_unchanged(roster_env):
    env = roster_env
    r = await env.client.get("/api/shifts")
    body = r.json()
    assert r.status_code == 200 and body["roster_active"] is False and body["shifts"] == []
    assert body["timezone"] == "Asia/Jakarta"
    assert {p["username"] for p in body["people"]} == {"ana", "budi"}   # analysts only
    assert (await _new_case(env, "no roster"))["assignee_id"] == str(env.users["budi"])


async def test_only_analysts_on_shift_get_cases(roster_env):
    env = roster_env
    ids = await _define(env, ("day", "07:00", "15:00"), ("evening", "15:00", "23:00"))
    await _roster(env, weekly=_everyday("ana", ids["day"]) + _everyday("budi", ids["evening"]))

    env.at(10)   # ana is on; budi has fewer cases but is off shift
    assert (await _new_case(env, "morning"))["assignee_id"] == str(env.users["ana"])
    env.at(16)
    assert (await _new_case(env, "afternoon"))["assignee_id"] == str(env.users["budi"])
    env.at(3)    # nobody works 03:00
    assert (await _new_case(env, "small hours"))["assignee_id"] is None

    env.at(10)
    view = (await env.client.get("/api/shifts")).json()
    people = {p["username"]: p for p in view["people"]}
    assert view["roster_active"] is True
    assert people["ana"]["on_shift"] and people["ana"]["current_shift"] == "day"
    assert not people["budi"]["on_shift"] and people["budi"]["next_shift"]["name"] == "evening"
    env.act_as("ana")   # the panel needs cases:manage, which root (settings only) lacks
    r = await env.client.get("/api/case-assignment")
    assert r.status_code == 200, r.text
    panel = r.json()
    assert {a["username"]: a["on_shift"] for a in panel["analysts"]} == {"ana": True, "budi": False}
    assert panel["next_user_id"] == str(env.users["ana"])


async def test_an_overnight_shift_and_a_day_off(roster_env):
    env = roster_env
    ids = await _define(env, ("day", "07:00", "15:00"), ("night", "23:00", "07:00"))
    await _roster(env, weekly=_everyday("ana", ids["day"]) + _everyday("budi", ids["night"]),
                  dates=[("ana", MONDAY, None)])   # ana is off on Monday
    env.at(10)
    assert (await _new_case(env, "ana off"))["assignee_id"] is None
    env.at(2, MONDAY + timedelta(days=1))          # Tuesday 02:00: budi's Monday night
    assert (await _new_case(env, "night"))["assignee_id"] == str(env.users["budi"])
    env.at(10, MONDAY + timedelta(days=1))         # Tuesday: ana is back
    assert (await _new_case(env, "tuesday"))["assignee_id"] == str(env.users["ana"])


async def test_away_still_beats_shift(roster_env):
    env = roster_env
    ids = await _define(env, ("day", "07:00", "15:00"))
    await _roster(env, weekly=_everyday("ana", ids["day"]) + _everyday("budi", ids["day"]))
    async with env.sessions() as db:
        (await db.get(models.User, env.users["budi"])).available = False
        await db.commit()
    assert (await _new_case(env, "budi away"))["assignee_id"] == str(env.users["ana"])


async def test_definition_rules(roster_env):
    env = roster_env
    put = lambda body: env.client.put("/api/shifts/definitions", json=body)
    assert (await put({"shifts": [{"name": "a", "start": "07:00", "end": "15:00"},
                                  {"name": "A", "start": "15:00", "end": "23:00"}]})).status_code == 422
    assert (await put({"shifts": [{"name": "a", "start": "07:00", "end": "07:00"}]})).status_code == 422
    assert (await put({"timezone": "Mars/Olympus", "shifts": []})).status_code == 422

    ids = await _define(env, ("day", "07:00", "15:00"), ("night", "23:00", "07:00"))
    body = (await put({"timezone": "Asia/Makassar", "shifts": [
        {"id": ids["night"], "name": "day", "start": "07:00", "end": "15:00"},      # a rename that swaps names
        {"id": ids["day"], "name": "night", "start": "23:00", "end": "07:00"}]})).json()
    assert body["timezone"] == "Asia/Makassar"
    assert [(s["name"], s["overnight"]) for s in body["shifts"]] == [("day", False), ("night", True)]
    assert (await put({"shifts": [{"id": "00000000-0000-0000-0000-000000000001", "name": "x",
                                   "start": "01:00", "end": "02:00"}]})).status_code == 404


async def test_deleting_a_shift_drops_its_roster_rows(roster_env):
    env = roster_env
    ids = await _define(env, ("day", "07:00", "15:00"), ("night", "23:00", "07:00"))
    await _roster(env, weekly=_everyday("ana", ids["day"]) + _everyday("budi", ids["night"]))
    await env.client.put("/api/shifts/definitions", json={
        "shifts": [{"id": ids["day"], "name": "day", "start": "07:00", "end": "15:00"}]})
    async with env.sessions() as db:
        left = (await db.execute(select(func.count()).select_from(models.ShiftAssignment))).scalar()
    assert left == 7   # only ana's


async def test_roster_validation_and_permissions(roster_env):
    env = roster_env
    ids = await _define(env, ("day", "07:00", "15:00"))
    put = lambda weekly=(), dates=(): env.client.put("/api/shifts/roster", json={
        "weekly": [{"user_id": str(env.users[u]), "weekday": d, "shift_id": s} for u, d, s in weekly],
        "dates": [{"user_id": str(env.users[u]), "on_date": on.isoformat(), "shift_id": s} for u, on, s in dates]})
    assert (await put(weekly=[("dodi", 0, ids["day"])])).status_code == 422      # not an analyst
    assert (await put(weekly=[("eko", 0, ids["day"])])).status_code == 422       # another group
    assert (await put(weekly=[("ana", 0, ids["day"]), ("ana", 0, ids["day"])])).status_code == 422
    assert (await put(weekly=[("ana", 0, "00000000-0000-0000-0000-000000000001")])).status_code == 422
    assert (await put(dates=[("ana", MONDAY, None), ("ana", MONDAY, None)])).status_code == 422

    env.act_as("ana")   # an analyst reads the roster, cannot change it
    assert (await env.client.get("/api/shifts")).status_code == 200
    assert (await put(weekly=[("ana", 0, ids["day"])])).status_code == 403
    assert (await env.client.put("/api/shifts/definitions", json={"shifts": []})).status_code == 403
    assert (await env.client.get("/api/shifts", params={"group": "red"})).status_code == 404
    assert any("shift_definitions_updated" in a for a in env.audits)
