# tests/server-api/test_case_auto_assign.int.py
"""Case auto-assignment (worker/case_assign.py): a new case goes to the
available analyst of its group with the fewest open cases, ties to the one
whose newest open case is oldest; nothing changes while the setting is off."""
import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select

from app.api.routes import case_assignment, cases
from app.core.database import get_db
from app.core.deps import get_current_user
from app.models import models
from worker import case_assign


@pytest.fixture(autouse=True)
def _current_event_loop(event_loop):
    asyncio.set_event_loop(event_loop)
    yield


async def _setting(env, value: str) -> None:
    async with env.sessions() as db:
        row = await db.get(models.PlatformSetting, "case_auto_assign")
        if row is None:
            db.add(models.PlatformSetting(key="case_auto_assign", value=value))
        else:
            row.value = value
        await db.commit()


@pytest.fixture
async def team(evidence_api, monkeypatch):
    """Blue: ana (analyst, 2 open cases), budi (analyst, 1 resolved case),
    citra (analyst, away), dodi (viewer), fajar (analyst, inactive). Red: eko."""
    env = evidence_api
    now = datetime.now(timezone.utc)
    async with env.sessions() as db:
        manage = models.Permission(name="cases:manage")
        analyst = models.Role(name="analyst", permissions=[manage])
        viewer = models.Role(name="viewer")
        db.add_all([manage, analyst, viewer])
        await db.flush()
        users = {}
        for name, role, group, active, available in (
                ("ana", analyst, "blue", True, True), ("budi", analyst, "blue", True, True),
                ("citra", analyst, "blue", True, False), ("dodi", viewer, "blue", True, True),
                ("fajar", analyst, "blue", False, True), ("eko", analyst, "red", True, True)):
            u = models.User(username=name, email=f"{name}@example.test", password_hash="x", role_id=role.id,
                            group_id=group, is_active=active, available=available)
            db.add(u)
            await db.flush()
            users[name] = u.id
        for i, (who, status) in enumerate((("ana", "open"), ("ana", "in_review"), ("budi", "resolved"))):
            db.add(models.Case(title=f"old {i}", status=status, group_id="blue", assignee_id=users[who],
                               created_at=now - timedelta(days=3 - i)))
        await db.commit()

    async def audit(*a, **kw):
        env.audits.append(a)

    monkeypatch.setattr(cases, "audit_log", audit)
    monkeypatch.setattr(case_assignment, "audit_log", audit)

    def act_as(name: str):
        env.user = SimpleNamespace(id=users[name], username=name, group_id="blue", available=name != "citra",
                                   role=SimpleNamespace(name="analyst", permissions=[SimpleNamespace(name="cases:manage")]))

    async def database():
        async with env.sessions() as db:
            yield db

    app = FastAPI()
    app.include_router(cases.router)
    app.include_router(case_assignment.router)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: env.user
    act_as("ana")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        env.client, env.users, env.act_as = client, users, act_as
        yield env


async def _new_case(env, title: str) -> dict:
    r = await env.client.post("/api/cases", json={"title": title, "severity": "high"})
    assert r.status_code == 201, r.text
    return r.json()


async def test_off_by_default_leaves_cases_unassigned(team):
    case = await _new_case(team, "while off")
    assert case["assignee_id"] is None
    await _setting(team, "false")
    assert (await _new_case(team, "still off"))["assignee_id"] is None


async def test_new_cases_go_to_the_least_loaded_available_analyst(team):
    await _setting(team, "true")
    u = {k: str(v) for k, v in team.users.items()}

    # budi: no open case (resolved ones do not count); citra away, dodi no permission,
    # fajar inactive, eko another group
    first = await _new_case(team, "first")
    assert first["assignee_id"] == u["budi"]
    assert any("Auto-assigned to **budi**" in n["content"] and "no other open cases" in n["content"]
               for n in first["notes"])
    assert (await _new_case(team, "second"))["assignee_id"] == u["budi"]  # 1 open vs ana's 2
    # 2 each: ana's newest open case is older than budi's
    assert (await _new_case(team, "third"))["assignee_id"] == u["ana"]

    r = await team.client.get("/api/case-assignment")
    assert r.status_code == 200
    body = r.json()
    assert body["enabled"] is True and body["group_id"] == "blue"
    loads = {a["username"]: (a["open_cases"], a["available"]) for a in body["analysts"]}
    assert loads == {"ana": (3, True), "budi": (2, True), "citra": (0, False)}
    assert body["next_user_id"] == u["budi"]


async def test_an_analyst_away_gets_nothing_until_back(team):
    await _setting(team, "true")
    u = {k: str(v) for k, v in team.users.items()}
    team.act_as("budi")
    r = await team.client.put("/api/case-assignment/me", json={"available": False})
    assert r.status_code == 200 and r.json() == {"available": False}
    assert any("availability_updated" in a for a in team.audits)  # audit_log(db, actor, action, ...)
    assert (await _new_case(team, "budi away"))["assignee_id"] == u["ana"]

    await team.client.put("/api/case-assignment/me", json={"available": True})
    assert (await _new_case(team, "budi back"))["assignee_id"] == u["budi"]


async def test_nobody_available_and_other_groups(team):
    await _setting(team, "true")
    async with team.sessions() as db:
        for name in ("ana", "budi"):
            (await db.get(models.User, team.users[name])).available = False
        await db.commit()
    assert (await _new_case(team, "nobody"))["assignee_id"] is None
    # red has eko only; blue's load is not red's
    async with team.sessions() as db:
        picked = await case_assign.pick(db, "red")
        assert picked is not None and picked.username == "eko"
        await db.rollback()
    # an analyst cannot read another group's workload
    r = await team.client.get("/api/case-assignment", params={"group": "red"})
    assert r.status_code == 404


async def test_ai_and_soar_cases_use_the_same_assignment(team):
    """The worker passes its own Case/CaseNote classes; any class with the
    same columns works."""
    await _setting(team, "true")
    async with team.sessions() as db:
        case = models.Case(title="[AI] from the worker", group_id="blue", created_by_ai=True)
        db.add(case)
        await db.flush()
        chosen = await case_assign.assign(db, case, models.CaseNote)
        await db.commit()
        assert chosen.username == "budi" and case.assignee_id == team.users["budi"]
        notes = (await db.execute(select(models.CaseNote).where(models.CaseNote.case_id == case.id))).scalars().all()
        assert [n.author_id for n in notes] == [None]
        # an assigned case is left alone
        assert await case_assign.assign(db, case, models.CaseNote) is None
