# tests/server-api/test_benign_learning.int.py
"""Benign patterns learned from false-positive alerts, against a real Postgres:
the learner, the decision routes and the hints an approved pattern gives.

Needs TEST_DATABASE_URL and DATABASE_URL pointing at the same database."""
import asyncio
import os
import uuid
from types import SimpleNamespace

import pytest

DB_URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL or os.environ.get("DATABASE_URL") != DB_URL,
                                reason="needs TEST_DATABASE_URL (= DATABASE_URL), Postgres with pgvector")

_LOOP = asyncio.new_event_loop()


def _run(coro):
    return _LOOP.run_until_complete(coro)


@pytest.fixture(scope="module")
def env():
    from sqlalchemy import text

    from app.core.database import Base, engine
    import app.models.models  # noqa: F401

    async def setup():
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
            await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
            await conn.run_sync(Base.metadata.create_all)
    _run(setup())
    yield
    _run(engine.dispose())


@pytest.fixture(autouse=True)
def clean(env):
    from sqlalchemy import delete

    from app.core.database import AsyncSessionLocal
    from app.models.models import Alert, BenignPattern, Case, Rule

    async def go():
        async with AsyncSessionLocal() as db:
            for m in (BenignPattern, Case, Alert, Rule):
                await db.execute(delete(m))
            await db.commit()
    _run(go())


DOCS: dict[str, dict] = {}


async def _get_log(doc_id):
    return DOCS.get(doc_id)


def _rule(title="YARA Rule Matched On Endpoint"):
    from app.core.database import AsyncSessionLocal
    from app.models.models import Rule

    async def go():
        async with AsyncSessionLocal() as db:
            r = Rule(title=title, content="x")
            db.add(r)
            await db.commit()
            return r.id
    return _run(go())


def _alert(rule_id, path, *, status="false_positive", group="blue", host="web01"):
    from app.core.database import AsyncSessionLocal
    from app.models.models import Alert
    ev = uuid.uuid4()
    DOCS[str(ev)] = {"decoded_fields": {"file.path": path}}

    async def go():
        async with AsyncSessionLocal() as db:
            a = Alert(title="match", severity="high", status=status, rule_id=rule_id, event_id=ev,
                      group_id=group, hostname=host)
            db.add(a)
            await db.commit()
            return a.id
    return _run(go())


def _learn(group=None):
    from app.core.database import AsyncSessionLocal
    from app.services import benign_learning

    async def go():
        async with AsyncSessionLocal() as db:
            return await benign_learning.learn(db, group_id=group, get_log=_get_log)
    return _run(go())


def _patterns():
    from sqlalchemy import select

    from app.core.database import AsyncSessionLocal
    from app.models.models import BenignPattern

    async def go():
        async with AsyncSessionLocal() as db:
            return (await db.execute(select(BenignPattern).order_by(BenignPattern.pattern))).scalars().all()
    return _run(go())


def _user(group="blue"):
    from app.core.database import AsyncSessionLocal
    from app.models.models import Role, User

    async def go():
        async with AsyncSessionLocal() as db:
            role = Role(name=f"r-{uuid.uuid4().hex[:6]}")
            db.add(role)
            await db.flush()
            u = User(username=f"u-{uuid.uuid4().hex[:6]}", email=f"{uuid.uuid4().hex}@x", password_hash="x",
                     role_id=role.id, group_id=group)
            db.add(u)
            await db.commit()
            return u.id
    return SimpleNamespace(id=_run(go()), username="ana", email="ana@x", group_id=group,
                           role=SimpleNamespace(name="analyst", permissions=[]))


def _route(fn, *args, group_filter="blue", **kw):
    from fastapi import HTTPException

    from app.core.database import AsyncSessionLocal

    async def go():
        async with AsyncSessionLocal() as db:
            try:
                return 200, await fn(*args, db=db, group_filter=group_filter, **kw)
            except HTTPException as exc:
                return exc.status_code, exc.detail
    return _run(go())


def _decide(pid, decision, user, group_filter="blue"):
    from app.api.routes import benign_patterns as routes
    return _route(routes.decide, str(pid), routes.DecisionIn(decision=decision, note="checked"),
                  user=user, group_filter=group_filter)


# ---- the learner -------------------------------------------------------------

def test_two_false_positives_in_one_folder_are_proposed_once():
    rule = _rule()
    _alert(rule, "/opt/acme/cache/111111/a.dat", host="web01")
    _alert(rule, "/opt/acme/cache/222222/b.dat", host="db01")
    _alert(rule, "/opt/acme/cache/333333/c.dat", status="acknowledged")  # not marked false positive
    out = _learn()
    assert (out["busy"], out["alerts"], out["proposed"], out["updated"]) == (False, 2, 1, 0)
    [p] = _patterns()
    assert (p.pattern, p.status, p.alert_count, p.host_count, p.group_id, p.rule_id) == (
        "/opt/acme/cache/*/*.dat", "proposed", 2, 2, "blue", rule)
    assert p.rule_title == "YARA Rule Matched On Endpoint" and len(p.samples) == 2

    _alert(rule, "/opt/acme/cache/444444/d.dat", host="app01")
    out = _learn()
    assert (out["proposed"], out["updated"]) == (0, 1)
    [p] = _patterns()
    assert (p.alert_count, p.host_count) == (3, 3)


def test_a_rejected_pattern_is_never_proposed_again_and_an_approved_one_keeps_its_counts():
    rule = _rule()
    _alert(rule, "/opt/acme/cache/a.dat")
    _alert(rule, "/opt/acme/cache/b.dat")
    _learn()
    [p] = _patterns()
    assert _decide(p.id, "reject", _user())[0] == 200
    _alert(rule, "/opt/acme/cache/c.dat")
    assert _learn()["proposed"] == 0
    [p] = _patterns()
    assert (p.status, p.alert_count) == ("rejected", 2)


def test_learning_one_group_leaves_the_others_and_unsafe_folders_are_skipped():
    rule = _rule()
    _alert(rule, "/opt/acme/cache/a.dat", group="red")
    _alert(rule, "/opt/acme/cache/b.dat", group="red")
    _alert(rule, "/var/www/html/a.dat")
    _alert(rule, "/var/www/html/b.dat")
    assert _learn("blue")["proposed"] == 0
    assert _patterns() == []
    assert _learn()["proposed"] == 1
    assert [(p.group_id, p.pattern) for p in _patterns()] == [("red", "/opt/acme/cache/*.dat")]


def test_a_missing_event_does_not_stop_learning():
    rule = _rule()
    _alert(rule, "/opt/acme/cache/a.dat")
    _alert(rule, "/opt/acme/cache/b.dat")
    gone = _alert(rule, "/opt/acme/cache/c.dat")

    async def flaky(doc_id):
        if doc_id == next(k for k, v in DOCS.items() if v["decoded_fields"]["file.path"].endswith("c.dat")):
            raise RuntimeError("es down")
        return DOCS.get(doc_id)
    from app.core.database import AsyncSessionLocal
    from app.services import benign_learning

    async def go():
        async with AsyncSessionLocal() as db:
            return await benign_learning.learn(db, get_log=flaky)
    assert gone and _run(go())["proposed"] == 1


def test_two_replicas_never_learn_at_once():
    from sqlalchemy import text

    from app.core.database import AsyncSessionLocal

    async def go():
        async with AsyncSessionLocal() as holder:
            await holder.execute(text("SELECT pg_advisory_xact_lock(hashtextextended('benign-learning', 0))"))
            async with AsyncSessionLocal() as db:
                from app.services import benign_learning
                return await benign_learning.learn(db, get_log=_get_log)
    assert _run(go())["busy"] is True


# ---- decisions ---------------------------------------------------------------

def _proposed(group="blue"):
    rule = _rule()
    _alert(rule, "/opt/acme/cache/a.dat", group=group)
    _alert(rule, "/opt/acme/cache/b.dat", group=group)
    _learn()
    return rule, _patterns()[0]


def test_approve_then_revoke_and_every_other_move_is_refused():
    _, p = _proposed()
    user = _user()
    status, out = _decide(p.id, "approve", user)
    assert status == 200 and out["status"] == "approved" and out["decided_by"] == "ana@x"
    assert out["decision_note"] == "checked"
    assert _decide(p.id, "approve", user)[0] == 409
    assert _decide(p.id, "reject", user)[0] == 409
    assert _decide(p.id, "revoke", user)[1]["status"] == "revoked"
    assert _decide(p.id, "approve", user)[0] == 409


def test_another_groups_pattern_is_not_found():
    _, p = _proposed(group="red")
    assert _decide(p.id, "approve", _user())[0] == 404
    assert _decide(uuid.uuid4(), "approve", _user())[0] == 404
    assert _decide("not-a-uuid", "approve", _user())[0] == 404
    assert _decide(p.id, "approve", _user(), group_filter=None)[0] == 200  # superadmin


def test_an_unsafe_pattern_cannot_be_approved_even_if_it_is_in_the_table():
    from app.core.database import AsyncSessionLocal
    from app.models.models import BenignPattern
    rule = _rule()

    async def go():
        async with AsyncSessionLocal() as db:
            row = BenignPattern(group_id="blue", rule_id=rule, pattern="/var/www/html/*.dat", status="proposed")
            db.add(row)
            await db.commit()
            return row.id
    pid = _run(go())
    status, detail = _decide(pid, "approve", _user())
    assert status == 409 and "web_root" in detail


def test_list_shows_proposals_first_and_filters_by_status():
    from app.api.routes import benign_patterns as routes
    _, p1 = _proposed()
    rule = _rule("Other rule")
    _alert(rule, "/opt/other/cache/a.idx")
    _alert(rule, "/opt/other/cache/b.idx")
    _learn()
    _decide(p1.id, "approve", _user())
    status, out = _route(routes.list_patterns, _=None)
    assert status == 200
    assert [i["status"] for i in out["items"]] == ["proposed", "approved"]
    assert out["items"][0]["samples"] and out["items"][0]["unsafe_reason"] is None
    status, out = _route(routes.list_patterns, _=None, status="approved")
    assert [i["pattern"] for i in out["items"]] == ["/opt/acme/cache/*.dat"]
    assert _route(routes.list_patterns, _=None, group_filter="red")[1]["items"] == []


# ---- what an approved pattern does -------------------------------------------

def _hints(alert_id, group="blue"):
    from app.core.database import AsyncSessionLocal
    from app.services.benign_context import hints_for_case

    async def go():
        async with AsyncSessionLocal() as db:
            return await hints_for_case(db, SimpleNamespace(alert_id=alert_id, group_id=group), None,
                                        get_log=_get_log)
    return _run(go())


def test_only_an_approved_pattern_of_the_alerts_rule_and_group_gives_a_hint():
    rule, p = _proposed()
    new = _alert(rule, "/opt/acme/cache/z.dat", status="new")
    assert _hints(new) == []  # proposed: nothing yet
    _decide(p.id, "approve", _user())
    [h] = _hints(new)
    assert (h["kind"], h["pattern"], h["pattern_id"]) == ("analyst_approved", "/opt/acme/cache/*.dat", str(p.id))
    assert _hints(_alert(_rule("Another rule"), "/opt/acme/cache/z.dat", status="new")) == []
    assert _hints(_alert(rule, "/opt/acme/cache/z.dat", status="new", group="red"), group="red") == []
    _decide(p.id, "revoke", _user())
    assert _hints(new) == []
