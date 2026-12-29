# tests/worker/test_autonomous_trigger.py
"""The worker queues an autonomous investigation after L1 triage.

is_candidate is pure. The rest runs against a real Postgres and needs
TEST_DATABASE_URL = DATABASE_URL (worker.database binds its engine at import)."""
import asyncio
import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest

from worker.autonomous_trigger import is_candidate


@pytest.mark.parametrize("verdict,expected", [
    ("escalate", True), ("create_case", True), ("monitor", False), ("false_positive", False), ("", False)])
def test_only_true_positive_or_unsure_verdicts_qualify(verdict, expected):
    assert is_candidate(verdict, "high", True, "high") is expected


def test_the_switch_must_be_on():
    assert not is_candidate("escalate", "critical", False, "high")


@pytest.mark.parametrize("severity,expected", [
    ("critical", True), ("high", True), ("medium", False), ("low", False), ("bogus", False), ("", False)])
def test_severity_must_reach_the_floor(severity, expected):
    assert is_candidate("escalate", severity, True, "high") is expected


def test_a_lower_floor_lets_medium_in_and_an_unknown_floor_means_high():
    assert is_candidate("escalate", "medium", True, "medium")
    assert not is_candidate("escalate", "medium", True, "bogus")
    assert is_candidate("escalate", "high", True, "bogus")


DB_URL = os.environ.get("TEST_DATABASE_URL")
needs_db = pytest.mark.skipif(not DB_URL or os.environ.get("DATABASE_URL") != DB_URL,
                              reason="needs TEST_DATABASE_URL (= DATABASE_URL), Postgres with pgvector")

_LOOP = asyncio.new_event_loop()


def _run(coro):
    return _LOOP.run_until_complete(coro)


@pytest.fixture(scope="module")
def db():
    from sqlalchemy import text

    from worker.database import engine
    from worker.models import Base

    async def setup():
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
            await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
            await conn.run_sync(Base.metadata.create_all)
    _run(setup())
    yield
    _run(engine.dispose())


@pytest.fixture
def settings(monkeypatch):
    values = {"ai_autonomous_soc_enabled": "true", "ai_autonomous_min_severity": "high"}

    async def get_setting(key, default=""):
        return values.get(key, default)
    from worker import autonomous_trigger
    monkeypatch.setattr(autonomous_trigger, "get_setting", get_setting)
    return values


def _case():
    from worker.database import AsyncSessionLocal
    from worker.models import Alert, Case

    async def go():
        async with AsyncSessionLocal() as s:
            alert = Alert(title="Reverse shell", severity="high", group_id="blue")
            s.add(alert)
            case = Case(title="web compromise?", severity="high", group_id="blue")
            s.add(case)
            await s.commit()
            return str(case.id), str(alert.id)
    return _run(go())


def _state(case_id, alert_id, verdict="escalate", severity="high"):
    return {"case_id": case_id, "alert_id": alert_id, "verdict": verdict, "severity": severity}


def _rows(case_id):
    from sqlalchemy import select

    from worker.database import AsyncSessionLocal
    from worker.models import CaseInvestigation

    async def go():
        async with AsyncSessionLocal() as s:
            return (await s.execute(select(CaseInvestigation).where(
                CaseInvestigation.case_id == uuid.UUID(case_id)))).scalars().all()
    return _run(go())


@needs_db
def test_enqueue_inserts_a_queued_autonomous_row(db, settings):
    from worker.autonomous_trigger import maybe_enqueue
    case_id, alert_id = _case()
    inv_id = _run(maybe_enqueue(_state(case_id, alert_id), "blue"))
    (row,) = _rows(case_id)
    assert row.id == inv_id
    assert (row.status, row.mode, row.group_id) == ("queued", "autonomous", "blue")
    assert str(row.trigger_alert_id) == alert_id
    assert (row.steps, row.budget_overrides, row.rounds_used, row.active_seconds, row.cancel_requested) == (
        [], {}, 0, 0.0, False)


@needs_db
def test_the_effective_severity_wins_over_the_alert_severity(db, settings):
    from worker.autonomous_trigger import maybe_enqueue
    case_id, alert_id = _case()
    state = _state(case_id, alert_id, severity="low") | {"effective_severity": "critical"}
    assert _run(maybe_enqueue(state, "blue")) is not None


@needs_db
def test_second_enqueue_for_the_same_case_within_24h_is_skipped(db, settings):
    from worker.autonomous_trigger import maybe_enqueue
    case_id, alert_id = _case()
    assert _run(maybe_enqueue(_state(case_id, alert_id), "blue")) is not None
    assert _run(maybe_enqueue(_state(case_id, alert_id), "blue")) is None
    assert len(_rows(case_id)) == 1


@needs_db
def test_a_finished_run_inside_24h_still_blocks_a_new_one(db, settings):
    from sqlalchemy import update

    from worker.autonomous_trigger import maybe_enqueue
    from worker.database import AsyncSessionLocal
    from worker.models import CaseInvestigation
    case_id, alert_id = _case()
    _run(maybe_enqueue(_state(case_id, alert_id), "blue"))

    async def finish():
        async with AsyncSessionLocal() as s:
            await s.execute(update(CaseInvestigation).values(status="finished"))
            await s.commit()
    _run(finish())
    assert _run(maybe_enqueue(_state(case_id, alert_id), "blue")) is None


def _close(status):
    """Every investigation so far ended like this."""
    from sqlalchemy import update

    from worker.database import AsyncSessionLocal
    from worker.models import CaseInvestigation

    async def go():
        async with AsyncSessionLocal() as s:
            await s.execute(update(CaseInvestigation).values(status=status))
            await s.commit()
    _run(go())


@needs_db
@pytest.mark.parametrize("status", ["cancelled", "error"])
def test_a_run_that_reached_no_result_does_not_block_a_new_one(db, settings, status):
    from worker.autonomous_trigger import maybe_enqueue
    case_id, alert_id = _case()
    first = _run(maybe_enqueue(_state(case_id, alert_id), "blue"))
    _close(status)
    second = _run(maybe_enqueue(_state(case_id, alert_id), "blue"))
    assert second is not None and second != first
    assert _run(maybe_enqueue(_state(case_id, alert_id), "blue")) is None  # the new one is queued


@needs_db
def test_at_most_three_autonomous_runs_per_case_in_24h_whatever_their_status(db, settings):
    """An outage that fails every run must not loop."""
    from worker.autonomous_trigger import MAX_PER_WINDOW, maybe_enqueue
    case_id, alert_id = _case()
    for _ in range(3):
        assert _run(maybe_enqueue(_state(case_id, alert_id), "blue")) is not None
        _close("error")
    assert MAX_PER_WINDOW == 3
    assert _run(maybe_enqueue(_state(case_id, alert_id), "blue")) is None
    assert len(_rows(case_id)) == 3
    other_case, other_alert = _case()
    assert _run(maybe_enqueue(_state(other_case, other_alert), "blue")) is not None


@needs_db
def test_enqueue_after_24h_is_allowed(db, settings):
    from sqlalchemy import update

    from worker.autonomous_trigger import maybe_enqueue
    from worker.database import AsyncSessionLocal
    from worker.models import CaseInvestigation
    case_id, alert_id = _case()
    first = _run(maybe_enqueue(_state(case_id, alert_id), "blue"))

    async def age():
        async with AsyncSessionLocal() as s:
            await s.execute(update(CaseInvestigation).where(CaseInvestigation.id == first).values(
                created_at=datetime.now(timezone.utc) - timedelta(hours=25)))
            await s.commit()
    _run(age())
    second = _run(maybe_enqueue(_state(case_id, alert_id), "blue"))
    assert second is not None and second != first
    assert len(_rows(case_id)) == 2


@needs_db
def test_a_manual_investigation_does_not_block_an_autonomous_one(db, settings):
    from worker.autonomous_trigger import maybe_enqueue
    from worker.database import AsyncSessionLocal
    from worker.models import CaseInvestigation
    case_id, alert_id = _case()

    async def manual():
        async with AsyncSessionLocal() as s:
            s.add(CaseInvestigation(case_id=uuid.UUID(case_id), group_id="blue", mode="manual"))
            await s.commit()
    _run(manual())
    assert _run(maybe_enqueue(_state(case_id, alert_id), "blue")) is not None


@needs_db
def test_two_concurrent_enqueues_for_one_case_insert_one_row(db, settings, monkeypatch):
    from worker import autonomous_trigger
    from worker.autonomous_trigger import maybe_enqueue
    real_factory = autonomous_trigger.AsyncSessionLocal

    class Slow:
        """Widens the gap between the 24 h check and the insert, so that without a per-case lock
        every caller passes the check before any of them inserts."""
        def __init__(self, inner):
            self._inner = inner

        async def __aenter__(self):
            self._session = await self._inner.__aenter__()
            return self

        async def __aexit__(self, *exc):
            return await self._inner.__aexit__(*exc)

        async def execute(self, stmt, *a, **k):
            out = await self._session.execute(stmt, *a, **k)
            if "FROM case_investigations" in str(stmt):
                await asyncio.sleep(0.3)
            return out

        def __getattr__(self, name):
            return getattr(self._session, name)
    monkeypatch.setattr(autonomous_trigger, "AsyncSessionLocal", lambda: Slow(real_factory()))
    case_id, alert_id = _case()

    async def both():
        return await asyncio.gather(*(maybe_enqueue(_state(case_id, alert_id), "blue") for _ in range(6)))
    results = _run(both())
    assert len([r for r in results if r is not None]) == 1
    assert len(_rows(case_id)) == 1


@needs_db
def test_switch_off_inserts_nothing(db, settings):
    from worker.autonomous_trigger import maybe_enqueue
    settings["ai_autonomous_soc_enabled"] = "false"
    case_id, alert_id = _case()
    assert _run(maybe_enqueue(_state(case_id, alert_id), "blue")) is None
    assert _rows(case_id) == []


@needs_db
@pytest.mark.parametrize("value", ["", "yes", "1", "garbage"])
def test_a_missing_or_garbage_switch_means_off(db, settings, value):
    from worker.autonomous_trigger import maybe_enqueue
    settings["ai_autonomous_soc_enabled"] = value
    case_id, alert_id = _case()
    assert _run(maybe_enqueue(_state(case_id, alert_id), "blue")) is None


@needs_db
def test_a_true_switch_in_any_case_with_spaces_is_on(db, settings):
    from worker.autonomous_trigger import maybe_enqueue
    settings["ai_autonomous_soc_enabled"] = " TRUE "
    case_id, alert_id = _case()
    assert _run(maybe_enqueue(_state(case_id, alert_id), "blue")) is not None


@needs_db
def test_a_verdict_that_does_not_qualify_inserts_nothing(db, settings):
    from worker.autonomous_trigger import maybe_enqueue
    case_id, alert_id = _case()
    assert _run(maybe_enqueue(_state(case_id, alert_id, verdict="monitor"), "blue")) is None
    assert _rows(case_id) == []


def test_database_error_is_swallowed(settings, monkeypatch):
    from worker import autonomous_trigger

    class Broken:
        def __call__(self):
            raise RuntimeError("database is down")
    monkeypatch.setattr(autonomous_trigger, "AsyncSessionLocal", Broken())
    assert _run(autonomous_trigger.maybe_enqueue(_state(str(uuid.uuid4()), str(uuid.uuid4())), "blue")) is None


def test_a_bad_state_is_swallowed(settings):
    from worker.autonomous_trigger import maybe_enqueue
    assert _run(maybe_enqueue(_state("not-a-uuid", "also-not"), "blue")) is None


def test_schedule_keeps_a_reference_until_the_task_is_done(settings, monkeypatch):
    from worker import autonomous_trigger

    async def go():
        gate = asyncio.Event()

        async def slow(state, group_id):
            await gate.wait()
        monkeypatch.setattr(autonomous_trigger, "maybe_enqueue", slow)
        task = autonomous_trigger.schedule_enqueue({"case_id": "c"}, "blue")
        assert task in autonomous_trigger._PENDING
        gate.set()
        await task
        await asyncio.sleep(0)
        assert task not in autonomous_trigger._PENDING
    _run(go())


def test_schedule_ignores_a_result_without_a_case(settings):
    from worker.autonomous_trigger import schedule_enqueue

    async def go():
        return [schedule_enqueue(x, "blue") for x in (None, "text", {}, {"case_id": None}, {"case_id": ""})]
    assert _run(go()) == [None] * 5
