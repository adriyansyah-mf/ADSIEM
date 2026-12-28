# tests/server-api/test_autonomous_soc.int.py
"""Autonomous SOC settings, columns and migration against a real Postgres.

Needs TEST_DATABASE_URL and DATABASE_URL pointing at the same database
(app.core.database binds its engine from DATABASE_URL at import).
"""
import asyncio
import os

import pytest

DB_URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL or os.environ.get("DATABASE_URL") != DB_URL,
                                reason="needs TEST_DATABASE_URL (= DATABASE_URL), Postgres with pgvector")

_LOOP = asyncio.new_event_loop()


def _run(coro):
    return _LOOP.run_until_complete(coro)


NEW_COLUMNS = ("mode", "trigger_alert_id", "gate", "incident_report")
MAIN_PY = os.path.join(os.path.dirname(__file__), "..", "..", "server-api", "app", "main.py")


def _from_main(name):
    """A top-level function or assignment of app/main.py, evaluated on its own:
    importing app.main pulls in the whole web stack (slowapi, routers)."""
    import ast
    src = open(MAIN_PY, encoding="utf-8").read()
    for node in ast.parse(src).body:
        if (isinstance(node, (ast.AsyncFunctionDef, ast.FunctionDef)) and node.name == name) or (
                isinstance(node, ast.Assign) and getattr(node.targets[0], "id", None) == name):
            ns = {}
            from app.core.database import engine
            ns["engine"] = engine
            exec(compile(ast.Module([node], []), MAIN_PY, "exec"), ns)
            return ns[name]
    raise AssertionError(f"{name} not found in main.py")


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
def _clean_settings(env):
    from sqlalchemy import delete

    from app.core.database import AsyncSessionLocal
    from app.models.models import PlatformSetting

    async def go():
        async with AsyncSessionLocal() as db:
            await db.execute(delete(PlatformSetting))
            await db.commit()
    _run(go())


def _settings(**values):
    from app.core.database import AsyncSessionLocal
    from app.models.models import PlatformSetting
    from app.services.autonomous_soc import autonomous_settings

    async def go():
        async with AsyncSessionLocal() as db:
            for k, v in values.items():
                db.add(PlatformSetting(key=k, value=v))
            await db.commit()
            return await autonomous_settings(db)
    return _run(go())


def test_defaults_are_off_and_high():
    from app.services.autonomous_soc import AutoSettings
    assert _settings() == AutoSettings(False, "high")


def test_setting_true_enables_and_garbage_severity_falls_back_to_high():
    from app.services.autonomous_soc import AutoSettings
    assert _settings(ai_autonomous_soc_enabled="true", ai_autonomous_min_severity="medium") == AutoSettings(True, "medium")
    from sqlalchemy import delete

    from app.core.database import AsyncSessionLocal
    from app.models.models import PlatformSetting

    async def wipe():
        async with AsyncSessionLocal() as db:
            await db.execute(delete(PlatformSetting))
            await db.commit()
    _run(wipe())
    assert _settings(ai_autonomous_soc_enabled="TRUE", ai_autonomous_min_severity="bogus") == AutoSettings(True, "high")
    _run(wipe())
    assert _settings(ai_autonomous_soc_enabled="yes") == AutoSettings(False, "high")


def test_severity_at_least():
    from app.services.autonomous_soc import severity_at_least
    assert severity_at_least("high", "high")
    assert severity_at_least("critical", "high")
    assert not severity_at_least("medium", "high")
    assert not severity_at_least("nonsense", "info")
    assert not severity_at_least("", "info")


def test_new_columns_exist_with_defaults():
    from app.core.database import AsyncSessionLocal
    from app.models.models import Case, CaseInvestigation

    async def go():
        async with AsyncSessionLocal() as db:
            case = Case(title="c", severity="high", group_id="blue")
            db.add(case)
            await db.flush()
            inv = CaseInvestigation(case_id=case.id, group_id="blue", steps=[])
            db.add(inv)
            await db.commit()
            await db.refresh(inv)
            return inv.mode, inv.gate, inv.trigger_alert_id, inv.incident_report
    assert _run(go()) == ("manual", None, None, None)


def test_migration_adds_the_columns_to_an_existing_table():
    from sqlalchemy import text

    from app.core.database import engine
    _migrate_investigation_ledger_columns = _from_main("_migrate_investigation_ledger_columns")

    async def cols():
        async with engine.connect() as conn:
            rows = await conn.execute(text(
                "SELECT column_name FROM information_schema.columns WHERE table_name='case_investigations'"))
            return {r[0] for r in rows}

    async def go():
        async with engine.begin() as conn:
            for c in NEW_COLUMNS:
                await conn.execute(text(f"ALTER TABLE case_investigations DROP COLUMN {c}"))
        assert not set(NEW_COLUMNS) & await cols()
        await _migrate_investigation_ledger_columns()
        await _migrate_investigation_ledger_columns()  # idempotent
        return await cols()
    assert set(NEW_COLUMNS) <= _run(go())


def test_seed_list_has_both_settings_and_no_budget():
    import ast
    src = open(MAIN_PY, encoding="utf-8").read()
    seed = next(n.value for n in ast.parse(src).body
                if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) == "_DEFAULT_SETTINGS")
    # descriptions may be computed (names), so read only key/default/is_secret
    rows = {}
    for t in seed.elts:
        k = ast.literal_eval(t.elts[0])
        if k.startswith("ai_autonomous"):
            rows[k] = (k, ast.literal_eval(t.elts[1]), ast.literal_eval(t.elts[2]))
    assert rows["ai_autonomous_soc_enabled"][1:3] == ("false", False)
    assert rows["ai_autonomous_min_severity"][1:3] == ("high", False)
    assert set(rows) == {"ai_autonomous_soc_enabled", "ai_autonomous_min_severity"}  # no budget setting
