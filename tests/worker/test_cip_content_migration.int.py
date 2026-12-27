# tests/worker/test_cip_content_migration.int.py
"""Startup migration that adds the Central Intel provenance columns (source, external_id,
upstream_hash) to decoders and yara_rules. Needs TEST_DATABASE_URL naming a disposable
PostgreSQL; the two tables are dropped and recreated for each test."""
import os

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from app.models.models import Decoder, YaraRule

NEW_COLUMNS = {"source", "external_id", "upstream_hash"}
TABLES = {"decoders": Decoder.__table__, "yara_rules": YaraRule.__table__}
# the two tables as an upgraded database has them: without the new columns
OLD_DDL = {
    "decoders": """CREATE TABLE decoders (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name varchar(255) UNIQUE NOT NULL,
        log_type varchar(100) NOT NULL, content text NOT NULL, priority integer NOT NULL DEFAULT 100,
        is_enabled boolean NOT NULL DEFAULT true, created_at timestamptz, updated_at timestamptz)""",
    "yara_rules": """CREATE TABLE yara_rules (
        id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name varchar(255) UNIQUE NOT NULL,
        description text, content text NOT NULL, is_enabled boolean NOT NULL DEFAULT true,
        created_at timestamptz NOT NULL DEFAULT now())""",
}
INSERT = {
    "decoders": "INSERT INTO decoders (name, log_type, content) VALUES (:name, 'syslog', 'x')",
    "yara_rules": "INSERT INTO yara_rules (name, content) VALUES (:name, 'rule a { condition: true }')",
}
CIP_INSERT = {
    "decoders": "INSERT INTO decoders (name, log_type, content, source, external_id) VALUES (:name, 'syslog', 'x', :source, :ext)",
    "yara_rules": "INSERT INTO yara_rules (name, content, source, external_id) VALUES (:name, 'rule a { condition: true }', :source, :ext)",
}


@pytest.fixture
async def engine(monkeypatch):
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("needs disposable PostgreSQL TEST_DATABASE_URL")
    eng = create_async_engine(url, poolclass=NullPool)
    async with eng.begin() as conn:
        for name in TABLES:
            await conn.execute(text(f'DROP TABLE IF EXISTS "{name}" CASCADE'))
            await conn.execute(text(OLD_DDL[name]))
            await conn.execute(text(INSERT[name]), {"name": "legacy"})
    global _ENGINE
    _ENGINE = eng
    try:
        yield eng
    finally:
        _ENGINE = None
        await eng.dispose()


_ENGINE = None


async def migrate():
    # app.core.cip_migrations, not app.main: importing the whole API in the worker test process
    # registers its Prometheus metrics a second time.
    from app.core.cip_migrations import migrate_content_source_columns
    await migrate_content_source_columns(_ENGINE)


async def columns(engine, table):
    async with engine.connect() as conn:
        rows = await conn.execute(text(
            "SELECT column_name, data_type, is_nullable FROM information_schema.columns WHERE table_name = :t"), {"t": table})
        return {r[0]: (r[1], r[2]) for r in rows}


@pytest.mark.parametrize("table", list(TABLES))
async def test_columns_added_and_existing_rows_have_null_source(engine, table):
    assert not NEW_COLUMNS & set(await columns(engine, table))
    await migrate()
    cols = await columns(engine, table)
    for name in NEW_COLUMNS:
        assert cols[name] == ("text", "YES")
    async with engine.connect() as conn:
        row = (await conn.execute(text(f"SELECT source, external_id, upstream_hash FROM {table} WHERE name = 'legacy'"))).one()
    assert row == (None, None, None)


@pytest.mark.parametrize("table", list(TABLES))
async def test_migration_is_idempotent(engine, table):
    await migrate()
    await migrate()
    assert NEW_COLUMNS <= set(await columns(engine, table))


@pytest.mark.parametrize("table", list(TABLES))
async def test_partial_unique_index_on_cip_rows_only(engine, table):
    await migrate()
    async with engine.begin() as conn:
        await conn.execute(text(CIP_INSERT[table]), {"name": "a", "source": "cip", "ext": "cip-1"})
        # same external_id, different source: allowed
        await conn.execute(text(CIP_INSERT[table]), {"name": "b", "source": "other", "ext": "cip-1"})
        # NULL source duplicates: allowed
        await conn.execute(text(CIP_INSERT[table]), {"name": "c", "source": None, "ext": "cip-1"})
        await conn.execute(text(CIP_INSERT[table]), {"name": "d", "source": None, "ext": "cip-1"})
    with pytest.raises(IntegrityError):
        async with engine.begin() as conn:
            await conn.execute(text(CIP_INSERT[table]), {"name": "e", "source": "cip", "ext": "cip-1"})


async def test_decoder_name_stays_globally_unique(engine):
    await migrate()
    with pytest.raises(IntegrityError):
        async with engine.begin() as conn:
            await conn.execute(text(CIP_INSERT["decoders"]), {"name": "legacy", "source": "cip", "ext": "cip-9"})


def test_models_declare_the_columns():
    for table in TABLES.values():
        for name in NEW_COLUMNS:
            assert name in table.c
