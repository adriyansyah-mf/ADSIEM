"""The ADSIEM content connector against packages written by the CIP package code
(backend/crates/content, test `write_interop_packages`). Skipped unless CIP_INTEROP_DIR holds
that output and TEST_DATABASE_URL names a disposable PostgreSQL. Covers: testing channel, the
same objects promoted to stable, a new stable version, and an analyst edit that must survive."""
import base64
import json
import os
import pathlib
import uuid

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.database import Base
from app.models.models import CipConnection, CipContentState, Decoder, Rule, YaraRule
from worker import cip_content as cc

DIR = os.environ.get("CIP_INTEROP_DIR")
pytestmark = pytest.mark.skipif(
    not (DIR and os.environ.get("TEST_DATABASE_URL")), reason="needs CIP_INTEROP_DIR and TEST_DATABASE_URL"
)


def _tables():
    tables = {t.__table__ for t in (CipConnection, CipContentState, Decoder, Rule, YaraRule)}
    while True:
        dependencies = {fk.column.table for table in tables for fk in table.foreign_keys}
        if dependencies <= tables:
            return list(tables)
        tables |= dependencies


@pytest.fixture
async def sessions():
    engine = create_async_engine(os.environ["TEST_DATABASE_URL"])
    tables = _tables()
    async with engine.begin() as conn:
        for t in tables:
            await conn.execute(text(f'DROP TABLE IF EXISTS "{t.name}" CASCADE'))
        await conn.run_sync(lambda c: Base.metadata.create_all(c, tables=tables))
    maker = async_sessionmaker(engine, expire_on_commit=False)
    async with maker() as db:
        db.add(CipConnection(id=1, cip_url="https://cip.example.com", installation_id=uuid.uuid4(),
                             private_key=base64.b64encode(b"\x01" * 32).decode(), counter=0, status="connected"))
        await db.commit()
    yield maker
    await engine.dispose()


@pytest.fixture(autouse=True)
def yara_ok(monkeypatch):
    # The worker image has no yaracheck yet (a known gap); the signature and layout are what
    # this test is about, so the YARA compile step is stubbed.
    monkeypatch.setattr(cc, "yara_error", lambda body: None)


def read(name: str) -> bytes:
    return (pathlib.Path(DIR) / name).read_bytes()


async def sync(sessions, name: str, channel: str):
    def handler(req):
        return httpx.Response(200, content=read(name), headers={"content-type": "application/gzip"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        async with sessions() as db:
            return await cc.sync_content(db, channel, client=client)


async def rows(sessions, sql):
    async with sessions() as db:
        return (await db.execute(text(sql))).mappings().all()


async def _through_local_edit(sessions):
    pub = read("pubkey.b64").decode().strip()
    bodies = json.loads(read("bodies.json"))
    async with sessions() as db:
        await cc.ensure_state(db)
        await db.execute(text("UPDATE cip_content_state SET content_keys = CAST(:k AS jsonb), mode = 'auto'"),
                         {"k": json.dumps([pub])})
        await db.commit()

    # 1. testing channel: signed by the pinned key, every kind applies
    r = await sync(sessions, "testing.tar.gz", "testing")
    assert r.error is None and not r.failed, (r.error, r.failed)
    assert sorted(e["name"] for e in r.applied) == ["e2e-decoder", "e2e-rule", "e2e-yara"]
    rule = (await rows(sessions, "SELECT * FROM rules"))[0]
    assert rule["source"] == "cip" and rule["content"] == bodies["sigma_v1"]

    # 2. the same objects promoted to stable (newer package, same content): nothing breaks
    r = await sync(sessions, "stable-1.tar.gz", "stable")
    assert r.error is None and not r.failed, (r.error, r.failed)

    # 3. an analyst edits the rule locally
    edited = bodies["sigma_v1"] + "# tuned by an analyst\n"
    async with sessions() as db:
        await db.execute(text("UPDATE rules SET content = :c"), {"c": edited})
        await db.commit()

    return bodies, edited


async def test_new_version_never_overwrites_a_local_edit(sessions):
    bodies, edited = await _through_local_edit(sessions)
    # CIP publishes e2e-rule 1.1.0 (a different content object than 1.0.0)
    r = await sync(sessions, "stable-2.tar.gz", "stable")
    assert r.error is None and not r.failed, (r.error, r.failed)
    kept = await rows(sessions, "SELECT * FROM rules")
    assert any(row["content"] == edited for row in kept), "the analyst's edit must survive"
    # replay: the older stable package is refused after the newer one was seen
    r = await sync(sessions, "stable-1.tar.gz", "stable")
    assert r.error is not None


async def test_new_version_flags_the_same_rule_when_edited(sessions):
    bodies, edited = await _through_local_edit(sessions)
    r = await sync(sessions, "stable-2.tar.gz", "stable")
    assert [e["name"] for e in r.flagged] == ["e2e-rule"], r
    found = await rows(sessions, "SELECT * FROM rules")
    assert len(found) == 1 and found[0]["content"] == edited and found[0]["cip_newer_available"] is True


async def test_new_version_updates_the_same_rule_when_unedited(sessions):
    pub = read("pubkey.b64").decode().strip()
    bodies = json.loads(read("bodies.json"))
    async with sessions() as db:
        await cc.ensure_state(db)
        await db.execute(text("UPDATE cip_content_state SET content_keys = CAST(:k AS jsonb), mode = 'auto'"),
                         {"k": json.dumps([pub])})
        await db.commit()
    await sync(sessions, "stable-1.tar.gz", "stable")
    await sync(sessions, "stable-2.tar.gz", "stable")
    found = await rows(sessions, "SELECT * FROM rules")
    assert len(found) == 1 and found[0]["content"] == bodies["sigma_v2"]
    assert found[0]["cip_newer_available"] is False
