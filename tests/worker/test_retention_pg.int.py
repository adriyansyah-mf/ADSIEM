# tests/worker/test_retention_pg.int.py
"""Retention against PostgreSQL: closed alerts age out unless a case that is not
resolved/closed holds them; the newest hygiene snapshot per host stays; only
finished jobs go; 0 keeps everything.

Needs TEST_DATABASE_URL naming a disposable PostgreSQL; every test gets its
own schema, dropped afterwards (never the public schema)."""
import os
import sys
from datetime import datetime, timedelta, timezone
from uuid import uuid4

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest  # noqa: E402
from sqlalchemy import text  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine  # noqa: E402

from worker import maintenance  # noqa: E402
from worker.archive import chain  # noqa: E402

DB_URL = os.environ.get("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(not DB_URL, reason="needs TEST_DATABASE_URL (disposable PostgreSQL)")

NOW = datetime.now(timezone.utc)
OLD = NOW - timedelta(days=400)

# just the columns retention reads
SCHEMA = """
CREATE TABLE cases (id uuid PRIMARY KEY, status varchar(30) NOT NULL, alert_id uuid);
CREATE TABLE alerts (id uuid PRIMARY KEY, status varchar(20) NOT NULL, created_at timestamptz);
CREATE TABLE alert_notes (id uuid PRIMARY KEY, alert_id uuid REFERENCES alerts(id) ON DELETE CASCADE,
                          content text, created_at timestamptz);
CREATE TABLE case_alerts (case_id uuid REFERENCES cases(id) ON DELETE CASCADE,
                          alert_id uuid REFERENCES alerts(id) ON DELETE CASCADE, PRIMARY KEY (case_id, alert_id));
ALTER TABLE cases ADD FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE SET NULL;
CREATE TABLE fim_events (id bigserial PRIMARY KEY, created_at timestamptz NOT NULL);
CREATE TABLE lateral_edges (id bigserial PRIMARY KEY, last_seen timestamptz NOT NULL);
CREATE TABLE host_vulnerabilities (id bigserial PRIMARY KEY, resolved_at timestamptz);
CREATE TABLE hygiene_snapshots (id uuid PRIMARY KEY, agent_id uuid NOT NULL, collected_at timestamptz);
CREATE TABLE ueba_anomalies (id bigserial PRIMARY KEY, detected_at timestamptz,
                             case_id uuid REFERENCES cases(id) ON DELETE SET NULL);
CREATE TABLE agent_tasks (id uuid PRIMARY KEY, completed_at timestamptz);
CREATE TABLE flows (id uuid PRIMARY KEY, completed_at timestamptz);
CREATE TABLE soar_playbook_runs (id uuid PRIMARY KEY, finished_at timestamptz);
CREATE TABLE soar_case_events (id bigserial PRIMARY KEY, processed_at timestamptz);
CREATE TABLE retro_hunts (id uuid PRIMARY KEY, finished_at timestamptz);
CREATE TABLE webhook_deliveries (id uuid PRIMARY KEY, status varchar(20) NOT NULL, created_at timestamptz);
"""


@pytest.fixture
async def db(monkeypatch):
    namespace = "retention_" + uuid4().hex
    admin = create_async_engine(DB_URL)
    async with admin.begin() as conn:
        await conn.execute(text(f'CREATE SCHEMA "{namespace}"'))
    engine = create_async_engine(DB_URL, connect_args={"server_settings": {"search_path": namespace}})
    sessions = async_sessionmaker(engine, expire_on_commit=False)
    settings: dict[str, str] = {}
    iocs_deleted: list[str] = []

    async def fake_setting(key, default=None):
        return settings.get(key, default)

    async def fake_delete_iocs(ids):
        iocs_deleted.extend(ids)

    try:
        async with engine.begin() as conn:
            for stmt in filter(str.strip, SCHEMA.split(";")):
                await conn.execute(text(stmt))
        monkeypatch.setattr(maintenance, "AsyncSessionLocal", sessions)
        monkeypatch.setattr(maintenance, "get_setting", fake_setting)
        monkeypatch.setattr(maintenance.alert_iocs, "delete_for_alerts", fake_delete_iocs)
        monkeypatch.setattr(maintenance, "BATCH", 2)  # exercise the batch loop

        async def run(sql: str, **params):
            async with sessions() as s:
                result = await s.execute(text(sql), params)
                await s.commit()
                return result

        run.settings, run.iocs = settings, iocs_deleted
        yield run
    finally:
        await engine.dispose()
        async with admin.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{namespace}" CASCADE'))
        await admin.dispose()


async def ids(run, table: str) -> set[str]:
    return {str(r[0]) for r in (await run(f"SELECT id FROM {table}")).all()}


async def test_alerts_age_out_unless_an_unfinished_case_holds_them(db):
    a = {name: uuid4() for name in ("free", "new_open", "in_open_case", "in_review_case",
                                    "in_closed_case", "case_origin", "recent", "free2", "free3")}
    for name, status, at in [("free", "closed", OLD), ("new_open", "new", OLD), ("in_open_case", "closed", OLD),
                             ("in_review_case", "resolved", OLD), ("in_closed_case", "closed", OLD),
                             ("case_origin", "closed", OLD), ("recent", "closed", NOW),
                             ("free2", "resolved", OLD), ("free3", "closed", OLD)]:
        await db("INSERT INTO alerts VALUES (:i, :s, :t)", i=a[name], s=status, t=at)
    cases = {s: uuid4() for s in ("open", "in_review", "closed", "escalated")}
    for status, cid in cases.items():
        origin = a["case_origin"] if status == "escalated" else None
        await db("INSERT INTO cases VALUES (:i, :s, :a)", i=cid, s=status, a=origin)
    for alert, status in [("in_open_case", "open"), ("in_review_case", "in_review"), ("in_closed_case", "closed")]:
        await db("INSERT INTO case_alerts VALUES (:c, :a)", c=cases[status], a=a[alert])

    deleted = await maintenance._purge_alerts(180, archive_root=None)

    left = await ids(db, "alerts")
    gone = {str(a[n]) for n in ("free", "in_closed_case", "free2", "free3")}
    assert deleted == 4 and set(db.iocs) == gone
    assert left == {str(a[n]) for n in ("new_open", "in_open_case", "in_review_case", "case_origin", "recent")}


async def test_newest_hygiene_snapshot_per_host_stays(db):
    host, other = uuid4(), uuid4()
    rows = [(uuid4(), host, OLD - timedelta(days=2)), (uuid4(), host, OLD - timedelta(days=1)),
            (uuid4(), host, OLD), (uuid4(), other, OLD)]
    for i, agent, at in rows:
        await db("INSERT INTO hygiene_snapshots VALUES (:i, :a, :t)", i=i, a=agent, t=at)

    result = await maintenance.purge_tables()

    assert result["hygiene_snapshots"] == 2
    assert await ids(db, "hygiene_snapshots") == {str(rows[2][0]), str(rows[3][0])}


async def test_only_finished_jobs_and_old_rows_go(db):
    done, running, fresh = uuid4(), uuid4(), uuid4()
    await db("INSERT INTO agent_tasks VALUES (:a, :o), (:b, NULL), (:c, :n)", a=done, b=running, c=fresh, o=OLD, n=NOW)
    sent, pending = uuid4(), uuid4()
    await db("INSERT INTO webhook_deliveries VALUES (:a, 'delivered', :o), (:b, 'pending', :o)", a=sent, b=pending, o=OLD)
    await db("INSERT INTO host_vulnerabilities (resolved_at) VALUES (:o), (NULL)", o=OLD)
    active, closed = uuid4(), uuid4()
    await db("INSERT INTO cases VALUES (:a, 'in_review', NULL), (:b, 'resolved', NULL)", a=active, b=closed)
    await db("INSERT INTO ueba_anomalies (detected_at, case_id) VALUES (:o, NULL), (:o, :a), (:o, :b)",
             o=OLD, a=active, b=closed)

    result = await maintenance.purge_tables()

    assert await ids(db, "agent_tasks") == {str(running), str(fresh)}
    assert await ids(db, "webhook_deliveries") == {str(pending)}
    assert result["host_vulnerabilities"] == 1
    left = (await db("SELECT case_id FROM ueba_anomalies")).scalars().all()
    assert [str(c) for c in left] == [str(active)]


async def test_zero_keeps_everything(db):
    db.settings.update(retention_telemetry_days="0", retention_jobs_days="0")
    await db("INSERT INTO fim_events (created_at) VALUES (:o)", o=OLD)
    await db("INSERT INTO agent_tasks VALUES (:a, :o)", a=uuid4(), o=OLD)
    await db("INSERT INTO alerts VALUES (:a, 'closed', :o)", a=uuid4(), o=OLD)

    assert sum((await maintenance.purge_tables()).values()) == 0
    assert await maintenance._purge_alerts(0, archive_root=None) == 0
    assert len(await ids(db, "fim_events")) == 1 and len(await ids(db, "agent_tasks")) == 1


async def _three_old_alerts(db):
    a = [uuid4() for _ in range(3)]
    for i in a:
        await db("INSERT INTO alerts VALUES (:i, 'closed', :t)", i=i, t=OLD)
    for n in range(2):
        await db("INSERT INTO alert_notes VALUES (:i, :a, :c, :t)", i=uuid4(), a=a[0], c=f"note {n}",
                 t=OLD + timedelta(minutes=n))
    return a


async def test_alerts_are_archived_with_notes_before_delete(db, tmp_path):
    a = await _three_old_alerts(db)

    n = await maintenance._purge_alerts(30, archive_root=tmp_path)

    rows = [r for s in chain.sums(tmp_path, "alerts") for r in chain.read(s)]
    assert n == 3 and {r["id"] for r in rows} == {str(i) for i in a}
    assert len(next(r for r in rows if r["notes"])["notes"]) == 2
    assert chain.sums(tmp_path, "alerts")[0].day == datetime.now(timezone.utc).date()
    assert await ids(db, "alerts") == set()


async def test_alert_write_failure_deletes_nothing(db, tmp_path, monkeypatch):
    a = await _three_old_alerts(db)

    async def boom(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(maintenance.chain, "write", boom)
    with pytest.raises(OSError):
        await maintenance._purge_alerts(30, archive_root=tmp_path)

    assert await ids(db, "alerts") == {str(i) for i in a}
    assert list(tmp_path.rglob("*.sum")) == [] and db.iocs == []


async def test_alert_reopened_between_select_and_delete_is_kept(db, tmp_path, monkeypatch):
    a = await _three_old_alerts(db)
    real = chain.write

    async def reopen_then_return(*args, **kwargs):
        out = await real(*args, **kwargs)
        await db("UPDATE alerts SET status = 'investigating' WHERE id = :i", i=a[1])
        return out

    monkeypatch.setattr(maintenance.chain, "write", reopen_then_return)

    n = await maintenance._purge_alerts(30, archive_root=tmp_path)

    assert n == 2 and await ids(db, "alerts") == {str(a[1])}
    assert str(a[1]) not in db.iocs
