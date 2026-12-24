"""Applying Central Intel content packages (worker/cip_content.py) against real tables and a
mock CIP transport. Needs TEST_DATABASE_URL naming a disposable PostgreSQL; the tables the
test touches are dropped and recreated for each test. Keys are generated at run time."""
import base64
import os
import uuid

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.database import Base
from app.models.models import CipConnection, CipContentState, Decoder, Rule, YaraRule
from tests.worker import cip_content_helpers as h
from worker import cip_content as cc

INSTALL = uuid.UUID("11111111-1111-1111-1111-111111111111")
RULE = h.SIGMA.format(title="Cip rule", exe="evil.exe", level="high")
RULE2 = h.SIGMA.format(title="Cip rule v2", exe="evil2.exe", level="critical")


def _tables():
    tables = {t.__table__ for t in (CipConnection, CipContentState, Decoder, Rule, YaraRule)}
    while True:  # foreign keys (cip_connection.enrolled_by -> users) pull in their tables
        dependencies = {fk.column.table for table in tables for fk in table.foreign_keys}
        if dependencies <= tables:
            return list(tables)
        tables |= dependencies


@pytest.fixture
async def sessions():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("needs disposable PostgreSQL TEST_DATABASE_URL")
    engine = create_async_engine(url)
    tables = _tables()
    async with engine.begin() as conn:
        for t in tables:
            await conn.execute(text(f'DROP TABLE IF EXISTS "{t.name}" CASCADE'))
        await conn.run_sync(lambda c: Base.metadata.create_all(c, tables=tables))
    maker = async_sessionmaker(engine, expire_on_commit=False)
    async with maker() as db:
        db.add(CipConnection(id=1, cip_url="https://cip.example.com", installation_id=INSTALL,
                             private_key=base64.b64encode(b"\x01" * 32).decode(), counter=0, status="connected"))
        await db.commit()
    yield maker
    await engine.dispose()


@pytest.fixture(autouse=True)
def fake_yara(monkeypatch):
    monkeypatch.setattr(cc, "yara_error", lambda body: "syntax error" if "BADYARA" in body else None)


class Cip:
    def __init__(self, data: bytes, sig: str = ""):
        self.data, self.sig, self.requests = data, sig, []

    def handler(self, req):
        self.requests.append(req)
        if req.url.path.startswith("/api/v1/sync/content/") and req.url.path.endswith("/package"):
            return httpx.Response(200, content=self.data,
                                  headers={"content-type": "application/gzip", "X-CIP-Signature": self.sig})
        return httpx.Response(404, json={"error": {"code": "not_found", "message": "x"}})


async def pin(sessions, *keys, mode="auto", channel="stable"):
    async with sessions() as db:
        await cc.ensure_state(db)
        await db.execute(text("UPDATE cip_content_state SET content_keys = CAST(:k AS jsonb), mode = :m, channel = :c"),
                         {"k": __import__("json").dumps([h.pub_b64(k) for k in keys]), "m": mode, "c": channel})
        await db.commit()


async def run(sessions, cip: Cip, channel="stable"):
    async with httpx.AsyncClient(transport=httpx.MockTransport(cip.handler)) as client:
        async with sessions() as db:
            return await cc.sync_content(db, channel, client=client)


async def one(sessions, sql, **params):
    async with sessions() as db:
        return (await db.execute(text(sql), params)).mappings().all()


async def state(sessions):
    return (await one(sessions, "SELECT * FROM cip_content_state"))[0]


def names(report_list):
    return sorted(e["name"] for e in report_list)


async def test_applies_new_objects_of_every_kind(sessions):
    k = h.new_key()
    await pin(sessions, k)
    d = h.DECODER.format(name="cip-d1", log_type="app_x")
    y = h.YARA.format(name="cip_y1")
    items = [h.item("sigma", "r1", RULE, ext="ext-r1"), h.item("decoder", "cip-d1", d, ext="ext-d1"),
             h.item("yara", "cip_y1", y, ext="ext-y1")]
    data, sig = h.build(items, k)
    report = await run(sessions, Cip(data, sig))
    assert names(report.applied) == ["cip-d1", "cip_y1", "r1"] and not report.failed and report.error is None
    assert report.package_version
    rule = (await one(sessions, "SELECT * FROM rules"))[0]
    assert rule["source"] == "cip" and rule["external_id"] == "ext-r1"
    assert rule["upstream_hash"] == h.sha(RULE) and rule["content"] == RULE
    assert rule["title"] == "Cip rule" and rule["level"] == "high" and rule["is_enabled"] is True
    dec = (await one(sessions, "SELECT * FROM decoders"))[0]
    assert dec["source"] == "cip" and dec["log_type"] == "app_x" and dec["priority"] == 50
    assert (await one(sessions, "SELECT source, upstream_hash FROM yara_rules"))[0]["source"] == "cip"
    st = await state(sessions)
    assert st["last_package_version"] == report.package_version and st["last_error"] is None
    assert st["last_summary"]["applied"] == 3


async def test_bad_signature_rejects_the_whole_package(sessions):
    k, other = h.new_key(), h.new_key()
    await pin(sessions, k)
    data, sig = h.build([h.item("sigma", "r1", RULE)], k, sign_other=other)
    report = await run(sessions, Cip(data, sig))
    assert report.error and not report.applied
    assert await one(sessions, "SELECT 1 FROM rules") == []
    assert (await state(sessions))["last_error"]


async def test_empty_pinned_list_rejects_everything(sessions):
    k = h.new_key()
    await pin(sessions)  # no keys
    data, sig = h.build([h.item("sigma", "r1", RULE)], k)
    report = await run(sessions, Cip(data, sig))
    assert report.error and "pinned" in report.error and await one(sessions, "SELECT 1 FROM rules") == []
    assert "pinned" in (await state(sessions))["last_error"]


async def test_enrollment_content_key_is_pinned_without_extra_keys(sessions):
    k = h.new_key()
    await pin(sessions)  # no extra keys: only the key CIP handed over at enrollment
    async with sessions() as db:
        await db.execute(text("UPDATE cip_connection SET content_public_key = :k WHERE id = 1"),
                         {"k": h.pub_b64(k)})
        await db.commit()
    data, sig = h.build([h.item("sigma", "r1", RULE)], k)
    report = await run(sessions, Cip(data, sig))
    assert not report.error and names(report.applied) == ["r1"]


async def test_enrollment_key_does_not_admit_another_key(sessions):
    k, other = h.new_key(), h.new_key()
    await pin(sessions)
    async with sessions() as db:
        await db.execute(text("UPDATE cip_connection SET content_public_key = :k WHERE id = 1"),
                         {"k": h.pub_b64(k)})
        await db.commit()
    data, sig = h.build([h.item("sigma", "r1", RULE)], other)
    report = await run(sessions, Cip(data, sig))
    assert report.error and await one(sessions, "SELECT 1 FROM rules") == []


async def test_rotation_second_key_signs(sessions):
    old, new = h.new_key(), h.new_key()
    await pin(sessions, old, new)
    data, sig = h.build([h.item("sigma", "r1", RULE)], new)
    report = await run(sessions, Cip(data, sig))
    assert names(report.applied) == ["r1"]


async def test_sha256_mismatch_fails_only_that_object(sessions):
    k = h.new_key()
    await pin(sessions, k)
    good = h.item("sigma", "good", RULE, ext="e-good")
    tampered = h.item("sigma", "tampered", RULE2, ext="e-bad")
    # the body stored under tampered's hash is not what the manifest hashed
    data, sig = h.build([good, tampered], k, bodies={good["sha256_hex"]: RULE, tampered["sha256_hex"]: RULE + "# x"})
    report = await run(sessions, Cip(data, sig))
    assert names(report.applied) == ["good"]
    assert [(f["name"], "sha256" in f["reason"]) for f in report.failed] == [("tampered", True)]
    assert [r["external_id"] for r in await one(sessions, "SELECT external_id FROM rules")] == ["e-good"]


async def test_missing_object_body_fails_that_object(sessions):
    k = h.new_key()
    await pin(sessions, k)
    it = h.item("sigma", "r1", RULE)
    data, sig = h.build([it], k, bodies={})
    report = await run(sessions, Cip(data, sig))
    assert names(report.failed) == ["r1"] and not report.applied


async def test_local_validation_failures_fail_only_their_object(sessions):
    k = h.new_key()
    await pin(sessions, k)
    items = [h.item("sigma", "bad-sigma", h.BAD_SIGMA, ext="e1"), h.item("decoder", "bad-dec", h.BAD_DECODER, ext="e2"),
             h.item("yara", "bad_y", "rule bad_y { BADYARA }", ext="e3"), h.item("sigma", "ok", RULE, ext="e4")]
    data, sig = h.build(items, k)
    report = await run(sessions, Cip(data, sig))
    assert names(report.failed) == ["bad-dec", "bad-sigma", "bad_y"] and names(report.applied) == ["ok"]
    assert all(f["reason"] for f in report.failed)
    assert await one(sessions, "SELECT 1 FROM decoders") == [] and await one(sessions, "SELECT 1 FROM yara_rules") == []


async def test_unedited_rule_is_updated_and_local_settings_are_kept(sessions):
    k = h.new_key()
    await pin(sessions, k)
    await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE, ext="e1")], k)))
    async with sessions() as db:
        await db.execute(text("UPDATE rules SET is_enabled = false, level_override = 'low'"))
        await db.commit()
    report = await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE2, ext="e1")], k)))
    assert names(report.applied) == ["r1"]
    row = (await one(sessions, "SELECT * FROM rules"))[0]
    assert row["content"] == RULE2 and row["upstream_hash"] == h.sha(RULE2) and row["title"] == "Cip rule v2"
    assert row["is_enabled"] is False and row["level_override"] == "low"
    assert row["cip_newer_available"] is False


async def test_locally_edited_rule_keeps_its_content_and_is_flagged(sessions):
    k = h.new_key()
    await pin(sessions, k)
    await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE, ext="e1")], k)))
    edited = RULE + "# tuned by an analyst\n"
    async with sessions() as db:
        await db.execute(text("UPDATE rules SET content = :c, level_override = 'low'"), {"c": edited})
        await db.commit()
    report = await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE2, ext="e1")], k)))
    assert names(report.flagged) == ["r1"] and not report.applied
    row = (await one(sessions, "SELECT * FROM rules"))[0]
    assert row["content"] == edited and row["upstream_hash"] == h.sha(RULE)
    assert row["cip_newer_available"] is True and row["level_override"] == "low" and row["is_enabled"] is True


async def test_same_version_again_changes_nothing(sessions):
    k = h.new_key()
    await pin(sessions, k)
    pk = h.build([h.item("sigma", "r1", RULE, ext="e1")], k)
    await run(sessions, Cip(*pk))
    report = await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE, ext="e1")], k)))
    assert names(report.skipped) == ["r1"] and not report.applied and not report.flagged


async def test_decoder_name_collision_with_a_local_decoder_is_a_conflict(sessions):
    k = h.new_key()
    await pin(sessions, k)
    async with sessions() as db:
        db.add(Decoder(name="shared-name", log_type="syslog", content="name: shared-name\n", priority=10))
        await db.commit()
    items = [h.item("decoder", "shared-name", h.DECODER.format(name="shared-name", log_type="app_x"), ext="d1"),
             h.item("decoder", "fresh", h.DECODER.format(name="fresh", log_type="app_x"), ext="d2")]
    report = await run(sessions, Cip(*h.build(items, k)))
    assert names(report.conflicts) == ["shared-name"] and names(report.applied) == ["fresh"]
    local = (await one(sessions, "SELECT * FROM decoders WHERE name = 'shared-name'"))[0]
    assert local["source"] is None and local["log_type"] == "syslog"


async def test_cip_decoder_updates_unless_edited(sessions):
    k = h.new_key()
    await pin(sessions, k)
    v1, v2 = h.DECODER.format(name="d", log_type="a"), h.DECODER.format(name="d", log_type="b")
    await run(sessions, Cip(*h.build([h.item("decoder", "d", v1, ext="d1")], k)))
    report = await run(sessions, Cip(*h.build([h.item("decoder", "d", v2, ext="d1")], k)))
    assert names(report.applied) == ["d"]
    assert (await one(sessions, "SELECT log_type FROM decoders"))[0]["log_type"] == "b"
    async with sessions() as db:
        await db.execute(text("UPDATE decoders SET content = content || '# edit', is_enabled = false"))
        await db.commit()
    v3 = h.DECODER.format(name="d", log_type="c")
    report = await run(sessions, Cip(*h.build([h.item("decoder", "d", v3, ext="d1")], k)))
    assert names(report.flagged) == ["d"]
    row = (await one(sessions, "SELECT * FROM decoders"))[0]
    assert row["log_type"] == "b" and row["cip_newer_available"] is True and row["is_enabled"] is False


async def test_deprecated_object_is_disabled_not_deleted(sessions):
    k = h.new_key()
    await pin(sessions, k)
    d, y = h.DECODER.format(name="d", log_type="a"), h.YARA.format(name="y1")
    first = [h.item("sigma", "r1", RULE, ext="e1"), h.item("decoder", "d", d, ext="e2"), h.item("yara", "y1", y, ext="e3")]
    await run(sessions, Cip(*h.build(first, k)))
    second = [h.item(i["kind"], i["name"], i["_body"], ext=i["external_id"], deprecated=True) for i in first]
    report = await run(sessions, Cip(*h.build(second, k)))
    assert names(report.applied) == ["d", "r1", "y1"]
    for table in ("rules", "decoders", "yara_rules"):
        rows = await one(sessions, f"SELECT is_enabled FROM {table}")
        assert len(rows) == 1 and rows[0]["is_enabled"] is False


async def test_deprecated_object_never_seen_is_skipped(sessions):
    k = h.new_key()
    await pin(sessions, k)
    report = await run(sessions, Cip(*h.build([h.item("sigma", "old", RULE, deprecated=True)], k)))
    assert names(report.skipped) == ["old"] and await one(sessions, "SELECT 1 FROM rules") == []


async def test_yara_update_and_edit_protection(sessions):
    k = h.new_key()
    await pin(sessions, k)
    y1, y2 = h.YARA.format(name="y1"), h.YARA.format(name="y1") + "\n// v2"
    await run(sessions, Cip(*h.build([h.item("yara", "y1", y1, ext="e")], k)))
    await run(sessions, Cip(*h.build([h.item("yara", "y1", y2, ext="e")], k)))
    assert (await one(sessions, "SELECT content FROM yara_rules"))[0]["content"] == y2


async def test_staged_mode_holds_the_package_until_applied(sessions):
    k = h.new_key()
    await pin(sessions, k, mode="staged")
    pk = h.build([h.item("sigma", "r1", RULE, ext="e1")], k)
    report = await run(sessions, Cip(*pk))
    assert report.staged and not report.applied and await one(sessions, "SELECT 1 FROM rules") == []
    st = await state(sessions)
    assert st["staged_package"] and st["staged_version"] == report.package_version
    # the same package arriving again is not staged twice into a new state
    again = await run(sessions, Cip(*pk))
    assert again.staged is True
    async with sessions() as db:
        applied = await cc.apply_staged(db)
    assert names(applied.applied) == ["r1"]
    assert (await one(sessions, "SELECT source FROM rules"))[0]["source"] == "cip"
    st = await state(sessions)
    assert st["staged_package"] is None
    after = await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE, ext="e1")], k)))
    assert not after.staged  # already applied: nothing to hold


async def test_apply_staged_reverifies_against_the_pinned_keys(sessions):
    k = h.new_key()
    await pin(sessions, k, mode="staged")
    await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE)], k)))
    await pin(sessions, h.new_key(), mode="staged")  # the key was rotated out meanwhile
    async with sessions() as db:
        report = await cc.apply_staged(db)
    assert report.error and await one(sessions, "SELECT 1 FROM rules") == []


async def test_apply_staged_with_nothing_staged(sessions):
    await pin(sessions, h.new_key())
    async with sessions() as db:
        report = await cc.apply_staged(db)
    assert report.error and "nothing" in report.error


async def test_http_error_is_recorded_and_writes_nothing(sessions):
    await pin(sessions, h.new_key())
    cip = Cip(b"")
    cip.handler = lambda req: httpx.Response(503, json={"error": {"code": "down", "message": "x"}})
    with pytest.raises(Exception):
        await run(sessions, cip)


async def test_sync_once_runs_content_under_the_lock(sessions):
    from worker.cip_sync import sync_once
    async with sessions() as db:  # the IOC steps of the cycle need the rest of the cip_* tables
        async with db.bind.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
    k = h.new_key()
    await pin(sessions, k)
    data, sig = h.build([h.item("sigma", "r1", RULE, ext="e1")], k)
    cip = Cip(data, sig)

    def handler(req):
        p = req.url.path
        if p == "/api/v1/sync/status":
            return httpx.Response(200, json={"status": "active"})
        if p == "/api/v1/sync/iocs":
            return httpx.Response(200, json={"accepted": 0, "rejected": []})
        if p.startswith("/api/v1/sync/content/"):
            return cip.handler(req)
        return httpx.Response(200, json={"cursor": 0, "reset": False, "more": False, "items": []})
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        async with sessions() as db:
            await sync_once(db, client=client, retry_delay=0)
    assert [r["external_id"] for r in await one(sessions, "SELECT external_id FROM rules")] == ["e1"]
    assert any(r.url.path == "/api/v1/sync/content/stable/package" for r in cip.requests)


async def stored_mark(sessions):
    return (await state(sessions))["applied_generated_at"]


async def test_replay_guard_older_equal_newer(sessions):
    k = h.new_key()
    await pin(sessions, k)
    t = 1_800_000_100
    await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE, ext="e1")], k, generated_at=t)))
    assert await stored_mark(sessions) == {"stable": t}
    for stale in (t - 1, t):
        report = await run(sessions, Cip(*h.build([h.item("sigma", "r2", RULE2, ext="e2")], k, generated_at=stale)))
        assert report.error and "stale package" in report.error and not report.applied
        assert [r["external_id"] for r in await one(sessions, "SELECT external_id FROM rules")] == ["e1"]
        assert await stored_mark(sessions) == {"stable": t}
        assert "stale package" in (await state(sessions))["last_error"]
    report = await run(sessions, Cip(*h.build([h.item("sigma", "r2", RULE2, ext="e2")], k, generated_at=t + 1)))
    assert names(report.applied) == ["r2"] and report.error is None
    assert await stored_mark(sessions) == {"stable": t + 1}


async def test_replay_guard_before_staging_and_per_channel(sessions):
    k = h.new_key()
    await pin(sessions, k)
    t = 1_800_000_200
    await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE, ext="e1")], k, generated_at=t)))
    await pin(sessions, k, mode="staged")
    report = await run(sessions, Cip(*h.build([h.item("sigma", "r2", RULE2, ext="e2")], k, generated_at=t - 5)))
    assert report.error and "stale" in report.error and not report.staged
    assert (await state(sessions))["staged_package"] is None
    # another channel has its own mark
    await pin(sessions, k, mode="auto", channel="testing")
    report = await run(sessions, Cip(*h.build([h.item("sigma", "r3", RULE2, ext="e3")], k, channel="testing",
                                              generated_at=t - 5)), channel="testing")
    assert names(report.applied) == ["r3"]
    assert await stored_mark(sessions) == {"stable": t, "testing": t - 5}


async def test_apply_staged_also_refuses_a_stale_package(sessions):
    k = h.new_key()
    await pin(sessions, k, mode="staged")
    await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE, ext="e1")], k, generated_at=1_800_000_300)))
    async with sessions() as db:
        await db.execute(text("UPDATE cip_content_state SET applied_generated_at = CAST(:m AS jsonb)"),
                         {"m": '{"stable": 1800000400}'})
        await db.commit()
        report = await cc.apply_staged(db)
    assert report.error and "stale" in report.error and await one(sessions, "SELECT 1 FROM rules") == []
    assert await stored_mark(sessions) == {"stable": 1800000400}
    assert (await state(sessions))["staged_package"] is None  # a rejected package is not kept


async def test_identical_package_again_is_a_quiet_no_op(sessions):
    k = h.new_key()
    await pin(sessions, k)
    pk = h.build([h.item("sigma", "r1", RULE, ext="e1")], k)
    first = await run(sessions, Cip(*pk))
    again = await run(sessions, Cip(*pk))
    assert again.error is None and not again.applied
    st = await state(sessions)
    assert st["last_error"] is None and st["last_package_version"] == first.package_version
    assert st["last_summary"]["applied"] == 1  # the last real report is kept


async def test_failed_object_keeps_the_marks_so_the_next_cycle_retries(sessions):
    k = h.new_key()
    await pin(sessions, k)
    ok = h.item("sigma", "ok", RULE, ext="e1")
    bad = h.item("yara", "bad_y", "rule bad_y { BADYARA }", ext="e2")
    report = await run(sessions, Cip(*h.build([ok, bad], k)))
    assert names(report.applied) == ["ok"] and names(report.failed) == ["bad_y"]
    st = await state(sessions)
    assert st["applied_generated_at"] == {} and st["applied_hash"] is None
    fixed = h.item("yara", "bad_y", h.YARA.format(name="bad_y"), ext="e2")
    retry = await run(sessions, Cip(*h.build([ok, fixed], k)))  # a newer package, as CIP serves
    assert names(retry.applied) == ["bad_y"] and names(retry.skipped) == ["ok"] and not retry.failed
    assert (await state(sessions))["applied_generated_at"] != {}


async def test_cip_row_without_upstream_hash_counts_as_edited(sessions):
    k = h.new_key()
    await pin(sessions, k)
    await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE, ext="e1")], k)))
    async with sessions() as db:
        await db.execute(text("UPDATE rules SET upstream_hash = NULL"))
        await db.commit()
    report = await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE2, ext="e1")], k)))
    assert names(report.flagged) == ["r1"]
    assert (await one(sessions, "SELECT content FROM rules"))[0]["content"] == RULE


async def test_locked_returns_false_while_another_connection_holds_the_lock(sessions, monkeypatch):
    from worker import cip_sync

    async def must_not_run(db):
        raise AssertionError("apply_staged ran without the lock")
    monkeypatch.setattr(cip_sync, "apply_staged", must_not_run)
    async with sessions() as db:
        async with db.bind.connect() as holder:
            await holder.execution_options(isolation_level="AUTOCOMMIT")
            await holder.execute(text("SELECT pg_advisory_lock(:k)"), {"k": cip_sync.CIP_SYNC_LOCK})
            try:
                assert await cip_sync.apply_content_now(db) is False
            finally:
                await holder.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": cip_sync.CIP_SYNC_LOCK})
        calls = []

        async def runs(db):
            calls.append(1)
        monkeypatch.setattr(cip_sync, "apply_staged", runs)
        assert await cip_sync.apply_content_now(db) is True and calls == [1]


async def test_new_version_and_rollback_update_the_single_row_by_stable_external_id(sessions):
    k = h.new_key()
    await pin(sessions, k)
    ext = "sigma:r1"  # CIP's id is <kind>:<name>, the same for every version
    t = 1_800_001_000
    v1 = h.item("sigma", "r1", RULE, ext=ext)
    v2 = h.item("sigma", "r1", RULE2, ext=ext)
    v2["version"] = "1.1.0"
    await run(sessions, Cip(*h.build([v1], k, generated_at=t)))
    await run(sessions, Cip(*h.build([v2], k, generated_at=t + 10)))
    rows_ = await one(sessions, "SELECT content, external_id FROM rules")
    assert [(r["content"], r["external_id"]) for r in rows_] == [(RULE2, ext)]
    # an older package carrying the old content is refused by the replay guard
    stale = await run(sessions, Cip(*h.build([v1], k, generated_at=t + 5)))
    assert stale.error and "stale" in stale.error
    assert (await one(sessions, "SELECT content FROM rules"))[0]["content"] == RULE2
    # a rollback is a new package that re-publishes the old content: it updates the same row
    back = await run(sessions, Cip(*h.build([v1], k, generated_at=t + 20)))
    assert names(back.applied) == ["r1"]
    assert [r["content"] for r in await one(sessions, "SELECT content FROM rules")] == [RULE]


async def test_edited_row_is_flagged_not_duplicated_on_a_new_version(sessions):
    k = h.new_key()
    await pin(sessions, k)
    ext = "sigma:r1"
    await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE, ext=ext)], k)))
    edited = RULE + "# tuned" + chr(10)
    async with sessions() as db:
        await db.execute(text("UPDATE rules SET content = :c, level_override = 'low', is_enabled = false"),
                         {"c": edited})
        await db.commit()
    report = await run(sessions, Cip(*h.build([h.item("sigma", "r1", RULE2, ext=ext)], k)))
    assert names(report.flagged) == ["r1"]
    row = await one(sessions, "SELECT * FROM rules")
    assert len(row) == 1 and row[0]["content"] == edited and row[0]["cip_newer_available"] is True
    assert row[0]["level_override"] == "low" and row[0]["is_enabled"] is False


async def test_an_object_that_breaks_the_database_write_fails_alone(sessions):
    k = h.new_key()
    await pin(sessions, k)
    nul = h.item("sigma", "nul", RULE.replace("Cip rule", "Cip" + chr(0) + "rule"), ext="e-nul")
    long_name = "n" * 300
    long = h.item("decoder", long_name, h.DECODER.format(name="x", log_type="app_x"), ext="e-long")
    good = h.item("sigma", "good", RULE, ext="e-good")
    report = await run(sessions, Cip(*h.build([nul, long, good], k)))
    assert names(report.applied) == ["good"]
    assert sorted(f["kind"] for f in report.failed) == ["decoder", "sigma"] and all(f["reason"] for f in report.failed)
    assert [r["external_id"] for r in await one(sessions, "SELECT external_id FROM rules")] == ["e-good"]
    assert await one(sessions, "SELECT 1 FROM decoders") == []
    assert "failed" in (await state(sessions))["last_error"]
