# tests/worker/test_cip_community.int.py
"""Central Intel community delta receiver against real tables and a mock CIP transport.
Needs TEST_DATABASE_URL naming a disposable PostgreSQL; the tables the test touches
are dropped and recreated for each test."""
import base64
import os
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.database import Base
from app.models.models import (CipCommunityIoc, CipConnection, IocWhitelist, IPBlockEntry, MalwareHash,
                               MlFalsePositive, PlatformSetting, WebBlockEntry)
from app.services import ip_blocks
from worker import cip_community
from worker.cip_client import CipError

SEED = b"\x01" * 32
INSTALL = uuid.UUID("11111111-1111-1111-1111-111111111111")
IP = "185.220.101.7/32"
IP2 = "185.220.101.8/32"
DOMAIN = "evil.example.com"
SHA = "a" * 64
SHA2 = "b" * 64
URL = "https://evil.example.com/login"


def _tables():
    tables = {t.__table__ for t in (CipCommunityIoc, CipConnection, IocWhitelist, IPBlockEntry, MalwareHash,
                                    MlFalsePositive, PlatformSetting, WebBlockEntry)}
    while True:
        dependencies = {fk.column.table for table in tables for fk in table.foreign_keys}
        if dependencies <= tables:
            return list(tables)
        tables |= dependencies


def _with_dependents(tables):
    """`tables` plus every table that references one of them: tables another test file
    left behind would otherwise block dropping users."""
    out = set(tables)
    while True:
        more = {t for t in Base.metadata.tables.values()
                if t not in out and any(fk.column.table in out for fk in t.foreign_keys)}
        if not more:
            return list(out)
        out |= more


@pytest.fixture
async def sessions():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("needs disposable PostgreSQL TEST_DATABASE_URL")
    engine = create_async_engine(url)
    tables = _tables()
    async with engine.begin() as connection:
        await connection.run_sync(lambda c: Base.metadata.drop_all(c, tables=_with_dependents(tables)))
        await connection.run_sync(lambda c: Base.metadata.create_all(c, tables=tables))
    maker = async_sessionmaker(engine, expire_on_commit=False)
    async with maker() as db:
        db.add(CipConnection(id=1, cip_url="https://cip.example.com", installation_id=INSTALL,
                             private_key=base64.b64encode(SEED).decode(), counter=0, status="connected"))
        await db.commit()
    try:
        yield maker
    finally:
        # leave nothing that references users, so another file's fixture can drop it
        async with engine.begin() as connection:
            await connection.run_sync(lambda c: Base.metadata.drop_all(c, tables=tables))
        await engine.dispose()


def upsert(type_, value, **kw):
    item = {"type": type_, "value": value, "action": "upsert", "score": 60, "org_count": 3, "own": False,
            "category": "c2", "family": None, "severity": "high", "first_seen": "2026-12-01T00:00:00Z",
            "last_seen": "2026-12-20T00:00:00Z", "expires_at": None, "tlp": "TLP:GREEN"}
    item.update(kw)
    return item


def withdraw(type_, value):
    return {"type": type_, "value": value, "action": "withdraw"}


def page(cursor, items=(), reset=False, more=False):
    return httpx.Response(200, json={"cursor": cursor, "reset": reset, "more": more, "items": list(items)})


def error(status, code="boom"):
    return httpx.Response(status, json={"error": {"code": code, "message": "m"}})


class Cip:
    """A mock CIP: records each request and answers with `answers` in order, then an empty page."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.answers:
            return self.answers.pop(0)
        return page(0)


async def pull(sessions, cip):
    async with httpx.AsyncClient(transport=httpx.MockTransport(cip)) as client:
        async with sessions() as db:
            return await cip_community.pull_community(db, client=client)


async def apply(sessions, *items):
    async with sessions() as db:
        for item in items:
            await cip_community.apply_item(db, item)
        await db.commit()


async def rows(sessions, sql, **params):
    async with sessions() as db:
        return (await db.execute(text(sql), params)).all()


async def scalar(sessions, sql, **params):
    async with sessions() as db:
        return (await db.execute(text(sql), params)).scalar_one_or_none()


async def add(sessions, *objs):
    async with sessions() as db:
        db.add_all(objs)
        await db.commit()


async def test_ip_upsert_creates_star_community_row_with_expiry(sessions):
    expires = "2027-01-20T00:00:00Z"
    await apply(sessions, upsert("ip", IP, expires_at=expires, category="bruteforce", org_count=4))
    (row,) = await rows(sessions, "SELECT group_id, source, status, reason, expires_at, seq FROM ip_block_entries")
    assert (row.group_id, row.source, row.status) == ("*", "community", "active")
    assert row.reason == "Central Intel: bruteforce · 4 org"
    assert row.expires_at == datetime(2027, 1, 20, tzinfo=timezone.utc)
    assert row.seq > 0
    (ioc,) = await rows(sessions, "SELECT ioc_type, value, state, score, org_count, category, severity, tlp, "
                                  "expires_at, received_at FROM cip_community_iocs")
    assert (ioc.ioc_type, ioc.value, ioc.state, ioc.score, ioc.org_count) == ("ip", IP, "active", 60, 4)
    assert (ioc.category, ioc.severity, ioc.tlp) == ("bruteforce", "high", "TLP:GREEN")
    assert ioc.expires_at == datetime(2027, 1, 20, tzinfo=timezone.utc) and ioc.received_at is not None


async def test_own_single_org_item_recorded_but_not_blocked_locally(sessions):
    await apply(sessions, upsert("ip", IP, own=True, org_count=1), upsert("domain", DOMAIN, own=True, org_count=1),
                upsert("sha256", SHA, own=True, org_count=1), upsert("url", URL, own=True, org_count=1))
    assert await rows(sessions, "SELECT 1 FROM ip_block_entries") == []
    assert await rows(sessions, "SELECT 1 FROM web_block_entries") == []
    assert await rows(sessions, "SELECT 1 FROM malware_hashes") == []
    got = await rows(sessions, "SELECT ioc_type, state, own FROM cip_community_iocs ORDER BY ioc_type")
    assert [(r.ioc_type, r.state, r.own) for r in got] == [
        ("domain", "active", True), ("ip", "active", True), ("sha256", "active", True), ("url", "active", True)]


async def test_own_item_with_another_org_is_blocked_as_before(sessions):
    await apply(sessions, upsert("ip", IP, own=True, org_count=2), upsert("domain", DOMAIN, own=True, org_count=2),
                upsert("sha256", SHA, own=True, org_count=2))
    (ip_row,) = await rows(sessions, "SELECT group_id, source, status FROM ip_block_entries")
    assert (ip_row.group_id, ip_row.source, ip_row.status) == ("*", "community", "active")
    assert await scalar(sessions, "SELECT status FROM web_block_entries WHERE source = 'community'") == "active"
    assert await scalar(sessions, "SELECT status FROM malware_hashes WHERE source = 'community'") == "active"


async def test_own_single_org_echo_pulls_an_earlier_community_row(sessions):
    # an earlier pull blocked it (another organisation then backed it); now only we remain
    await add(sessions, IPBlockEntry(cidr=IP, group_id="default", source="manual", status="active", reason="a"))
    await apply(sessions, upsert("ip", IP, own=True, org_count=2), upsert("domain", DOMAIN, own=True, org_count=2),
                upsert("sha256", SHA, own=True, org_count=2))
    await apply(sessions, upsert("ip", IP, own=True, org_count=1), upsert("domain", DOMAIN, own=True, org_count=1),
                upsert("sha256", SHA, own=True, org_count=1))
    assert await scalar(sessions, "SELECT status FROM ip_block_entries WHERE source = 'community'") == "removed"
    assert await scalar(sessions, "SELECT status FROM web_block_entries WHERE source = 'community'") == "removed"
    assert await scalar(sessions, "SELECT status FROM malware_hashes WHERE source = 'community'") == "expired"
    assert await scalar(sessions, "SELECT status FROM ip_block_entries WHERE source = 'manual'") == "active"
    assert await scalar(sessions, "SELECT count(*) FROM cip_community_iocs WHERE state = 'active'") == 3


async def test_local_manual_row_coexists_and_wins(sessions):
    await add(sessions, IPBlockEntry(cidr=IP, group_id="default", source="manual", status="active", reason="analyst"))
    await apply(sessions, upsert("ip", IP))
    assert len(await rows(sessions, "SELECT 1 FROM ip_block_entries WHERE cidr = :c", c=IP)) == 2
    async with sessions() as db:
        best = await ip_blocks._active(db, ["default", "*"], [IP])
    assert best[IP].source == "manual" and best[IP].reason == "analyst"


async def test_whitelisted_ip_not_inserted(sessions):
    await add(sessions, IocWhitelist(ioc_type="cidr", value="185.220.101.0/24", group_id="blue"))
    await apply(sessions, upsert("ip", IP))
    assert await rows(sessions, "SELECT 1 FROM ip_block_entries") == []
    assert await scalar(sessions, "SELECT state FROM cip_community_iocs WHERE value = :v", v=IP) == "active"


async def test_local_allowed_hash_untouched(sessions):
    await add(sessions, MalwareHash(sha256=SHA, source="analyst", status="allowed", label="mine", seq=5))
    await apply(sessions, upsert("sha256", SHA, family="Emotet"))
    (row,) = await rows(sessions, "SELECT source, status, label, seq FROM malware_hashes")
    assert (row.source, row.status, row.label, row.seq) == ("analyst", "allowed", "mine", 5)
    await apply(sessions, withdraw("sha256", SHA))
    (row,) = await rows(sessions, "SELECT source, status, seq FROM malware_hashes")
    assert (row.source, row.status, row.seq) == ("analyst", "allowed", 5)


async def test_ml_false_positive_hash_skipped(sessions):
    await add(sessions, MlFalsePositive(sha256=SHA), IocWhitelist(ioc_type="sha256", value=SHA2, group_id="*"))
    await apply(sessions, upsert("sha256", SHA), upsert("sha256", SHA2))
    assert await rows(sessions, "SELECT 1 FROM malware_hashes") == []
    assert len(await rows(sessions, "SELECT 1 FROM cip_community_iocs")) == 2


async def test_community_hash_and_domain_rows(sessions):
    await apply(sessions, upsert("sha256", SHA, family="Emotet"), upsert("domain", DOMAIN, expires_at="2027-01-01T00:00:00Z"))
    (h,) = await rows(sessions, "SELECT source, status, label FROM malware_hashes")
    assert (h.source, h.status, h.label) == ("community", "active", "Emotet")
    (w,) = await rows(sessions, "SELECT group_id, source, status, reason, expires_at FROM web_block_entries")
    assert (w.group_id, w.source, w.status) == ("*", "community", "active")
    assert w.reason == "Central Intel: c2 · 3 org" and w.expires_at == datetime(2027, 1, 1, tzinfo=timezone.utc)


async def test_withdraw_removes_only_community_rows(sessions):
    await add(sessions,
              IPBlockEntry(cidr=IP, group_id="default", source="manual", status="active", reason="analyst"),
              WebBlockEntry(domain=DOMAIN, group_id="blue", source="manual", status="active", reason="analyst"),
              MalwareHash(sha256=SHA2, source="analyst", status="active", seq=1))
    await apply(sessions, upsert("ip", IP), upsert("domain", DOMAIN), upsert("sha256", SHA), upsert("sha256", SHA2))
    before = {
        "ip": await scalar(sessions, "SELECT seq FROM ip_block_entries WHERE source = 'community'"),
        "web": await scalar(sessions, "SELECT seq FROM web_block_entries WHERE source = 'community'"),
        "hash": await scalar(sessions, "SELECT seq FROM malware_hashes WHERE sha256 = :s", s=SHA),
    }
    await apply(sessions, withdraw("ip", IP), withdraw("domain", DOMAIN), withdraw("sha256", SHA), withdraw("sha256", SHA2))

    ips = {r.source: r for r in await rows(sessions, "SELECT source, status, seq FROM ip_block_entries")}
    assert ips["manual"].status == "active" and ips["community"].status == "removed"
    assert ips["community"].seq > before["ip"]
    webs = {r.source: r for r in await rows(sessions, "SELECT source, status, seq FROM web_block_entries")}
    assert webs["manual"].status == "active" and webs["community"].status == "removed"
    assert webs["community"].seq > before["web"]
    hashes = {r.sha256: r for r in await rows(sessions, "SELECT sha256, source, status, seq FROM malware_hashes")}
    assert hashes[SHA].status == "expired" and hashes[SHA].seq > before["hash"]
    assert (hashes[SHA2].source, hashes[SHA2].status, hashes[SHA2].seq) == ("analyst", "active", 1)
    states = {r.value: r.state for r in await rows(sessions, "SELECT value, state FROM cip_community_iocs")}
    assert states == {IP: "withdrawn", DOMAIN: "withdrawn", SHA: "withdrawn", SHA2: "withdrawn"}


async def test_withdraw_keeps_an_allowed_community_hash_allowed(sessions):
    await apply(sessions, upsert("sha256", SHA))
    async with sessions() as db:
        await db.execute(text("UPDATE malware_hashes SET status = 'allowed'"))
        await db.commit()
    await apply(sessions, withdraw("sha256", SHA))
    await apply(sessions, upsert("sha256", SHA))
    assert await scalar(sessions, "SELECT status FROM malware_hashes") == "allowed"


async def test_dismissed_value_not_reinserted(sessions):
    await add(sessions, CipCommunityIoc(ioc_type="ip", value=IP, state="withdrawn", dismissed_reason="false_positive"),
              CipCommunityIoc(ioc_type="domain", value=DOMAIN, state="active", dismissed_reason="not_relevant"),
              CipCommunityIoc(ioc_type="sha256", value=SHA, state="active", dismissed_reason="false_positive"))
    await apply(sessions, upsert("ip", IP), upsert("domain", DOMAIN), upsert("sha256", SHA))
    assert await rows(sessions, "SELECT 1 FROM ip_block_entries") == []
    assert await rows(sessions, "SELECT 1 FROM web_block_entries") == []
    assert await rows(sessions, "SELECT 1 FROM malware_hashes") == []
    reasons = {r.value: r.dismissed_reason for r in await rows(sessions, "SELECT value, dismissed_reason FROM cip_community_iocs")}
    assert reasons == {IP: "false_positive", DOMAIN: "not_relevant", SHA: "false_positive"}


async def test_url_only_in_community_table(sessions):
    await apply(sessions, upsert("url", URL))
    assert await scalar(sessions, "SELECT state FROM cip_community_iocs WHERE ioc_type = 'url'") == "active"
    for table in ("ip_block_entries", "web_block_entries", "malware_hashes"):
        assert await rows(sessions, f"SELECT 1 FROM {table}") == []


async def test_invalid_items_skipped_and_cursor_advances(sessions):
    cip = Cip(page(7, [upsert("ip", "not-an-ip"), upsert("ip", "10.0.0.1/32"), upsert("email", "a@example.com"),
                       {"type": "ip", "value": 5, "action": "upsert"}, "junk", upsert("sha256", "xyz"),
                       upsert("ip", IP2, expires_at="tomorrow"), withdraw("domain", "bad..domain"),
                       {"type": "ip", "value": IP, "action": "explode"}, upsert("ip", IP)]))
    assert await pull(sessions, cip) == 1
    assert [r.cidr for r in await rows(sessions, "SELECT cidr FROM ip_block_entries")] == [IP]
    assert [r.value for r in await rows(sessions, "SELECT value FROM cip_community_iocs")] == [IP]
    assert await scalar(sessions, "SELECT community_cursor FROM cip_connection") == 7


async def test_reset_withdraws_rows_missing_from_full_set(sessions):
    old = datetime.now(timezone.utc) - timedelta(days=1)
    await add(sessions, IPBlockEntry(cidr=IP2, group_id="default", source="manual", status="active", reason="analyst"))
    await apply(sessions, upsert("ip", IP), upsert("ip", IP2), upsert("domain", DOMAIN), upsert("sha256", SHA))
    async with sessions() as db:
        await db.execute(text("UPDATE cip_community_iocs SET received_at = :t"), {"t": old})
        await db.execute(text("UPDATE cip_connection SET community_cursor = 999"))
        await db.commit()

    cip = Cip(page(40, [upsert("ip", IP)], reset=True, more=True), page(50, [upsert("domain", DOMAIN)]))
    assert await pull(sessions, cip) == 2
    assert [r.url.params["cursor"] for r in cip.requests] == ["999", "40"]
    states = {r.value: r.state for r in await rows(sessions, "SELECT value, state FROM cip_community_iocs")}
    assert states == {IP: "active", IP2: "withdrawn", DOMAIN: "active", SHA: "withdrawn"}
    ips = {(r.cidr, r.source): r.status for r in await rows(sessions, "SELECT cidr, source, status FROM ip_block_entries")}
    assert ips == {(IP, "community"): "active", (IP2, "community"): "removed", (IP2, "manual"): "active"}
    assert await scalar(sessions, "SELECT status FROM web_block_entries") == "active"
    assert await scalar(sessions, "SELECT status FROM malware_hashes") == "expired"
    assert await scalar(sessions, "SELECT community_cursor FROM cip_connection") == 50
    assert await scalar(sessions, "SELECT count(*) FROM platform_settings") == 0


async def test_reset_spanning_cycles_withdraws_after_last_page(sessions):
    await apply(sessions, upsert("ip", IP2))
    async with sessions() as db:
        await db.execute(text("UPDATE cip_community_iocs SET received_at = now() - interval '1 day'"))
        await db.commit()
    pages = [page(i + 1, [upsert("ip", IP)] if i == 0 else [], reset=(i == 0), more=True)
             for i in range(cip_community.MAX_PAGES_PER_CYCLE)]
    await pull(sessions, Cip(*pages))
    assert await scalar(sessions, "SELECT state FROM cip_community_iocs WHERE value = :v", v=IP2) == "active"
    await pull(sessions, Cip(page(20)))
    assert await scalar(sessions, "SELECT state FROM cip_community_iocs WHERE value = :v", v=IP2) == "withdrawn"
    assert await scalar(sessions, "SELECT state FROM cip_community_iocs WHERE value = :v", v=IP) == "active"


async def test_paging_continues_until_more_false_capped_10(sessions):
    cip = Cip(page(1, [upsert("ip", IP)], more=True), page(2, [upsert("domain", DOMAIN)], more=True), page(3))
    assert await pull(sessions, cip) == 2
    assert [r.url.params["cursor"] for r in cip.requests] == ["0", "1", "2"]
    assert all(r.method == "GET" and r.url.path == "/api/v1/sync/community" for r in cip.requests)
    assert await scalar(sessions, "SELECT community_cursor FROM cip_connection") == 3

    endless = Cip(*[page(100 + i, more=True) for i in range(12)])
    await pull(sessions, endless)
    assert len(endless.requests) == cip_community.MAX_PAGES_PER_CYCLE == 10
    assert await scalar(sessions, "SELECT community_cursor FROM cip_connection") == 109


async def test_cursor_saved_per_page(sessions):
    cip = Cip(page(100, [upsert("ip", IP)], more=True), error(500))
    with pytest.raises(CipError) as exc:
        await pull(sessions, cip)
    assert exc.value.status == 500
    assert await scalar(sessions, "SELECT community_cursor FROM cip_connection") == 100
    assert len(await rows(sessions, "SELECT 1 FROM ip_block_entries")) == 1


async def test_page_failing_part_way_rolls_back(sessions, monkeypatch):
    real = cip_community._apply

    async def flaky(db, item, trust):
        if item["value"] == IP2:
            raise RuntimeError("database went away")
        return await real(db, item, trust)

    monkeypatch.setattr(cip_community, "_apply", flaky)
    cip = Cip(page(100, [upsert("ip", IP)], more=True), page(200, [upsert("domain", DOMAIN), upsert("ip", IP2)]))
    with pytest.raises(RuntimeError):
        await pull(sessions, cip)
    assert await scalar(sessions, "SELECT community_cursor FROM cip_connection") == 100
    assert await rows(sessions, "SELECT 1 FROM web_block_entries") == []
    assert [r.value for r in await rows(sessions, "SELECT value FROM cip_community_iocs")] == [IP]


async def test_sharing_stale_raises_cip_error_403(sessions):
    async with sessions() as db:
        await db.execute(text("UPDATE cip_connection SET community_cursor = 5"))
        await db.commit()
    with pytest.raises(CipError) as exc:
        await pull(sessions, Cip(error(403, "sharing_stale")))
    assert (exc.value.status, exc.value.code) == (403, "sharing_stale")
    assert await scalar(sessions, "SELECT community_cursor FROM cip_connection") == 5


async def test_success_clears_sharing_stale(sessions):
    async with sessions() as db:
        await db.execute(text("UPDATE cip_connection SET sharing_stale = true"))
        await db.commit()
    await pull(sessions, Cip(page(3)))
    assert await scalar(sessions, "SELECT sharing_stale FROM cip_connection") is False


async def test_bad_response_raises_and_keeps_cursor(sessions):
    with pytest.raises(CipError) as exc:
        await pull(sessions, Cip(httpx.Response(200, json={"cursor": "x", "items": []})))
    assert exc.value.code == "bad_response"
    assert await scalar(sessions, "SELECT community_cursor FROM cip_connection") == 0


async def test_expired_entry_removed_locally_without_sync(sessions):
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    await apply(sessions, upsert("ip", IP, expires_at=past))
    async with sessions() as db:
        assert await ip_blocks.expire(db) == 1
    assert await scalar(sessions, "SELECT status FROM ip_block_entries") == "removed"
