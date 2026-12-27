# tests/worker/test_cip_upload.int.py
"""Central Intel IOC and feedback upload against real tables and a mock CIP transport.
Needs TEST_DATABASE_URL naming a disposable PostgreSQL; the tables the test touches
live in a throwaway schema per test."""
import base64
import json
import os
import uuid

import httpx
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.database import Base
from app.models.models import (Agent, Alert, CipConnection, CipPendingFeedback, CipSentIoc, CipUploadCursor,
                               IocWhitelist, IPBlockEntry, MalwareHash, MalwareSample, MalwareSampleSighting,
                               MlFalsePositive, WebAllowRule, WebBlockEntry, YaraRule)
from worker import cip_upload
from worker.cip_client import CipError

SEED = b"\x01" * 32
INSTALL = uuid.UUID("11111111-1111-1111-1111-111111111111")
PUBLIC = "185.220.101.1/32"


def _tables():
    tables = {t.__table__ for t in (Agent, Alert, CipConnection, CipPendingFeedback, CipSentIoc, CipUploadCursor,
                                    IocWhitelist, IPBlockEntry, MalwareHash, MalwareSample, MalwareSampleSighting,
                                    MlFalsePositive, WebAllowRule, WebBlockEntry, YaraRule)}
    while True:
        dependencies = {fk.column.table for table in tables for fk in table.foreign_keys}
        if dependencies <= tables:
            return list(tables)
        tables |= dependencies


@pytest.fixture
async def sessions():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("needs disposable PostgreSQL TEST_DATABASE_URL")
    schema = "cipupload_test_" + uuid.uuid4().hex
    admin = create_async_engine(url)
    async with admin.begin() as connection:
        await connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(url, connect_args={"server_settings": {"search_path": f"{schema},public"}},
                                 execution_options={"schema_translate_map": {None: schema}})
    tables = _tables()
    async with engine.begin() as connection:
        await connection.run_sync(lambda c: Base.metadata.create_all(c, tables=tables))
    maker = async_sessionmaker(engine, expire_on_commit=False)
    async with maker() as db:
        db.add(CipConnection(id=1, cip_url="https://cip.example.com", installation_id=INSTALL,
                             private_key=base64.b64encode(SEED).decode(), counter=0, status="connected"))
        await db.commit()
    try:
        yield maker
    finally:
        await engine.dispose()
        async with admin.begin() as connection:
            await connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


class Cip:
    """A mock CIP: records each request, answers with `answers` in order, then 200 accepting everything."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if self.answers:
            answer = self.answers.pop(0)
            if isinstance(answer, Exception):
                raise answer
            return answer
        body = json.loads(request.content)
        return httpx.Response(200, json={"accepted": len(body.get("items", [])), "rejected": []})

    def bodies(self):
        return [json.loads(r.content) for r in self.requests]


def error(status, code="boom"):
    return httpx.Response(status, json={"error": {"code": code, "message": "m"}})


async def upload(sessions, cip, fn=None, **kw):
    async with httpx.AsyncClient(transport=httpx.MockTransport(cip)) as client:
        async with sessions() as db:
            return await (fn or cip_upload.upload_iocs)(db, client=client, retry_delay=0, **kw)


async def scalar(sessions, sql):
    async with sessions() as db:
        return (await db.execute(text(sql))).scalar_one()


async def add(sessions, *rows):
    async with sessions() as db:
        db.add_all(rows)
        await db.commit()


def ip(cidr, **kw):
    return IPBlockEntry(cidr=cidr, group_id="default", source="manual", **kw)


async def bulk_ips(sessions, n):
    async with sessions() as db:
        await db.execute(text(
            "INSERT INTO ip_block_entries (id, cidr, group_id, source, status, reason, created_at, updated_at) "
            "SELECT gen_random_uuid(), '45.' || (i / 256) || '.' || (i % 256) || '.7/32', 'default', 'manual', "
            "'active', '', now(), now() FROM generate_series(0, :n - 1) AS i"), {"n": n})
        await db.commit()


async def test_empty_batch_still_posted(sessions):
    cip = Cip()
    assert await upload(sessions, cip) == 0
    assert len(cip.requests) == 1
    request = cip.requests[0]
    assert request.method == "POST" and request.url.path == "/api/v1/sync/iocs"
    body = cip.bodies()[0]
    assert body["items"] == [] and uuid.UUID(body["batch_id"])
    assert await scalar(sessions, "SELECT last_upload_ok_at IS NOT NULL FROM cip_connection")
    assert await scalar(sessions, "SELECT count(*) FROM cip_upload_cursors") == 4


async def test_sent_log_written_and_cursor_advanced_on_200(sessions):
    await add(sessions, ip(PUBLIC), ip("45.33.32.156/32"))
    cip = Cip()
    assert await upload(sessions, cip) == 2
    body = cip.bodies()[0]
    assert {i["value"] for i in body["items"]} == {PUBLIC, "45.33.32.156/32"}
    async with sessions() as db:
        rows = (await db.execute(text(
            "SELECT batch_id, ioc_type, value, kind, category, sent_at FROM cip_sent_iocs ORDER BY value"))).all()
    assert [(r.ioc_type, r.value) for r in rows] == [("ip", "185.220.101.1/32"), ("ip", "45.33.32.156/32")] \
        or [(r.ioc_type, r.value) for r in rows] == [("ip", "45.33.32.156/32"), ("ip", "185.220.101.1/32")]
    assert {str(r.batch_id) for r in rows} == {body["batch_id"]}
    assert all(r.kind and r.category and r.sent_at for r in rows)
    seq = await scalar(sessions, "SELECT max(seq) FROM ip_block_entries")
    assert await scalar(sessions, "SELECT position FROM cip_upload_cursors WHERE source = 'ip_block_entries'") == str(seq)
    # next cycle sends nothing new
    cip2 = Cip()
    assert await upload(sessions, cip2) == 0
    assert cip2.bodies()[0]["items"] == []
    assert await scalar(sessions, "SELECT count(*) FROM cip_sent_iocs") == 2


async def test_rejected_items_not_logged_but_cursor_advances(sessions):
    await add(sessions, ip(PUBLIC), ip("45.33.32.156/32"))
    cip = Cip(httpx.Response(200, json={"accepted": 1, "rejected": [{"index": 0, "code": "too_broad"}]}))
    assert await upload(sessions, cip) == 1
    sent = cip.bodies()[0]["items"]
    logged = await scalar(sessions, "SELECT string_agg(value, ',') FROM cip_sent_iocs")
    assert logged == sent[1]["value"]
    seq = await scalar(sessions, "SELECT max(seq) FROM ip_block_entries")
    assert await scalar(sessions, "SELECT position FROM cip_upload_cursors WHERE source = 'ip_block_entries'") == str(seq)


async def test_cursor_not_advanced_on_error(sessions):
    await add(sessions, ip(PUBLIC))
    cip = Cip(error(500), error(500))
    with pytest.raises(CipError) as exc:
        await upload(sessions, cip)
    assert exc.value.status == 500
    assert await scalar(sessions, "SELECT count(*) FROM cip_sent_iocs") == 0
    assert await scalar(sessions, "SELECT count(*) FROM cip_upload_cursors") == 0
    assert await scalar(sessions, "SELECT last_upload_ok_at IS NULL FROM cip_connection")


async def test_retry_reuses_batch_id_on_5xx_and_transport_error(sessions):
    await add(sessions, ip(PUBLIC))
    cip = Cip(error(503))
    assert await upload(sessions, cip) == 1
    assert len(cip.requests) == 2
    first, second = cip.bodies()
    assert first["batch_id"] == second["batch_id"] and first["items"] == second["items"]
    assert await scalar(sessions, "SELECT count(*) FROM cip_sent_iocs") == 1

    cip = Cip(httpx.ConnectError("down"), httpx.ConnectError("down"))
    await add(sessions, ip("45.33.32.156/32"))
    with pytest.raises(CipError) as exc:
        await upload(sessions, cip)
    assert exc.value.code == "transport_error"
    assert len(cip.requests) == 2
    assert await scalar(sessions, "SELECT count(*) FROM cip_sent_iocs") == 1


@pytest.mark.parametrize("fn", ["upload_iocs", "upload_feedback"])
@pytest.mark.parametrize("exc", [httpx.ReadTimeout("slow"), httpx.ReadError("reset"),
                                 httpx.RemoteProtocolError("eof"), httpx.WriteError("pipe")])
async def test_non_retriable_transport_error_is_not_retried(sessions, fn, exc):
    await add(sessions, ip(PUBLIC), CipPendingFeedback(ioc_type="ip", value="203.0.113.9"))
    cip = Cip(exc)
    with pytest.raises(CipError) as raised:
        await upload(sessions, cip, getattr(cip_upload, fn))
    assert raised.value.code == "transport_error"
    assert len(cip.requests) == 1


async def test_feedback_retriable_error_retries_once(sessions):
    await add(sessions, CipPendingFeedback(ioc_type="ip", value="203.0.113.9"))
    cip = Cip(httpx.ConnectError("down"))
    assert await upload(sessions, cip, cip_upload.upload_feedback) == 1
    assert len(cip.requests) == 2


@pytest.mark.parametrize("status,code", [(400, "bad"), (403, "forbidden"), (413, "batch_too_large"),
                                         (422, "invalid_body"), (429, "rate_limited")])
async def test_4xx_not_retried(sessions, status, code):
    await add(sessions, ip(PUBLIC))
    cip = Cip(error(status, code))
    with pytest.raises(CipError) as exc:
        await upload(sessions, cip)
    assert (exc.value.status, exc.value.code) == (status, code)
    assert len(cip.requests) == 1
    assert await scalar(sessions, "SELECT count(*) FROM cip_sent_iocs") == 0
    assert await scalar(sessions, "SELECT count(*) FROM cip_upload_cursors") == 0


async def test_batches_capped_at_5_per_cycle(sessions):
    await bulk_ips(sessions, 26000)
    cip = Cip()
    assert await upload(sessions, cip) == 25000
    assert len(cip.requests) == cip_upload.MAX_BATCHES_PER_CYCLE == 5
    assert len({b["batch_id"] for b in cip.bodies()}) == 5
    assert await scalar(sessions, "SELECT count(*) FROM cip_sent_iocs") == 25000
    cip = Cip()
    assert await upload(sessions, cip) == 1000
    assert len(cip.requests) == 1
    assert await scalar(sessions, "SELECT count(*) FROM cip_sent_iocs") == 26000
    assert await scalar(sessions, "SELECT count(DISTINCT value) FROM cip_sent_iocs") == 26000


async def test_batch_never_exceeds_5000(sessions):
    await bulk_ips(sessions, 5001)
    cip = Cip()
    assert await upload(sessions, cip) == 5001
    assert [len(b["items"]) for b in cip.bodies()] == [5000, 1]


async def test_exactly_5000_then_one_empty_batch(sessions):
    await bulk_ips(sessions, 5000)
    cip = Cip()
    assert await upload(sessions, cip) == 5000
    assert [len(b["items"]) for b in cip.bodies()] == [5000, 0]


async def test_feedback_sent_once(sessions):
    await add(sessions, CipPendingFeedback(ioc_type="ip", value="45.33.32.156"),
              CipPendingFeedback(ioc_type="domain", value="x.example.com"))
    cip = Cip()
    assert await upload(sessions, cip, cip_upload.upload_feedback) == 2
    request = cip.requests[0]
    assert request.url.path == "/api/v1/sync/feedback"
    assert cip.bodies()[0] == {"items": [{"type": "ip", "value": "45.33.32.156", "reason": "false_positive"},
                                         {"type": "domain", "value": "x.example.com", "reason": "false_positive"}]}
    assert await scalar(sessions, "SELECT count(*) FROM cip_pending_feedback WHERE sent_at IS NULL") == 0
    assert await upload(sessions, cip, cip_upload.upload_feedback) == 0
    assert len(cip.requests) == 1


async def test_no_feedback_request_when_queue_empty(sessions):
    cip = Cip()
    assert await upload(sessions, cip, cip_upload.upload_feedback) == 0
    assert cip.requests == []


async def test_feedback_not_marked_sent_on_error_and_retried(sessions):
    await add(sessions, CipPendingFeedback(ioc_type="ip", value="45.33.32.156"))
    cip = Cip(error(500), error(502))
    with pytest.raises(CipError):
        await upload(sessions, cip, cip_upload.upload_feedback)
    assert await scalar(sessions, "SELECT count(*) FROM cip_pending_feedback WHERE sent_at IS NULL") == 1
    assert len(cip.requests) == 2
    cip = Cip(error(500))
    assert await upload(sessions, cip, cip_upload.upload_feedback) == 1
    assert await scalar(sessions, "SELECT count(*) FROM cip_pending_feedback WHERE sent_at IS NULL") == 0


async def test_feedback_capped_at_5000(sessions):
    async with sessions() as db:
        await db.execute(text("INSERT INTO cip_pending_feedback (ioc_type, value, reason, created_at) "
                              "SELECT 'domain', 'd' || i || '.example.com', 'false_positive', now() "
                              "FROM generate_series(1, 5001) AS i"))
        await db.commit()
    cip = Cip()
    assert await upload(sessions, cip, cip_upload.upload_feedback) == 5000
    assert len(cip.bodies()[0]["items"]) == 5000
    assert await scalar(sessions, "SELECT count(*) FROM cip_pending_feedback WHERE sent_at IS NULL") == 1
