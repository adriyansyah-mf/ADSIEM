# tests/worker/test_cip_samples_upload.int.py
"""Sample upload to Central Intel (worker/cip_samples.py, upload part) against real tables
and a mock CIP transport. Needs TEST_DATABASE_URL naming a disposable PostgreSQL; the tables
the test touches are dropped and recreated for each test. Sample files live under tmp_path."""
import base64
import hashlib
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.database import Base
from app.models.models import (Agent, CipConnection, CipSentSample, IocWhitelist, MalwareHash, MalwareSample,
                               MalwareSampleSighting, MlFalsePositive, WebAllowRule, YaraRule)
from worker import cip_samples
from worker.cip_client import CipError, canonical_with_hash
from worker.cip_samples import upload_samples

SEED = b"\x01" * 32
INSTALL = uuid.UUID("11111111-1111-1111-1111-111111111111")
HOUR_AGO = datetime.now(timezone.utc) - timedelta(hours=1)
PATH = "/home/alice/Downloads/invoice_secret_name.exe"
HOSTNAME = "finance-ws-77"


def sha_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tables():
    tables = {t.__table__ for t in (Agent, CipConnection, CipSentSample, IocWhitelist, MalwareHash, MalwareSample,
                                    MalwareSampleSighting, MlFalsePositive, WebAllowRule, YaraRule)}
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
    engine = create_async_engine(url)
    tables = _tables()
    async with engine.begin() as connection:
        for table in tables:  # CASCADE: tables from earlier tests in a shared CI database may reference these
            await connection.execute(text(f'DROP TABLE IF EXISTS "{table.name}" CASCADE'))
        await connection.run_sync(lambda c: Base.metadata.create_all(c, tables=tables))
    maker = async_sessionmaker(engine, expire_on_commit=False)
    async with maker() as db:
        db.add(CipConnection(id=1, cip_url="https://cip.example.com", installation_id=INSTALL,
                             private_key=base64.b64encode(SEED).decode(), counter=0, status="connected"))
        db.add(Agent(name="ws-01", hostname=HOSTNAME, group_id="finance", token_hash="x"))
        await db.commit()
    cip_samples._missing_logged = False
    try:
        yield maker
    finally:
        await engine.dispose()


async def agent_id(sessions):
    async with sessions() as db:
        return (await db.execute(text("SELECT id FROM agents LIMIT 1"))).scalar_one()


async def seed(sessions, root, data: bytes, *, write=True, name=None):
    """A stored known_malware sample, with its file under root. Returns the sha256."""
    sha = name or sha_of(data)
    if write:
        path = root / sha[:2] / sha[2:4] / f"{sha}.bin"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    aid = await agent_id(sessions)
    async with sessions() as db:
        db.add(MalwareSample(sha256=sha, stored=True, size=len(data), file_type="pe", first_seen=HOUR_AGO))
        await db.flush()
        db.add(MalwareSampleSighting(sha256=sha, agent_id=aid, group_id="finance", hostname=HOSTNAME,
                                     path=PATH, source="known_malware", rule="Emotet",
                                     first_seen=HOUR_AGO, last_seen=HOUR_AGO))
        await db.commit()
    return sha


class Cip:
    """A mock CIP. need: "all" or a set of shas the check asks for; per-sha PUT answers in `puts`."""

    def __init__(self, need="all", rejected=(), check=None, puts=None):
        self.need, self.rejected, self.check, self.puts = need, list(rejected), check, puts or {}
        self.requests: list[httpx.Request] = []
        self.put_bodies: dict[str, bytes] = {}

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path.endswith("/samples/check"):
            if self.check is not None:
                return self.check(request)
            items = json.loads(request.content)["items"]
            bad = {r["index"] for r in self.rejected}
            need = [i["sha256"] for n, i in enumerate(items) if n not in bad and (self.need == "all" or i["sha256"] in self.need)]
            return httpx.Response(200, json={"need": need, "rejected": self.rejected})
        sha = request.url.path.rsplit("/", 1)[1]
        self.put_bodies[sha] = request.content
        return self.puts.get(sha) or httpx.Response(201, json={"stored": True, "duplicate": False})

    def checks(self):
        return [r for r in self.requests if r.url.path.endswith("/samples/check")]

    def put_requests(self):
        return [r for r in self.requests if r.method == "PUT"]


def error(status, code):
    return httpx.Response(status, json={"error": {"code": code, "message": "m"}})


async def run(sessions, cip, root, **kw):
    async with httpx.AsyncClient(transport=httpx.MockTransport(cip)) as client:
        async with sessions() as db:
            return await upload_samples(db, client=client, retry_delay=0, root=str(root), **kw)


async def rows(sessions):
    async with sessions() as db:
        return {r.sha256: (r.state, r.reason) for r in
                (await db.execute(text("SELECT sha256, state, reason FROM cip_sent_samples"))).all()}


async def test_checks_then_puts_only_needed(sessions, tmp_path):
    a = await seed(sessions, tmp_path, b"MZ-first-sample")
    b = await seed(sessions, tmp_path, b"MZ-second-sample")
    cip = Cip(need={a})
    assert await run(sessions, cip, tmp_path) == 1
    assert [r.url.path.rsplit("/", 1)[1] for r in cip.put_requests()] == [a]
    assert await rows(sessions) == {a: ("uploaded", None), b: ("known", None)}


async def test_put_is_signed_over_path_hash_and_streams_exact_bytes(sessions, tmp_path):
    data = os.urandom(2_500_000) + b"tail"  # more than two 1 MiB chunks
    sha = await seed(sessions, tmp_path, data)
    cip = Cip()
    await run(sessions, cip, tmp_path)
    (req,) = cip.put_requests()
    assert req.headers["content-length"] == str(len(data))
    assert hashlib.sha256(cip.put_bodies[sha]).hexdigest() == sha
    path = req.url.path
    assert path == f"/api/v1/sync/samples/{sha}"
    canonical = canonical_with_hash("PUT", path, int(req.headers["x-cip-timestamp"]),
                                    int(req.headers["x-cip-counter"]), sha)
    Ed25519PrivateKey.from_private_bytes(SEED).public_key().verify(
        base64.b64decode(req.headers["x-cip-signature"]), canonical.encode())


async def test_check_payload_has_no_file_name_or_path(sessions, tmp_path):
    await seed(sessions, tmp_path, b"MZ-no-leak")
    cip = Cip()
    await run(sessions, cip, tmp_path)
    text_body = b"".join(r.content for r in cip.checks()).decode()
    items = json.loads(text_body)["items"]
    assert set(items[0]) == {"sha256", "size", "file_type", "label", "engine", "first_seen"}
    for secret in ("alice", "Downloads", HOSTNAME, "finance"):
        assert secret not in text_body


@pytest.mark.parametrize("answer", [
    lambda r: httpx.Response(200, content=b"<html>not json</html>"),
    lambda r: httpx.Response(200, json={"rejected": []}),
    lambda r: httpx.Response(200, json=["need"]),
], ids=["malformed_body", "missing_need", "not_an_object"])
async def test_bad_check_answer_records_nothing_and_is_retried(sessions, tmp_path, answer):
    a = await seed(sessions, tmp_path, b"MZ-bad-answer-a")
    b = await seed(sessions, tmp_path, b"MZ-bad-answer-b")
    with pytest.raises(CipError) as caught:
        await run(sessions, Cip(check=answer), tmp_path)
    assert (caught.value.status, caught.value.code) == (200, "bad_response")
    assert await rows(sessions) == {}
    assert await run(sessions, Cip(), tmp_path) == 2
    assert await rows(sessions) == {a: ("uploaded", None), b: ("uploaded", None)}


async def test_unlisted_put_error_propagates_after_one_retry(sessions, tmp_path):
    a = await seed(sessions, tmp_path, b"MZ-put-500")
    cip = Cip(puts={a: error(500, "internal")})
    with pytest.raises(CipError) as caught:
        await run(sessions, cip, tmp_path)
    assert caught.value.status == 500
    assert len(cip.put_requests()) == 2  # one retry, then raised
    assert await rows(sessions) == {}


async def test_rejected_and_too_large_become_skipped_and_are_not_retried(sessions, tmp_path):
    a = await seed(sessions, tmp_path, b"MZ-aaa")
    b = await seed(sessions, tmp_path, b"MZ-bbb")
    c = await seed(sessions, tmp_path, b"MZ-ccc")
    first = Cip(rejected=[{"index": 0, "code": "bad_enum"}], puts={})
    order = sorted([a, b, c], key=lambda s: s)  # same first_seen: ordered by sha
    # whichever sha sits at index 0 is rejected; the next one is refused as too large
    first.puts[order[1]] = error(413, "sample_too_large")
    assert await run(sessions, first, tmp_path) == 1
    state = await rows(sessions)
    assert state[order[0]] == ("skipped", "bad_enum")
    assert state[order[1]] == ("skipped", "sample_too_large")
    assert state[order[2]] == ("uploaded", None)
    second = Cip()
    assert await run(sessions, second, tmp_path) == 0
    assert second.requests == []  # nothing is offered twice


async def test_sha256_mismatch_becomes_skipped(sessions, tmp_path):
    a = await seed(sessions, tmp_path, b"MZ-mismatch")
    await run(sessions, Cip(puts={a: error(422, "sha256_mismatch")}), tmp_path)
    assert await rows(sessions) == {a: ("skipped", "sha256_mismatch")}


async def test_check_first_is_tried_again_next_cycle(sessions, tmp_path):
    a = await seed(sessions, tmp_path, b"MZ-check-first")
    assert await run(sessions, Cip(puts={a: error(409, "check_first")}), tmp_path) == 0
    assert await rows(sessions) == {}
    assert await run(sessions, Cip(), tmp_path) == 1
    assert await rows(sessions) == {a: ("uploaded", None)}


async def test_samples_unavailable_is_silent(sessions, tmp_path):
    """[RF4] CIP without sample storage: nothing written, no last_error, tried again next cycle."""
    a = await seed(sessions, tmp_path, b"MZ-unavailable")
    cip = Cip(check=lambda r: error(503, "samples_unavailable"))
    assert await run(sessions, cip, tmp_path) == 0
    assert await rows(sessions) == {}
    async with sessions() as db:
        assert (await db.execute(text("SELECT last_error FROM cip_connection"))).scalar_one() is None
    assert len(cip.checks()) == 1  # not retried: it is not a transient fault
    assert await run(sessions, Cip(), tmp_path) == 1
    assert await rows(sessions) == {a: ("uploaded", None)}


async def test_put_samples_unavailable_is_silent(sessions, tmp_path):
    a = await seed(sessions, tmp_path, b"MZ-put-unavailable")
    assert await run(sessions, Cip(puts={a: error(503, "samples_unavailable")}), tmp_path) == 0
    assert await rows(sessions) == {}


async def test_file_vanished_between_check_and_put_is_skipped_quietly(sessions, tmp_path):
    """[RF3] The file goes away after check: no PUT for it, no error, the next sha still goes."""
    a = await seed(sessions, tmp_path, b"MZ-vanishing")
    b = await seed(sessions, tmp_path, b"MZ-stays")
    gone, stays = sorted([a, b])[0], sorted([a, b])[1]

    def check(request):
        os.remove(tmp_path / gone[:2] / gone[2:4] / f"{gone}.bin")
        return httpx.Response(200, json={"need": [gone, stays], "rejected": []})
    cip = Cip(check=check)
    assert await run(sessions, cip, tmp_path) == 1
    assert [r.url.path.rsplit("/", 1)[1] for r in cip.put_requests()] == [stays]
    assert await rows(sessions) == {stays: ("uploaded", None)}


async def test_uploads_capped_at_20_per_cycle_and_2_checks(sessions, tmp_path):
    async with sessions() as db:
        aid = await agent_id(sessions)
        for n in range(450):
            sha = f"{n:064x}"
            path = tmp_path / sha[:2] / sha[2:4] / f"{sha}.bin"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"MZ")
            db.add(MalwareSample(sha256=sha, stored=True, size=2, file_type="pe",
                                 first_seen=HOUR_AGO + timedelta(seconds=n)))
        await db.flush()
        for n in range(450):
            db.add(MalwareSampleSighting(sha256=f"{n:064x}", agent_id=aid, group_id="finance", hostname=HOSTNAME,
                                         path=PATH, source="known_malware", rule="Emotet",
                                         first_seen=HOUR_AGO, last_seen=HOUR_AGO))
        await db.commit()
    cip = Cip()
    assert await run(sessions, cip, tmp_path) == 20
    assert len(cip.checks()) == 2
    assert len(cip.put_requests()) == 20


async def test_budget_stops_new_uploads(sessions, tmp_path):
    await seed(sessions, tmp_path, b"MZ-budget")
    cip = Cip()
    assert await run(sessions, cip, tmp_path, budget_seconds=0) == 0
    assert cip.put_requests() == []


async def test_samples_dir_missing_logs_once_and_skips(sessions, tmp_path):
    cip = Cip()
    gone = tmp_path / "nope"
    assert await run(sessions, cip, gone) == 0
    assert await run(sessions, cip, gone) == 0
    assert cip.requests == []
    assert cip_samples._missing_logged is True


async def test_put_busy_is_silent_and_tried_again_next_cycle(sessions, tmp_path):
    """CIP answers 429 busy on PUT: no row, no error, the cycle stops, the next cycle uploads."""
    a = await seed(sessions, tmp_path, b"MZ-busy-a")
    b = await seed(sessions, tmp_path, b"MZ-busy-b")
    cip = Cip(puts={a: error(429, "busy"), b: error(429, "busy")})
    assert await run(sessions, cip, tmp_path) == 0
    assert await rows(sessions) == {}
    assert len(cip.put_requests()) == 1  # not retried within the cycle: 429 is not a fault
    async with sessions() as db:
        assert (await db.execute(text("SELECT last_error FROM cip_connection"))).scalar_one() is None
    assert await run(sessions, Cip(), tmp_path) == 2
    assert await rows(sessions) == {a: ("uploaded", None), b: ("uploaded", None)}
