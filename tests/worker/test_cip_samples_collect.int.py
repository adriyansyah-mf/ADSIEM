# tests/worker/test_cip_samples_collect.int.py
"""Which stored samples Central Intel may be offered (worker/cip_samples.py, selection part).
Needs TEST_DATABASE_URL naming a disposable PostgreSQL; the tables the test touches
are dropped and recreated for each test. Sample files are written under tmp_path."""
import json
import os
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.database import Base
from app.models.models import (Agent, CipSentSample, IocWhitelist, MalwareHash, MalwareSample,
                               MalwareSampleSighting, MlFalsePositive, WebAllowRule, YaraRule)
from worker import cip_samples
from worker.cip_samples import MAX_SAMPLE_BYTES, collect_candidates, sample_file

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
HOUR_AGO = datetime.now(timezone.utc) - timedelta(hours=1)
BUILTIN = "rule Win_Test { condition: true } rule Qakbot { condition: true }"


def _tables():
    tables = {t.__table__ for t in (Agent, CipSentSample, IocWhitelist, MalwareHash, MalwareSample,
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
    try:
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()


@pytest.fixture
async def agent_id(sessions):
    agent = Agent(name="ws-01", hostname="host1", group_id="finance", token_hash="x")
    await add(sessions, agent)
    return agent.id


async def add(sessions, *rows):
    async with sessions() as db:
        db.add_all(rows)
        await db.commit()


def write(root, sha, data=b"MZ\x90\x00"):
    path = root / sha[:2] / sha[2:4] / f"{sha}.bin"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def sample(sha, **kw):
    kw.setdefault("stored", True)
    kw.setdefault("size", 4)
    kw.setdefault("file_type", "pe")
    kw.setdefault("first_seen", HOUR_AGO)
    return MalwareSample(sha256=sha, **kw)


def sighting(sha, agent, source, rule="", path="/home/alice/x.exe"):
    return MalwareSampleSighting(sha256=sha, agent_id=agent, group_id="finance", hostname="host1", path=path,
                                 source=source, rule=rule, first_seen=HOUR_AGO, last_seen=HOUR_AGO)


async def candidates(sessions, root, limit=100):
    async with sessions() as db:
        return await collect_candidates(db, limit, str(root))


def shas(found):
    return [c.sha256 for c in found]


async def test_known_malware_sample_is_candidate(sessions, agent_id, tmp_path):
    write(tmp_path, SHA_A)
    await add(sessions, sample(SHA_A, label="Emotet"), sighting(SHA_A, agent_id, "known_malware", "Emotet"))
    found = await candidates(sessions, tmp_path)
    assert shas(found) == [SHA_A]
    c = found[0]
    assert (c.engine, c.size, c.file_type, c.first_seen) == ("known_malware", 4, "pe", HOUR_AGO)


async def test_builtin_yara_sample_is_candidate(sessions, agent_id, tmp_path):
    write(tmp_path, SHA_A)
    await add(sessions, YaraRule(name="builtin/test.yar", origin="builtin", content=BUILTIN),
              sample(SHA_A), sighting(SHA_A, agent_id, "yara_match", "Win_Test"))
    found = await candidates(sessions, tmp_path)
    assert [(c.sha256, c.engine) for c in found] == [(SHA_A, "yara_builtin")]


async def test_cip_origin_yara_sample_is_candidate(sessions, agent_id, tmp_path):
    write(tmp_path, SHA_A)
    await add(sessions, YaraRule(name="cip/pack.yar", origin="cip", content="rule Cip_Pack { condition: true }"),
              sample(SHA_A), sighting(SHA_A, agent_id, "yara_match", "Cip_Pack"))
    assert shas(await candidates(sessions, tmp_path)) == [SHA_A]


async def test_ml_only_sample_is_not_candidate(sessions, agent_id, tmp_path):
    write(tmp_path, SHA_A)
    await add(sessions, sample(SHA_A), sighting(SHA_A, agent_id, "ml_detection", "malicious 0.97"))
    assert await candidates(sessions, tmp_path) == []


async def test_local_yara_rule_with_builtin_name_is_not_candidate(sessions, agent_id, tmp_path):
    """[RF2] A local rule can reuse a builtin identifier: the match could be either, so it stays local."""
    write(tmp_path, SHA_A)
    await add(sessions, YaraRule(name="builtin/test.yar", origin="builtin", content=BUILTIN),
              YaraRule(name="mine", origin="manual", content="rule Win_Test { condition: false }"),
              sample(SHA_A), sighting(SHA_A, agent_id, "yara_match", "Win_Test"))
    assert await candidates(sessions, tmp_path) == []


async def test_local_yara_only_is_not_candidate(sessions, agent_id, tmp_path):
    write(tmp_path, SHA_A)
    await add(sessions, YaraRule(name="mine", origin="manual", content="rule Acme_Secret { condition: true }"),
              sample(SHA_A), sighting(SHA_A, agent_id, "yara_match", "Acme_Secret"))
    assert await candidates(sessions, tmp_path) == []


async def test_ml_false_positive_and_allowed_hash_are_excluded(sessions, agent_id, tmp_path):
    for sha in (SHA_A, SHA_B, SHA_C):
        write(tmp_path, sha)
    await add(sessions, sample(SHA_A), sample(SHA_B), sample(SHA_C),
              MlFalsePositive(sha256=SHA_A), MalwareHash(sha256=SHA_B, source="analyst", status="allowed"))
    await add(sessions, *[sighting(s, agent_id, "known_malware") for s in (SHA_A, SHA_B, SHA_C)])
    assert shas(await candidates(sessions, tmp_path)) == [SHA_C]


async def test_whitelisted_hash_is_excluded(sessions, agent_id, tmp_path):
    write(tmp_path, SHA_A)
    await add(sessions, sample(SHA_A), sighting(SHA_A, agent_id, "known_malware"),
              IocWhitelist(ioc_type="sha256", value=SHA_A, group_id="g9"))
    assert await candidates(sessions, tmp_path) == []


async def test_unstored_or_missing_file_is_not_candidate(sessions, agent_id, tmp_path):
    """[RF3] stored=false, or stored=true with the file gone, never offers a sample."""
    write(tmp_path, SHA_A)
    await add(sessions, sample(SHA_A, stored=False), sample(SHA_B))
    await add(sessions, sighting(SHA_A, agent_id, "known_malware"), sighting(SHA_B, agent_id, "known_malware"))
    assert await candidates(sessions, tmp_path) == []


async def test_oversize_sample_is_not_candidate(sessions, agent_id, tmp_path):
    write(tmp_path, SHA_A)
    write(tmp_path, SHA_B)
    await add(sessions, sample(SHA_A, size=MAX_SAMPLE_BYTES + 1), sample(SHA_B, size=MAX_SAMPLE_BYTES))
    await add(sessions, sighting(SHA_A, agent_id, "known_malware"), sighting(SHA_B, agent_id, "known_malware"))
    assert shas(await candidates(sessions, tmp_path)) == [SHA_B]


async def test_already_sent_is_not_candidate(sessions, agent_id, tmp_path):
    write(tmp_path, SHA_A)
    write(tmp_path, SHA_B)
    await add(sessions, sample(SHA_A), sample(SHA_B), CipSentSample(sha256=SHA_A, state="skipped", reason="x"))
    await add(sessions, sighting(SHA_A, agent_id, "known_malware"), sighting(SHA_B, agent_id, "known_malware"))
    assert shas(await candidates(sessions, tmp_path)) == [SHA_B]


async def test_label_is_family_only_when_public(sessions, agent_id, tmp_path):
    write(tmp_path, SHA_A)
    write(tmp_path, SHA_B)
    await add(sessions, MalwareHash(sha256="d" * 64, source="malwarebazaar", status="active", label="Emotet"),
              sample(SHA_A, label="AcmeCorp-incident42"), sample(SHA_B, label="Emotet"))
    await add(sessions, sighting(SHA_A, agent_id, "known_malware", "AcmeCorp-incident42"),
              sighting(SHA_B, agent_id, "known_malware", "Emotet"))
    by = {c.sha256: c for c in await candidates(sessions, tmp_path)}
    assert by[SHA_A].label is None
    assert by[SHA_B].label == "Emotet"


async def test_candidate_json_has_no_private_fields(sessions, agent_id, tmp_path):
    write(tmp_path, SHA_A)
    await add(sessions, sample(SHA_A, file_name="invoice_alice.exe", label="invoice_alice.exe"),
              sighting(SHA_A, agent_id, "known_malware", "invoice_alice.exe", path="/home/alice/invoice_alice.exe"))
    (c,) = await candidates(sessions, tmp_path)
    blob = json.dumps(c.to_json())
    for private in ("invoice_alice", "alice", "host1", "finance", str(tmp_path), ".bin"):
        assert private not in blob
    assert c.to_json()["sha256"] == SHA_A


async def test_limit_is_applied_after_filters(sessions, agent_id, tmp_path):
    shas_ = [str(i) * 64 for i in range(1, 6)]
    for i, sha in enumerate(shas_):
        if i != 0:
            write(tmp_path, sha)  # the oldest has no file
    await add(sessions, *[sample(s, first_seen=HOUR_AGO + timedelta(minutes=i)) for i, s in enumerate(shas_)])
    await add(sessions, *[sighting(s, agent_id, "known_malware") for s in shas_])
    assert shas(await candidates(sessions, tmp_path, limit=2)) == shas_[1:3]


async def test_empty_file_type_is_sent_as_data(sessions, agent_id, tmp_path):
    """CIP rejects an empty file_type as bad_enum, which would skip the sample for good."""
    write(tmp_path, SHA_A)
    await add(sessions, sample(SHA_A, file_type=""), sighting(SHA_A, agent_id, "known_malware", "Emotet"))
    (c,) = await candidates(sessions, tmp_path)
    assert c.file_type == "data"
    assert c.to_json()["file_type"] == "data"


def test_path_traversal_sha_is_rejected(tmp_path):
    write(tmp_path, SHA_A)
    assert sample_file(str(tmp_path), SHA_A) == tmp_path / "aa" / "aa" / f"{SHA_A}.bin"
    assert sample_file(str(tmp_path), SHA_B) is None  # no such file
    for bad in ("../" * 8 + "etc/passwd", "A" * 64, "a" * 63, "a" * 65, "", "../../" + "a" * 58, "a" * 62 + "/.", None):
        assert sample_file(str(tmp_path), bad) is None


def test_symlink_outside_root_is_rejected(tmp_path):
    root = tmp_path / "root"
    outside = tmp_path / "secret.bin"
    outside.write_bytes(b"x")
    (root / "aa" / "aa").mkdir(parents=True)
    try:
        (root / "aa" / "aa" / f"{SHA_A}.bin").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    assert sample_file(str(root), SHA_A) is None
