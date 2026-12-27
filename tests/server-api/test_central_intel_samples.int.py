"""Central Intel sample view: the Dikirim list of samples offered to CIP."""
import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from fastapi import FastAPI

from app.api.routes import central_intel as ci_routes
from app.core.database import get_db
from app.core.deps import get_current_user
from app.core.redis_client import get_redis
from app.models.models import CipSentSample, MalwareSample, MalwareSampleSighting

PERMS = ("alerts:read", "agents:manage", "rules:update", "rules:create")
FILE_NAME = "secret-invoice-name.exe"
PATH = r"C:\Users\someone\Downloads\secret-path.exe"
HOST = "workstation-secret-01"
RULE = "Secret_Rule_Name"
GROUP = "group-secret"


@pytest.fixture(autouse=True)
def _current_event_loop(event_loop):
    asyncio.set_event_loop(event_loop)
    yield


@pytest.fixture
async def env(evidence_api):
    async def database():
        async with evidence_api.sessions() as db:
            yield db

    evidence_api.user = evidence_api.make_user(role="superadmin", perms=PERMS)
    app = FastAPI()
    app.include_router(ci_routes.router)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: evidence_api.user
    app.dependency_overrides[get_redis] = lambda: evidence_api.redis
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        evidence_api.api = client
        yield evidence_api


def sample(sha, state, minutes, **kw):
    return CipSentSample(sha256=sha, state=state, size=kw.pop("size", 1234), file_type="pe",
                         engine="yara", label="Emotet", sent_at=datetime.now(timezone.utc) - timedelta(minutes=minutes),
                         **kw)


async def test_sent_samples_requires_superadmin(env):
    env.user = env.make_user(role="admin", perms=PERMS)
    assert (await env.api.get("/api/central-intel/sent-samples")).status_code == 403


async def test_sent_samples_lists_newest_first_with_total(env):
    async with env.sessions() as db:
        db.add_all([sample("a" * 64, "uploaded", 5), sample("b" * 64, "known", 1),
                    sample("c" * 64, "skipped", 3, reason="sample_too_large")])
        await db.commit()
    r = await env.api.get("/api/central-intel/sent-samples", params={"limit": 2})
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 3
    assert [i["sha256"] for i in body["items"]] == ["b" * 64, "c" * 64]
    assert set(body["items"][0]) == {"sha256", "state", "reason", "size", "file_type", "engine", "label", "sent_at"}
    assert body["items"][1]["reason"] == "sample_too_large"
    page2 = (await env.api.get("/api/central-intel/sent-samples", params={"limit": 2, "offset": 2})).json()
    assert [i["sha256"] for i in page2["items"]] == ["a" * 64]
    assert (await env.api.get("/api/central-intel/sent-samples", params={"limit": 201})).status_code == 422


async def test_sent_samples_never_exposes_file_name_or_path(env):
    sha = "d" * 64
    async with env.sessions() as db:
        db.add(MalwareSample(sha256=sha, size=1234, file_type="pe", file_name=FILE_NAME, label="Emotet", stored=True))
        db.add(sample(sha, "uploaded", 1))
        await db.flush()
        db.add(MalwareSampleSighting(sha256=sha, agent_id=next(iter(env.agents.values())), group_id=GROUP,
                                     hostname=HOST, path=PATH, source="yara_match", rule=RULE))
        await db.commit()
    r = await env.api.get("/api/central-intel/sent-samples")
    assert r.status_code == 200
    raw = r.text
    for secret in (FILE_NAME, PATH, HOST, RULE, GROUP):
        assert secret not in raw
    for key in ("file_name", "path", "hostname", "group_id", "rule"):
        assert key not in r.json()["items"][0]
