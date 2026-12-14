"""GET /api/hygiene/{agent_id}/vulns reads stored findings: open only, the
caller's group only, with the time of the last scheduled scan."""
from datetime import datetime, timezone
from uuid import uuid4

import httpx
import pytest

from app.models.models import HostVulnerability, HygieneSnapshot

SCAN_AT = "2026-12-01T02:00:00+00:00"


class FakeRedis:
    def __init__(self, state):
        self.state = state

    async def hgetall(self, key):
        return dict(self.state.get(key, {}))


@pytest.fixture
async def env(evidence_api, monkeypatch):
    from fastapi import FastAPI

    from app.api.routes import hygiene
    from app.core.database import get_db
    from app.core.deps import get_current_user

    redis = FakeRedis({hygiene.SCAN_STATE_KEY: {"status": "ok", "last_attempt": SCAN_AT}})

    async def get_redis():
        return redis

    async def database():
        async with evidence_api.sessions() as db:
            yield db

    monkeypatch.setattr(hygiene, "get_redis", get_redis)
    evidence_api.fake_redis = redis
    app = FastAPI()
    app.include_router(hygiene.router)
    app.dependency_overrides[get_db] = database
    app.dependency_overrides[get_current_user] = lambda: evidence_api.user  # blue analyst
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        evidence_api.api = client
        yield evidence_api


def _vuln(agent_id, group, cve, package, **kw):
    now = datetime.now(timezone.utc)
    return HostVulnerability(agent_id=agent_id, group_id=group, hostname=f"{group}-host", cve_id=cve, package=package,
                             source="osv", first_seen=now, last_seen=now, **kw)


async def _seed(env):
    blue, red = env.agents["blue"], env.agents["red"]
    async with env.sessions() as db:
        db.add_all([
            HygieneSnapshot(agent_id=blue, group_id="blue", hostname="blue-host", packages=[
                {"name": "libssl3", "version": "3.0.2", "source": "dpkg", "source_name": "openssl"},
                {"name": "bash", "version": "5.1", "source": "dpkg"}]),
            HygieneSnapshot(agent_id=red, group_id="red", hostname="red-host",
                            packages=[{"name": "sudo", "version": "1.9", "source": "dpkg"}]),
            _vuln(blue, "blue", "CVE-2026-1", "openssl", cvss=9.8, severity="critical", title="OpenSSL overflow"),
            _vuln(blue, "blue", "CVE-2026-2", "bash", cvss=9.0, resolved_at=datetime.now(timezone.utc)),
            _vuln(red, "red", "CVE-2026-5", "sudo", cvss=7.8),
        ])
        await db.commit()


async def test_vulns_come_from_stored_findings(env):
    await _seed(env)
    r = await env.api.get(f"/api/hygiene/{env.agents['blue']}/vulns")
    assert r.status_code == 200, r.text
    assert r.json() == {
        "agent_id": str(env.agents["blue"]), "package_count": 2, "vulnerable_count": 1, "checked_at": SCAN_AT,
        "vulnerable": [{"package": {"name": "libssl3", "version": "3.0.2", "source": "dpkg"},
                        "vulns": [{"id": "CVE-2026-1", "summary": "OpenSSL overflow", "severity": "CRITICAL"}],
                        "vuln_count": 1}]}  # bash is patched (resolved)


async def test_other_group_unscanned_and_bad_id(env):
    await _seed(env)
    assert (await env.api.get(f"/api/hygiene/{env.agents['red']}/vulns")).status_code == 404
    assert (await env.api.get(f"/api/hygiene/{uuid4()}/vulns")).status_code == 404
    assert (await env.api.get("/api/hygiene/not-a-uuid/vulns")).status_code == 404
    env.fake_redis.state.clear()
    out = (await env.api.get(f"/api/hygiene/{env.agents['blue']}/vulns")).json()
    assert out["checked_at"] is None


async def test_scan_moves_to_daily_once(evidence_api):
    """The old default (6 hours) becomes 24 at startup, once: a 6 an admin sets
    afterwards stays."""
    from app.main import VULN_SCAN_HOURS_DESC, VULN_SCAN_HOURS_OLD_DESC, _seed_settings
    from app.models.models import PlatformSetting

    async def value():
        async with evidence_api.sessions() as db:
            row = await db.get(PlatformSetting, "vuln_scan_hours")
            return row.value, row.description

    await _seed_settings()
    assert await value() == ("24", VULN_SCAN_HOURS_DESC)  # fresh install

    async with evidence_api.sessions() as db:
        row = await db.get(PlatformSetting, "vuln_scan_hours")
        row.value, row.description = "6", VULN_SCAN_HOURS_OLD_DESC  # an install seeded before this change
        await db.commit()
    await _seed_settings()
    assert await value() == ("24", VULN_SCAN_HOURS_DESC)

    async with evidence_api.sessions() as db:
        (await db.get(PlatformSetting, "vuln_scan_hours")).value = "6"  # admin's choice
        await db.commit()
    await _seed_settings()
    assert await value() == ("6", VULN_SCAN_HOURS_DESC)


async def test_confidence_column_reaches_an_existing_database(evidence_api, monkeypatch):
    """A database made before host_vulnerabilities.confidence gets the column at
    startup; running the migration again changes nothing."""
    from sqlalchemy import text

    import app.main as main

    engine = evidence_api.sessions.kw["bind"]
    monkeypatch.setattr(main, "engine", engine)

    async def columns():
        async with engine.connect() as conn:
            return set((await conn.execute(text(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_name = 'host_vulnerabilities' AND table_schema = current_schema()"))).scalars())

    async with engine.begin() as conn:
        await conn.execute(text("ALTER TABLE host_vulnerabilities DROP COLUMN confidence"))
    assert "confidence" not in await columns()
    await main._migrate_host_vuln_confidence()
    await main._migrate_host_vuln_confidence()
    assert "confidence" in await columns()
