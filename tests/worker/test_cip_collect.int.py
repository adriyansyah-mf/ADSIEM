# tests/worker/test_cip_collect.int.py
"""Central Intel IOC collector against real tables. Needs TEST_DATABASE_URL naming
a disposable PostgreSQL; each test gets its own schema, dropped afterwards."""
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.database import Base
from app.models.models import (Agent, Alert, CipUploadCursor, IocWhitelist, IPBlockEntry, MalwareHash,
                               MalwareSample, MalwareSampleSighting, MlFalsePositive, WebAllowRule,
                               WebBlockEntry, YaraRule)
from worker import cip_collect

PUBLIC = "185.220.101.1/32"
SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
HOUR_AGO = datetime.now(timezone.utc) - timedelta(hours=1)


@pytest.fixture
async def sessions():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("needs disposable PostgreSQL TEST_DATABASE_URL")
    schema = "cipcollect_test_" + uuid4().hex
    admin = create_async_engine(url)
    async with admin.begin() as connection:
        await connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(url, connect_args={"server_settings": {"search_path": f"{schema},public"}},
                                 execution_options={"schema_translate_map": {None: schema}})
    tables = {t.__table__ for t in (Agent, Alert, CipUploadCursor, IocWhitelist, IPBlockEntry, MalwareHash,
                                    MalwareSample, MalwareSampleSighting, MlFalsePositive, WebAllowRule,
                                    WebBlockEntry, YaraRule)}
    while True:
        dependencies = {fk.column.table for table in tables for fk in table.foreign_keys}
        if dependencies <= tables:
            break
        tables |= dependencies
    async with engine.begin() as connection:
        await connection.run_sync(lambda c: Base.metadata.create_all(c, tables=list(tables)))
    try:
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()
        async with admin.begin() as connection:
            await connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


async def add(sessions, *rows):
    async with sessions() as db:
        db.add_all(rows)
        await db.commit()


async def collect(sessions, limit=5000):
    async with sessions() as db:
        return await cip_collect.collect(db, limit=limit)


async def save_cursors(sessions, positions):
    async with sessions() as db:
        for source, position in positions.items():
            await db.execute(text(
                "INSERT INTO cip_upload_cursors (source, position, updated_at) VALUES (:s, :p, now()) "
                "ON CONFLICT (source) DO UPDATE SET position = EXCLUDED.position"), {"s": source, "p": position})
        await db.commit()


def ip(cidr, source="manual", **kw):
    return IPBlockEntry(cidr=cidr, group_id=kw.pop("group_id", "default"), source=source, **kw)


def web(domain, source="manual", **kw):
    return WebBlockEntry(domain=domain, group_id=kw.pop("group_id", "default"), source=source, **kw)


def values(reports):
    return {(r.type, r.value) for r in reports}


async def max_seq(sessions, table):
    async with sessions() as db:
        return (await db.execute(text(f"SELECT max(seq) FROM {table}"))).scalar_one()


async def agent(sessions):
    a = Agent(name="ws-01", hostname="host1", group_id="finance", token_hash="x")
    await add(sessions, a)
    return a.id


async def test_private_and_internal_ips_never_sent(sessions):
    await add(sessions, ip("10.1.2.3/32", reason="Case 12 remediation"), ip("100.64.0.1/32"),
              ip("192.168.0.0/24"), ip("185.220.0.0/16"))
    reports, positions = await collect(sessions)
    assert reports == []
    assert positions["ip_block_entries"] == str(await max_seq(sessions, "ip_block_entries"))
    await add(sessions, ip(PUBLIC))
    await save_cursors(sessions, positions)
    reports, _ = await collect(sessions)
    assert values(reports) == {("ip", PUBLIC)}


async def test_feed_and_community_rows_never_sent(sessions):
    await add(sessions, ip(PUBLIC, source="feed", group_id="*"), ip("45.33.32.156/32", source="community"),
              web("feed.example.com", source="urlhaus"), web("c.example.com", source="community"),
              MalwareHash(sha256=SHA_A, source="malwarebazaar", label="Emotet"),
              MalwareHash(sha256=SHA_B, source="community"),
              MalwareHash(sha256=SHA_C, source="loldrivers"))
    reports, positions = await collect(sessions)
    assert reports == []
    assert positions["ip_block_entries"] == str(await max_seq(sessions, "ip_block_entries"))
    assert positions["web_block_entries"] == str(await max_seq(sessions, "web_block_entries"))
    assert positions["malware_hashes"] == str(await max_seq(sessions, "malware_hashes"))


async def test_whitelisted_values_never_sent(sessions):
    await add(sessions,
              IocWhitelist(ioc_type="cidr", value="185.220.101.0/24", group_id="other-group", mode="silence"),
              WebAllowRule(group_id="g2", domain="example.com", include_subdomains=True),
              MlFalsePositive(sha256=SHA_A),
              ip(PUBLIC), ip("45.33.32.156/32"),
              web("c2.example.com", sample_url="http://c2.example.com/x"), web("bad.example.net"),
              MalwareHash(sha256=SHA_A, source="analyst"), MalwareHash(sha256=SHA_B, source="analyst"))
    reports, _ = await collect(sessions)
    assert values(reports) == {("ip", "45.33.32.156/32"), ("domain", "bad.example.net"), ("hash", SHA_B)}


async def test_whitelist_domain_entry_covers_url_and_inactive_rules_do_not(sessions):
    await add(sessions,
              IocWhitelist(ioc_type="domain", value="example.org", group_id="*"),
              IocWhitelist(ioc_type="ip", value="45.33.32.156", group_id="*", is_active=False),
              WebAllowRule(group_id="*", domain="example.net", include_subdomains=True, enabled=False),
              web("x.example.org", sample_url="http://x.example.org/a"),
              web("y.example.com", sample_url="http://x.example.org/b"),
              web("z.example.net"), ip("45.33.32.156/32"))
    reports, _ = await collect(sessions)
    assert values(reports) == {("domain", "y.example.com"), ("domain", "z.example.net"),
                               ("ip", "45.33.32.156/32")}


async def test_pending_web_entry_not_sent(sessions):
    await add(sessions, web("a.example.com", status="pending"), web("b.example.com", status="suppressed"),
              web("c.example.com", status="removed"), web("d.example.com"))
    reports, _ = await collect(sessions)
    assert values(reports) == {("domain", "d.example.com")}


async def test_removed_ip_not_sent(sessions):
    await add(sessions, ip(PUBLIC, status="removed"))
    reports, _ = await collect(sessions)
    assert reports == []


async def test_allowed_hash_not_sent(sessions):
    await add(sessions, MalwareHash(sha256=SHA_A, source="analyst", status="allowed"),
              MalwareHash(sha256=SHA_B, source="analyst", status="expired"),
              MalwareHash(sha256=SHA_C, source="analyst"))
    reports, _ = await collect(sessions)
    assert values(reports) == {("hash", SHA_C)}


async def test_no_identifying_fields(sessions):
    agent_id = await agent(sessions)
    await add(sessions,
              ip(PUBLIC, reason="Case X remediation by alice", group_id="finance"),
              web("c2.example.com", reason="Case X remediation by alice", group_id="finance"),
              MalwareHash(sha256="d" * 64, source="malwarebazaar", label="Emotet"),
              MalwareHash(sha256=SHA_A, source="analyst", reference="host1:/home/alice/x", added_by="alice",
                          label="Emotet"),
              MalwareSample(sha256=SHA_B, md5="1" * 32, sha1="2" * 40, file_name="alice-report.exe",
                            label="Emotet"))
    await add(sessions, MalwareSampleSighting(sha256=SHA_B, agent_id=agent_id, group_id="finance",
                                              hostname="host1", path="/home/alice/x", source="known_malware",
                                              rule="Emotet", first_seen=HOUR_AGO, last_seen=HOUR_AGO))
    reports, _ = await collect(sessions)
    assert len(reports) == 4
    blob = json.dumps([r.to_json() for r in reports])
    for secret in ("alice", "host1", "finance", "/home", "Case X"):
        assert secret not in blob


async def test_alert_ip_gets_category_and_severity(sessions):
    alert = Alert(title="SSH brute force on host1", severity="critical", group_id="finance",
                  mitre_techniques=["T1110.001"])
    medium = Alert(title="beacon", severity="medium", group_id="g", mitre_techniques=["T1071.001"])
    await add(sessions, alert, medium)
    await add(sessions, ip(PUBLIC, source="alert", alert_id=alert.id),
              ip("45.33.32.156/32", source="alert", alert_id=medium.id),
              ip("185.220.101.2/32", source="alert"),
              ip("185.220.101.3/32", source="soar"),
              ip("185.220.101.4/32", source="manual"))
    reports, positions = await collect(sessions)
    by = {r.value: r for r in reports}
    assert (by[PUBLIC].kind, by[PUBLIC].category, by[PUBLIC].severity) == ("alert", "bruteforce", "critical")
    # spec §7.1: an alert IP leaves only for a high/critical brute force, C2 or exploit
    assert "45.33.32.156/32" not in by and "185.220.101.2/32" not in by
    assert positions["ip_block_entries"] == str(await max_seq(sessions, "ip_block_entries"))
    assert (by["185.220.101.3/32"].kind, by["185.220.101.3/32"].severity) == ("automatic", "medium")
    assert (by["185.220.101.4/32"].kind, by["185.220.101.4/32"].severity) == ("analyst", "high")
    assert all(r.count == 1 and r.family is None for r in reports)


async def test_alert_ip_sent_only_for_high_bruteforce_c2_exploit(sessions):
    medium_brute = Alert(title="a", severity="medium", group_id="g", mitre_techniques=["T1110"])
    high_scan = Alert(title="b", severity="high", group_id="g", mitre_techniques=["T1046"])
    high_c2 = Alert(title="c", severity="high", group_id="g", mitre_techniques=["T1071.001"])
    no_techniques = Alert(title="d", severity="critical", group_id="g", mitre_techniques=[])
    await add(sessions, medium_brute, high_scan, high_c2, no_techniques)
    await add(sessions, ip("185.220.101.1/32", source="alert", alert_id=medium_brute.id),
              ip("185.220.101.2/32", source="alert", alert_id=high_scan.id),
              ip("185.220.101.3/32", source="alert", alert_id=high_c2.id),
              ip("185.220.101.4/32", source="alert", alert_id=no_techniques.id),
              ip("185.220.101.5/32", source="alert"))
    reports, positions = await collect(sessions)
    assert [(r.value, r.category, r.severity) for r in reports] == [("185.220.101.3/32", "c2", "high")]
    assert positions["ip_block_entries"] == str(await max_seq(sessions, "ip_block_entries"))


async def test_web_alert_rows_are_not_narrowed(sessions):
    medium = Alert(title="p", severity="medium", group_id="g", mitre_techniques=["T1566"])
    await add(sessions, medium)
    await add(sessions, web("a.example.com", source="alert", alert_id=medium.id), web("b.example.com", source="alert"))
    reports, _ = await collect(sessions)
    assert values(reports) == {("domain", "a.example.com"), ("domain", "b.example.com")}


async def test_same_ip_in_two_groups_is_one_report_with_the_strongest_kind(sessions):
    await add(sessions, ip(PUBLIC, source="soar", group_id="a"), ip(PUBLIC, source="manual", group_id="b"))
    reports, _ = await collect(sessions)
    assert len(reports) == 1 and reports[0].kind == "analyst"


async def test_sample_url_becomes_url_report(sessions):
    alert = Alert(title="phish", severity="high", group_id="g", mitre_techniques=["T1566.002"])
    await add(sessions, alert)
    await add(sessions, web("login.example.com", source="alert", alert_id=alert.id,
                            sample_url="https://login.example.com/verify?id=1"))
    reports, _ = await collect(sessions)
    by = {r.type: r for r in reports}
    assert set(by) == {"domain", "url"}
    assert by["url"].value == "https://login.example.com/verify"  # the query never leaves
    for r in reports:
        assert (r.kind, r.category, r.severity) == ("alert", "phishing", "high")


async def test_sample_url_victim_tokens_never_sent(sessions):
    long_query = "&".join(f"p{i}=alice.corp.com" for i in range(150))
    await add(sessions,
              web("a.example.com", sample_url="https://a.example.com/?u=alice@corp.com"),
              web("b.example.com", sample_url="https://b.example.com/login?u=alice%40corp.com"),
              web("c.example.com", sample_url="https://c.example.com/u/alice%2540corp.com/login"),
              web("d.example.com", sample_url="https://d.example.com/verify#alice@corp.com"),
              web("e.example.com", sample_url="https://e.example.com/o365/index.php?" + long_query))
    reports, _ = await collect(sessions)
    urls = {r.value for r in reports if r.type == "url"}
    assert urls == {"https://a.example.com/", "https://b.example.com/login", "https://d.example.com/verify",
                    "https://e.example.com/o365/index.php"}
    blob = json.dumps([r.to_json() for r in reports])
    assert "alice" not in blob and "corp.com" not in blob


async def test_sighting_aggregated_per_source_with_md5_sha1(sessions):
    agent_id = await agent(sessions)
    other = Agent(name="ws-02", hostname="host2", group_id="default", token_hash="y")
    await add(sessions, YaraRule(name="community/families.yar", origin="builtin",
                                 content="rule Emotet { condition: true } rule Qakbot { condition: true }"))
    await add(sessions, other, MalwareSample(sha256=SHA_A, md5="1" * 32, sha1="2" * 40, label="Emotet"),
              MalwareSample(sha256=SHA_C, md5="", sha1=""))
    early, late = HOUR_AGO - timedelta(hours=5), HOUR_AGO
    await add(sessions,
              MalwareSampleSighting(sha256=SHA_A, agent_id=agent_id, path="/a", source="known_malware",
                                    rule="Emotet", count=3, first_seen=early, last_seen=early),
              MalwareSampleSighting(sha256=SHA_A, agent_id=other.id, path="/b", source="known_malware",
                                    rule="Emotet", count=2, first_seen=late, last_seen=late),
              MalwareSampleSighting(sha256=SHA_A, agent_id=agent_id, path="/a", source="ml_detection",
                                    rule="malicious 0.97", count=1, first_seen=late, last_seen=late),
              MalwareSampleSighting(sha256=SHA_A, agent_id=agent_id, path="/a", source="tlsh_variant",
                                    count=1, first_seen=late, last_seen=late),
              MalwareSampleSighting(sha256=SHA_C, agent_id=agent_id, path="/c", source="yara_match",
                                    rule="Qakbot", count=1, first_seen=late, last_seen=late),
              # too fresh: its transaction may still be settling, so it waits for a later run
              MalwareSampleSighting(sha256=SHA_C, agent_id=other.id, path="/c", source="yara_match",
                                    rule="Qakbot", count=1))
    reports, positions = await collect(sessions)
    assert len(reports) == 2  # one hash, deduped per value; the alert kind outranks automatic
    by = {r.value: r for r in reports}
    a = by[SHA_A]
    assert (a.type, a.kind, a.category, a.severity, a.family) == ("hash", "alert", "malware", "high", "Emotet")
    assert a.count == 5 + 1 and a.md5 == "1" * 32 and a.sha1 == "2" * 40
    assert a.first_seen == early and a.last_seen == late
    c = by[SHA_C]
    assert (c.family, c.count, c.md5, c.sha1) == ("Qakbot", 1, None, None)
    stamp, row_id = positions["malware_sample_sightings"].split("|")
    assert datetime.fromisoformat(stamp) == late and uuid.UUID(row_id)

    await save_cursors(sessions, positions)
    reports, again = await collect(sessions)
    assert reports == [] and again["malware_sample_sightings"] == positions["malware_sample_sightings"]


async def test_ml_only_sighting_is_automatic_medium_without_family(sessions):
    agent_id = await agent(sessions)
    await add(sessions, MalwareSample(sha256=SHA_A))
    await add(sessions, MalwareSampleSighting(sha256=SHA_A, agent_id=agent_id, path="/a", source="ml_detection",
                                              rule="Generic", first_seen=HOUR_AGO, last_seen=HOUR_AGO))
    reports, _ = await collect(sessions)
    assert [(r.kind, r.severity, r.family) for r in reports] == [("automatic", "medium", None)]


async def test_sighting_of_an_allowed_or_false_positive_hash_not_sent(sessions):
    agent_id = await agent(sessions)
    await add(sessions, MalwareSample(sha256=SHA_A), MalwareSample(sha256=SHA_B), MalwareSample(sha256=SHA_C),
              MalwareHash(sha256=SHA_A, source="malwarebazaar", status="allowed"), MlFalsePositive(sha256=SHA_B),
              IocWhitelist(ioc_type="sha256", value=SHA_C, group_id="g9"))
    await add(sessions, *[MalwareSampleSighting(sha256=s, agent_id=agent_id, path="/a", source="known_malware",
                                                first_seen=HOUR_AGO, last_seen=HOUR_AGO)
                          for s in (SHA_A, SHA_B, SHA_C)])
    reports, _ = await collect(sessions)
    assert reports == []


async def test_yara_local_rule_name_not_sent_as_family(sessions):
    await add(sessions,
              YaraRule(name="acme_finance_dropper", origin="manual",
                       content="rule acme_finance_dropper { condition: true }\nprivate rule Acme_Helper { condition: true }"),
              YaraRule(name="community/emotet.yar", origin="builtin", content="rule Emotet { condition: true }"),
              MalwareHash(sha256=SHA_A, source="yara", label="acme_finance_dropper"),
              MalwareHash(sha256=SHA_B, source="yara", label="Acme_Helper"),
              MalwareHash(sha256=SHA_C, source="yara", label="Emotet"))
    reports, _ = await collect(sessions)
    by = {r.value: r for r in reports}
    assert by[SHA_A].family is None and by[SHA_B].family is None
    assert by[SHA_C].family == "Emotet"
    assert all((r.kind, r.category, r.severity) == ("alert", "malware", "critical") for r in reports)
    assert "acme" not in json.dumps([r.to_json() for r in reports]).lower()


async def test_analyst_label_sent_as_family_only_when_public(sessions):
    agent_id = await agent(sessions)
    d, e = "d" * 64, "e" * 64
    await add(sessions,
              YaraRule(name="community/emotet.yar", origin="builtin", content="rule BuiltinFam { condition: true }"),
              MalwareHash(sha256="f" * 64, source="malwarebazaar", label="Emotet"),
              MalwareHash(sha256="1" * 64, source="loldrivers", label="VulnDriverX"),
              MalwareHash(sha256=SHA_A, source="analyst", label="invoice_alice.exe"),
              MalwareHash(sha256=SHA_B, source="analyst", label="AcmeCorp-incident42"),
              MalwareHash(sha256=SHA_C, source="analyst", label="emotet"),
              MalwareHash(sha256=d, source="analyst", label="VulnDriverX"),
              MalwareHash(sha256=e, source="analyst", label="builtinfam"),
              MalwareSample(sha256=SHA_A), MalwareSample(sha256=SHA_B))
    await add(sessions,
              MalwareSampleSighting(sha256=SHA_A, agent_id=agent_id, path="/a", source="known_malware",
                                    rule="invoice_alice.exe", first_seen=HOUR_AGO, last_seen=HOUR_AGO),
              MalwareSampleSighting(sha256=SHA_B, agent_id=agent_id, path="/b", source="yara_match",
                                    rule="AcmeCorp-incident42", first_seen=HOUR_AGO, last_seen=HOUR_AGO))
    reports, _ = await collect(sessions)
    by = {r.value: r for r in reports}
    assert set(by) == {SHA_A, SHA_B, SHA_C, d, e}  # the hash itself is always sent
    assert by[SHA_A].family is None and by[SHA_B].family is None
    assert (by[SHA_C].family, by[d].family, by[e].family) == ("emotet", "VulnDriverX", "builtinfam")
    assert "alice" not in json.dumps([r.to_json() for r in reports]).lower()


async def test_cursor_advances_and_limit_respected(sessions):
    await add(sessions, *[ip(f"185.220.101.{i}/32") for i in range(1, 8)])
    reports, positions = await collect(sessions, limit=5)
    assert len(reports) == 5
    await save_cursors(sessions, positions)
    second, positions = await collect(sessions, limit=5)
    assert len(second) == 2
    assert values(reports) | values(second) == {("ip", f"185.220.101.{i}/32") for i in range(1, 8)}
    await save_cursors(sessions, positions)
    third, _ = await collect(sessions, limit=5)
    assert third == []


async def test_limit_never_splits_a_web_row(sessions):
    await add(sessions, web("a.example.com"), web("b.example.com", sample_url="http://b.example.com/x"))
    reports, positions = await collect(sessions, limit=2)
    assert values(reports) == {("domain", "a.example.com")}
    await save_cursors(sessions, positions)
    reports, _ = await collect(sessions, limit=2)
    assert values(reports) == {("domain", "b.example.com"), ("url", "http://b.example.com/x")}


async def test_limit_is_shared_across_sources(sessions):
    await add(sessions, *[ip(f"185.220.101.{i}/32") for i in range(1, 4)],
              *[web(f"d{i}.example.com") for i in range(3)])
    reports, positions = await collect(sessions, limit=4)
    assert len(reports) == 4
    await save_cursors(sessions, positions)
    reports, _ = await collect(sessions, limit=4)
    assert len(reports) == 2


async def test_collect_does_not_write_cursors(sessions):
    await add(sessions, ip(PUBLIC))
    await collect(sessions)
    async with sessions() as db:
        assert (await db.execute(text("SELECT count(*) FROM cip_upload_cursors"))).scalar_one() == 0
