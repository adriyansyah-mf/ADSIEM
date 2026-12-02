# tests/worker/test_alert_whitelist.py
"""Whitelisted IoCs (worker/ioc_whitelist.py) at alert creation: mode silence
creates no alert, mode protect creates it tagged trusted_ioc."""
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from worker import alert_iocs, alert_manager, settings_cache
from worker.ioc_whitelist import Entry

CREATED = []


class _Result:
    def scalar_one_or_none(self):
        return None

    def scalars(self):
        return SimpleNamespace(all=lambda: [])


class _Session:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def execute(self, _query):
        return _Result()

    def add(self, obj):
        self.alert = obj
        CREATED.append(obj)

    async def flush(self):
        self.alert.id = uuid.uuid4()
        self.alert.created_at = datetime(2026, 12, 2, tzinfo=timezone.utc)

    async def commit(self):
        pass


def entry(ioc_type, value, mode="protect"):
    return Entry(str(uuid.uuid4()), ioc_type, value, mode, "trusted")


@pytest.fixture
def harness(monkeypatch):
    CREATED.clear()
    state = SimpleNamespace(entries=[], counted=[], queued=[])

    async def false(*a, **k):
        return False

    async def zero(*a, **k):
        return 0.0

    async def noop(*a, **k):
        return None

    async def rpush(key, value):
        state.queued.append(value)

    async def get_setting(key, default=""):
        return {"ai_min_severity": "high"}.get(key, default)

    async def get_redis():
        return SimpleNamespace(publish=noop, rpush=rpush, sadd=noop, expire=noop)

    async def load(group_id):
        state.group = group_id
        return state.entries

    async def count(hits):
        state.counted.extend(e.value for e, _ in hits)

    monkeypatch.setattr(alert_manager, "_is_suppressed", false)
    monkeypatch.setattr(alert_manager, "_load_whitelist", load)
    monkeypatch.setattr(alert_manager, "_count_whitelist_hits", count)
    monkeypatch.setattr(alert_manager, "AsyncSessionLocal", lambda: _Session())
    monkeypatch.setattr(alert_manager, "get_redis", get_redis)
    monkeypatch.setattr(alert_manager, "get_setting", get_setting)
    monkeypatch.setattr(alert_manager, "_get_entity_risk_max", zero)
    monkeypatch.setattr(alert_manager, "run_soar_playbooks", noop)
    monkeypatch.setattr(alert_manager, "send_alert_email", noop)
    monkeypatch.setattr(settings_cache, "get_setting", get_setting)
    monkeypatch.setattr(alert_iocs, "index_docs", lambda docs: noop())
    return state


RULE = {"title": "t", "level": "high", "matched_fields": {}}


async def create(source_ip="45.33.32.156", fields=None, group="blue"):
    rule = {**RULE, "matched_fields": fields or {}}
    return await alert_manager.create_alert(rule, None, None, group, source_ip, "h1")


async def test_without_entries_nothing_changes(harness):
    assert await create() is not None
    assert "trusted_ioc" not in (CREATED[-1].context or {}) and harness.counted == []


async def test_silence_on_the_source_ip_creates_no_alert(harness):
    harness.entries = [entry("ip", "45.33.32.156", "silence")]
    assert await create() is None
    assert CREATED == [] and harness.counted == ["45.33.32.156"] and harness.queued == []


async def test_silence_on_a_cidr_holding_the_destination_ip(harness):
    harness.entries = [entry("cidr", "8.8.4.0/24", "silence")]
    assert await create(fields={"destination.ip": "8.8.4.4"}) is None
    assert CREATED == []


async def test_silence_on_a_domain_or_a_hash_in_the_event(harness):
    harness.entries = [entry("domain", "example.com", "silence")]
    assert await create(fields={"url.full": "https://mail.example.com/x"}) is None
    harness.entries = [entry("sha256", "a" * 64, "silence")]
    assert await create(fields={"file.hash.sha256": "A" * 64}) is None
    assert CREATED == []


async def test_protect_keeps_the_alert_and_tags_it(harness):
    harness.entries = [entry("cidr", "45.33.32.0/24", "protect")]
    assert await create() is not None
    [alert] = CREATED
    assert alert.context["trusted_ioc"] == [{"value": "45.33.32.0/24", "matched": "45.33.32.156",
                                             "mode": "protect", "reason": "trusted"}]
    assert harness.counted == [] and harness.queued  # still goes to the AI; protect hits are not counted


async def test_one_silence_beats_a_protect_hit(harness):
    harness.entries = [entry("ip", "45.33.32.156", "protect"), entry("domain", "example.com", "silence")]
    assert await create(fields={"destination.domain": "example.com"}) is None


async def test_an_unrelated_entry_leaves_the_alert_alone(harness):
    harness.entries = [entry("ip", "8.8.8.8", "silence"), entry("domain", "example.org", "silence")]
    assert await create(fields={"destination.domain": "example.com"}) is not None
    assert "trusted_ioc" not in (CREATED[-1].context or {})


async def test_entries_are_read_for_the_alerts_group_once(harness):
    harness.entries = []
    await create(group="red", fields={"destination.ip": "8.8.4.4", "destination.domain": "example.com"})
    assert harness.group == "red"


async def test_a_failing_whitelist_read_never_drops_the_alert(monkeypatch, harness):
    async def boom(group_id):
        raise RuntimeError("database down")
    monkeypatch.setattr(alert_manager, "_load_whitelist", boom)
    assert await create() is not None


async def test_only_silenced_alerts_are_counted(harness):
    harness.entries = [entry("ip", "45.33.32.156", "protect")]
    await create()
    assert harness.counted == []  # a busy protect entry (the office NAT) is not a write per alert
    harness.entries = [entry("ip", "45.33.32.156", "silence")]
    await create()
    assert harness.counted == ["45.33.32.156"]


async def test_the_whitelist_is_read_once_per_group_for_a_while(monkeypatch):
    from worker import ioc_whitelist
    reads = []

    async def load(db, group):
        reads.append(group)
        return []

    monkeypatch.setattr(ioc_whitelist, "load", load)
    monkeypatch.setattr(alert_manager, "AsyncSessionLocal", lambda: _Session())
    alert_manager._whitelist_cache.clear()
    for _ in range(3):
        await alert_manager._load_whitelist("blue")
    await alert_manager._load_whitelist("red")
    assert reads == ["blue", "red"]
