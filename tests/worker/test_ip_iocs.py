# tests/worker/test_ip_iocs.py
"""IP IoC normalisation shared by server-api and the worker."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest  # noqa: E402

from worker.ip_iocs import IPError, normalize  # noqa: E402


@pytest.mark.parametrize("value,want", [
    ("45.33.32.156", "45.33.32.156/32"),
    (" 45.33.32.156/24 ", "45.33.32.0/24"),
    ("2606:4700:4700::1111", "2606:4700:4700::1111/128"),
    ("[2606:4700:4700::1111]", "2606:4700:4700::1111/128"),
    ("::ffff:45.33.32.156", "45.33.32.156/32"),
])
def test_normalize(value, want):
    assert normalize(value) == want


@pytest.mark.parametrize("value,why", [
    ("", "empty"), ("evil.example", "not an IP"), ("8.0.0.0/8", "too broad"), ("2606:4700::/32", "too broad"),
    ("127.0.0.1", "loopback"), ("0.0.0.0", "unspecified"), ("224.0.0.1", "multicast"),
    ("169.254.1.1", "link-local"), ("fe80::1", "link-local"), ("240.0.0.1", "reserved"),
    ("192.168.1.10", "private"), ("10.0.0.0/16", "private"), ("100.64.0.1", "private"),
])
def test_refused(value, why):
    with pytest.raises(IPError, match=why):
        normalize(value)


def test_an_analyst_may_block_private_space():
    assert normalize("192.168.1.10", allow_private=True) == "192.168.1.10/32"
    with pytest.raises(IPError, match="loopback"):
        normalize("127.0.0.1", allow_private=True)


# ─── whitelisted IoCs are never blocked ───────────────────────────
from datetime import datetime, timedelta, timezone  # noqa: E402
from types import SimpleNamespace  # noqa: E402

from worker import ip_iocs  # noqa: E402


class FakeDb:
    """Answers the whitelist query with `rows` and records every blocklist upsert."""

    def __init__(self, rows=()):
        self.rows, self.queries, self.upserts = list(rows), [], []

    async def execute(self, statement, params=None):
        sql = str(statement)
        if "FROM ioc_whitelist" in sql:
            self.queries.append(sql)
            return list(self.rows)
        if "INSERT INTO ip_block_entries" in sql:
            self.upserts.append(params)
        return SimpleNamespace(rowcount=0)

    async def commit(self):
        pass


def wl(ioc_type, value, mode="protect"):
    return SimpleNamespace(id="00000000-0000-0000-0000-000000000001", ioc_type=ioc_type, value=value,
                           mode=mode, reason="trusted")


EXPIRES = datetime(2030, 1, 1, tzinfo=timezone.utc)


async def test_block_until_refuses_a_whitelisted_ip_and_blocks_the_rest():
    db = FakeDb([wl("ip", "103.204.15.5")])
    blocked, refused = await ip_iocs.block_until(
        db, ["103.204.15.5", "45.33.32.156"], "default", "soar", "case", EXPIRES)
    assert blocked == ["45.33.32.156/32"] and refused == ["103.204.15.5"]
    assert [u["cidr"] for u in db.upserts] == ["45.33.32.156/32"]


async def test_block_until_refuses_a_network_that_holds_a_whitelisted_host():
    db = FakeDb([wl("ip", "103.204.15.5")])
    blocked, refused = await ip_iocs.block_until(db, ["103.204.15.0/24"], "default", "soar", "case", EXPIRES)
    assert blocked == [] and refused == ["103.204.15.0/24"] and db.upserts == []


async def test_block_until_refuses_an_ip_inside_a_whitelisted_network():
    db = FakeDb([wl("cidr", "103.204.15.0/24")])
    blocked, refused = await ip_iocs.block_until(db, ["103.204.15.250"], "default", "soar", "case", EXPIRES)
    assert blocked == [] and refused == ["103.204.15.250"] and db.upserts == []


async def test_block_until_without_a_whitelist_blocks_everything():
    db = FakeDb()
    blocked, refused = await ip_iocs.block_until(
        db, ["103.204.15.5", "45.33.32.156"], "default", "soar", "case", EXPIRES)
    assert blocked == ["103.204.15.5/32", "45.33.32.156/32"] and refused == []


async def test_a_domain_or_hash_entry_does_not_stop_an_ip_block():
    db = FakeDb([wl("domain", "example.com"), wl("sha256", "a" * 64)])
    blocked, refused = await ip_iocs.block_until(db, ["45.33.32.156"], "default", "soar", "case", EXPIRES)
    assert blocked == ["45.33.32.156/32"] and refused == []


async def test_a_block_for_every_group_checks_every_groups_entries():
    db = FakeDb([wl("ip", "45.33.32.156")])
    await ip_iocs.block_until(db, ["45.33.32.156"], "*", "soar", "case", EXPIRES)
    assert db.queries and "group_id IN" not in db.queries[0]  # not narrowed to one group


async def test_a_group_block_reads_that_groups_and_the_global_entries():
    db = FakeDb()
    await ip_iocs.block_until(db, ["45.33.32.156"], "blue", "soar", "case", EXPIRES)
    assert "group_id IN" in db.queries[0]


async def test_tor_feed_apply_drops_a_whitelisted_exit():
    from worker import tor_feed
    db = FakeDb([wl("cidr", "45.33.32.0/24")])
    n = await tor_feed.apply(db, ["45.33.32.156/32", "8.8.4.4/32"], datetime.now(timezone.utc))
    assert n == 1 and [u["cidr"] for batch in db.upserts for u in batch] == ["8.8.4.4/32"]


async def test_split_trusted_separates_whitelisted_addresses():
    db = FakeDb([wl("cidr", "103.204.15.0/24"), wl("domain", "example.com")])
    allowed, refused = await ip_iocs.split_trusted(db, ["103.204.15.250", "45.33.32.156", "10.0.0.5"], "blue")
    assert allowed == ["45.33.32.156", "10.0.0.5"] and refused == {"103.204.15.250": "103.204.15.0/24"}


async def test_split_trusted_without_entries_keeps_everything():
    allowed, refused = await ip_iocs.split_trusted(FakeDb(), ["45.33.32.156"], "blue")
    assert allowed == ["45.33.32.156"] and refused == {}


def test_community_is_a_known_source():
    assert "community" in ip_iocs.SOURCES
