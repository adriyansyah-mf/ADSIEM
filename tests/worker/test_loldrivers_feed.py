# tests/worker/test_loldrivers_feed.py
"""LOLDrivers feed: vulnerable and malicious drivers become known-malware
hashes (source loldrivers) that the agent checks every loaded driver against."""
import asyncio
import os
import sys
from contextlib import asynccontextmanager

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

import pytest

from worker import loldrivers_feed as feed
from worker import malware_hashes as mh

A, B, C, D = "a" * 64, "b" * 64, "c" * 64, "d" * 64

DRIVERS = [
    {"Id": "e32bc3da-4db1-4858-a62c-6fbe4db6afbd", "Category": "vulnerable driver", "Verified": "TRUE",
     "Tags": ["RTCore64.sys"],
     "KnownVulnerableSamples": [{"SHA256": A.upper(), "Authentihash": {"SHA256": D}},
                                {"SHA256": B, "Filename": "RTCore32.sys"}, {"MD5": "x"}]},
    {"Id": "m1", "Category": "malicious", "Verified": "True", "Tags": [],
     "KnownVulnerableSamples": [{"SHA256": C, "OriginalFilename": "evil.sys"}]},
    {"Id": "u1", "Category": "vulnerable driver", "Verified": "FALSE", "Tags": ["unsure.sys"],
     "KnownVulnerableSamples": [{"SHA256": "e" * 64}]},
    {"Id": "x", "Category": "something else", "Verified": "TRUE", "KnownVulnerableSamples": [{"SHA256": "f" * 64}]},
    "junk",
]


def test_rows_from_verified_drivers():
    rows = feed._rows(DRIVERS)
    by = {r["sha256"]: r for r in rows}
    assert set(by) == {A, B, C}  # unverified, other categories, samples without SHA256 left out
    assert by[A]["label"] == "LOLDrivers vulnerable: RTCore64.sys"
    assert by[B]["label"] == "LOLDrivers vulnerable: RTCore32.sys"  # the sample's own name first
    assert by[C]["label"] == "LOLDrivers malicious: evil.sys"
    assert by[A]["file_type"] == "sys"
    assert by[A]["reference"] == "https://www.loldrivers.io/drivers/e32bc3da-4db1-4858-a62c-6fbe4db6afbd/"
    assert all(len(r["label"]) <= mh.LABEL_MAX for r in rows)


def test_rows_reject_a_payload_that_is_not_a_list():
    with pytest.raises(RuntimeError):
        feed._rows({"error": "rate limited"})


def test_loldrivers_is_a_known_source():
    assert "loldrivers" in mh.SOURCES


def test_sync_upserts_and_expires(monkeypatch):
    calls = {}

    async def fake_fetch(client=None):
        return feed._rows(DRIVERS)

    async def fake_upsert(db, rows, source, **kw):
        calls["upsert"] = (len(rows), source)
        return {"added": len(rows), "known": 0}

    async def fake_expire(db, source, days):
        calls["expire"] = (source, days)
        return 0

    async def fake_purge(db):
        return 0

    @asynccontextmanager
    async def session():
        yield object()

    class Redis:
        def __init__(self):
            self.h = {}

        async def hset(self, key, mapping):
            self.h.update(mapping)

    monkeypatch.setattr(feed, "fetch", fake_fetch)
    monkeypatch.setattr(feed.mh, "upsert", fake_upsert)
    monkeypatch.setattr(feed.mh, "expire", fake_expire)
    monkeypatch.setattr(feed.mh, "purge", fake_purge)
    monkeypatch.setattr(feed, "AsyncSessionLocal", session)
    r = Redis()
    out = asyncio.run(feed.sync_once(r))
    assert calls["upsert"] == (3, "loldrivers")
    assert calls["expire"] == ("loldrivers", feed.EXPIRE_DAYS)
    assert out["added"] == 3 and r.h["status"] == "ok"
