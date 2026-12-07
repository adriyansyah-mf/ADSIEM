"""S3Store against a real MinIO. Skipped unless TEST_S3_ENDPOINT is set (CI starts one)."""
from __future__ import annotations

import asyncio
import os
import uuid
from datetime import date

import pytest

from worker.archive import chain
from worker.archive.store import Exists, S3Store

ENDPOINT = os.environ.get("TEST_S3_ENDPOINT")
pytestmark = pytest.mark.skipif(not ENDPOINT, reason="TEST_S3_ENDPOINT not set")


@pytest.fixture
def store(tmp_path):
    import boto3

    c = boto3.client(
        "s3", endpoint_url=ENDPOINT, region_name="us-east-1",
        aws_access_key_id=os.environ["TEST_S3_ACCESS_KEY"],
        aws_secret_access_key=os.environ["TEST_S3_SECRET_KEY"],
    )
    bucket = f"adsiem-test-{uuid.uuid4().hex[:12]}"
    c.create_bucket(Bucket=bucket)
    yield S3Store(c, bucket, prefix="arch", spool_dir=tmp_path)
    for page in c.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for o in page.get("Contents", []):
            c.delete_object(Bucket=bucket, Key=o["Key"])
    c.delete_bucket(Bucket=bucket)


async def _rows(n):
    yield [{"t": f"2026-11-{i + 1:02d}T00:00:00Z"} for i in range(n)]


def test_second_if_absent_put_is_exists(store):
    assert store.usable()
    store.put_bytes("a/b/k", b"1", if_absent=True)
    with pytest.raises(Exists):
        store.put_bytes("a/b/k", b"2", if_absent=True)
    assert store.read_bytes("a/b/k") == b"1"
    assert store.size("nope") is None and not store.exists("nope")
    with pytest.raises(FileNotFoundError):
        store.read_bytes("nope")


def test_chain_round_trip(store):
    days = [date(2026, 11, 1), date(2026, 11, 2), date(2026, 11, 3)]
    for d in days:
        asyncio.run(chain.write(store, "logs", d, _rows(2), lambda r: r["t"]))
    v = chain.verify(store, "logs", hashes=True, until=days[-1])
    assert v.anchor.seq == 1 and v.problems == [] and v.missing_days == []
    assert [r["t"] for r in chain.read(store, chain.sums(store, "logs")[0])] == [
        "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z"]
    assert chain.prune(store, "logs", date(2026, 11, 3)) == 4
    assert [s.seq for s in chain.sums(store, "logs")] == [3]
    assert not store.exists(".seq/logs-0000000001")


def test_rewrite_after_discard_under_object_lock(tmp_path):
    """A delete marker as the current version of a .sum key must not block If-None-Match on it.
    Needs a MinIO that accepts ObjectLockEnabledForBucket (no extra server flags)."""
    import boto3

    c = boto3.client(
        "s3", endpoint_url=ENDPOINT, region_name="us-east-1",
        aws_access_key_id=os.environ["TEST_S3_ACCESS_KEY"],
        aws_secret_access_key=os.environ["TEST_S3_SECRET_KEY"],
    )
    bucket = f"adsiem-lock-{uuid.uuid4().hex[:12]}"
    c.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
    st = S3Store(c, bucket, prefix="arch", spool_dir=tmp_path, lock_days=1)
    day = date(2026, 11, 1)
    head = asyncio.run(chain.write(st, "logs", day, _rows(2), lambda r: r["t"]))
    chain.discard(st, head)
    again = asyncio.run(chain.write(st, "logs", day, _rows(2), lambda r: r["t"]))
    assert again.day == day
    v = chain.verify(st, "logs", hashes=False, until=day)
    assert v.problems == [] and v.missing_days == []
    # locked versions cannot be removed before the lock ends, so the bucket is left behind
