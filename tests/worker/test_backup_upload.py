from __future__ import annotations

import boto3
import pytest
from botocore.stub import ANY, Stubber

from worker import backup_upload
from worker.archive.store import S3Store


def _client():
    return boto3.client("s3", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")


def test_upload_dump_puts_under_prefix_and_verifies_size(tmp_path):
    f = tmp_path / "adsiem-1.dump"
    f.write_bytes(b"12345")
    c = _client()
    with Stubber(c) as s:
        s.add_response("put_object", {}, {"Bucket": "b", "Key": "bk/adsiem-1.dump", "Body": ANY, "ChecksumAlgorithm": ANY})
        s.add_response("head_object", {"ContentLength": 5}, {"Bucket": "b", "Key": "bk/adsiem-1.dump"})
        key = backup_upload.upload_dump(S3Store(c, bucket="b", prefix="bk"), f)
        s.assert_no_pending_responses()
    assert key == "adsiem-1.dump"
    assert f.exists()


def test_upload_dump_size_mismatch_raises_and_keeps_local(tmp_path):
    f = tmp_path / "adsiem-1.dump"
    f.write_bytes(b"12345")
    c = _client()
    with Stubber(c) as s:
        s.add_response("put_object", {}, {"Bucket": "b", "Key": "adsiem-1.dump", "Body": ANY, "ChecksumAlgorithm": ANY})
        s.add_response("head_object", {"ContentLength": 3}, {"Bucket": "b", "Key": "adsiem-1.dump"})
        with pytest.raises(ValueError):
            backup_upload.upload_dump(S3Store(c, bucket="b"), f)
    assert f.exists()


def test_main_missing_file_fails(tmp_path):
    assert backup_upload.main([str(tmp_path / "nope.dump")]) == 1


@pytest.mark.parametrize("days,checksums", [(0, "when_required"), (30, "when_supported")])
def test_store_client_config_follows_object_lock_days(monkeypatch, days, checksums):
    from worker import config
    monkeypatch.setattr(config, "ARCHIVE_S3_BUCKET", "b")
    monkeypatch.setattr(config, "ARCHIVE_S3_OBJECT_LOCK_DAYS", days)
    monkeypatch.setattr(config, "ARCHIVE_S3_ENDPOINT", "http://127.0.0.1:9000")
    store = backup_upload._store()
    assert store.client.meta.config.request_checksum_calculation == checksums
