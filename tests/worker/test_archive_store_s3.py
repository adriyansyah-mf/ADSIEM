from __future__ import annotations

import io
import shutil
import tempfile
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from botocore.exceptions import ClientError
from botocore.response import StreamingBody
from botocore.stub import ANY, Stubber

from worker.archive.store import Exists, S3Store

KEY = "2026/Dec/logs-01.sum"


def _client():
    return boto3.client("s3", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")


@pytest.fixture
def stub():
    c = _client()
    with Stubber(c) as s:
        yield c, s
        s.assert_no_pending_responses()


def _body(data: bytes) -> dict:
    return {"Body": StreamingBody(io.BytesIO(data), len(data)), "ContentLength": len(data)}


def test_if_absent_sends_if_none_match(stub):
    c, s = stub
    s.add_response("put_object", {}, {"Bucket": "b", "Key": "p/" + KEY, "Body": b"x", "IfNoneMatch": "*"})
    S3Store(c, bucket="b", prefix="p").put_bytes(KEY, b"x", if_absent=True)


def test_precondition_failed_maps_to_exists_and_consumes_src(stub, tmp_path):
    c, s = stub
    s.add_client_error("put_object", "PreconditionFailed", "no", 412)
    st = S3Store(c, bucket="b", spool_dir=tmp_path)
    src = st.spool(KEY)
    src.write_bytes(b"x")
    with pytest.raises(Exists):
        st.put_file(KEY, src, if_absent=True)
    assert not src.exists()


def test_put_file_if_absent_consumes_src_on_success_keeps_it_on_error(stub, tmp_path):
    c, s = stub
    st = S3Store(c, bucket="b", spool_dir=tmp_path)
    src = st.spool(KEY)
    src.write_bytes(b"x")
    s.add_response("put_object", {}, {"Bucket": "b", "Key": KEY, "Body": ANY, "IfNoneMatch": "*"})
    st.put_file(KEY, src, if_absent=True)
    assert not src.exists()
    src.write_bytes(b"y")
    s.add_client_error("put_object", "InternalError", "boom", 500)
    with pytest.raises(ClientError):
        st.put_file(KEY, src, if_absent=True)
    assert src.read_bytes() == b"y"


def test_sum_keys_lists_with_prefix_and_filters_layout(stub):
    c, s = stub
    pre = "p/"
    s.add_response("list_objects_v2", {
        "IsTruncated": True, "NextContinuationToken": "t",
        "Contents": [{"Key": pre + "2026/Dec/logs-01.sum"}, {"Key": pre + "2026/Dec/logs-01.ndjson.gz"},
                     {"Key": pre + ".seq/logs-0000000001"}],
    }, {"Bucket": "b", "Prefix": pre})
    s.add_response("list_objects_v2", {
        "Contents": [{"Key": pre + "2026/Dec/logs-02.sum"}, {"Key": pre + "2026/Dec/alerts-01.sum"},
                     {"Key": pre + "x/logs-01.sum"}, {"Key": pre + "2026/Dec/sub/logs-01.sum"}],
    }, {"Bucket": "b", "Prefix": pre, "ContinuationToken": "t"})
    assert sorted(S3Store(c, bucket="b", prefix="p").sum_keys("logs")) == [
        "2026/Dec/logs-01.sum", "2026/Dec/logs-02.sum"]


def test_size_none_on_404_and_exists_false(stub):
    c, s = stub
    st = S3Store(c, bucket="b")
    s.add_client_error("head_object", "404", "Not Found", 404)
    assert st.size(KEY) is None
    s.add_client_error("head_object", "404", "Not Found", 404)
    assert st.exists(KEY) is False
    s.add_response("head_object", {"ContentLength": 7})
    assert st.size(KEY) == 7


def test_missing_key_raises_file_not_found(stub):
    c, s = stub
    st = S3Store(c, bucket="b")
    s.add_client_error("get_object", "NoSuchKey", "gone", 404)
    with pytest.raises(FileNotFoundError):
        st.read_bytes(KEY)
    s.add_client_error("get_object", "NoSuchKey", "gone", 404)
    with pytest.raises(FileNotFoundError):
        st.open(KEY)


def test_read_bytes_and_open(stub):
    c, s = stub
    st = S3Store(c, bucket="b", prefix="p/")
    s.add_response("get_object", _body(b"abc"), {"Bucket": "b", "Key": "p/" + KEY})
    assert st.read_bytes(KEY) == b"abc"
    s.add_response("get_object", _body(b"abc"), {"Bucket": "b", "Key": "p/" + KEY})
    with st.open(KEY) as f:
        assert f.read() == b"abc"


def test_usable_false_when_head_bucket_fails(stub):
    c, s = stub
    st = S3Store(c, bucket="b")
    s.add_response("head_bucket", {}, {"Bucket": "b"})
    assert st.usable() is True
    s.add_client_error("head_bucket", "403", "no", 403)
    assert st.usable() is False


def test_free_bytes_is_the_spool_disk(tmp_path):
    assert S3Store(_client(), bucket="b", spool_dir=tmp_path).free_bytes() == shutil.disk_usage(tmp_path).free


def test_free_bytes_without_spool_dir_is_the_temp_disk():
    assert S3Store(_client(), bucket="b").free_bytes() == shutil.disk_usage(tempfile.gettempdir()).free


def test_delete_access_denied_maps_to_permission_error(stub):
    c, s = stub
    st = S3Store(c, bucket="b")
    s.add_response("delete_object", {}, {"Bucket": "b", "Key": KEY})
    st.delete(KEY)
    s.add_client_error("delete_object", "AccessDenied", "locked", 403)
    with pytest.raises(PermissionError):
        st.delete(KEY)


def test_spool_is_unique_and_outside_the_bucket(tmp_path):
    st = S3Store(_client(), bucket="b", spool_dir=tmp_path / "sp")
    a, b = st.spool(KEY), st.spool(KEY)
    assert a != b and a.parent == tmp_path / "sp"
    assert not a.exists()


class _Near:
    def __init__(self, want):
        self.want = want

    def __eq__(self, got):
        return abs((got - self.want).total_seconds()) < 60


def test_object_lock_days_sets_retention(stub):
    c, s = stub
    want = datetime.now(timezone.utc) + timedelta(days=30)
    p = {"Bucket": "b", "Key": KEY, "Body": b"x", "ObjectLockMode": "COMPLIANCE",
         "ObjectLockRetainUntilDate": _Near(want)}
    s.add_response("put_object", {}, p)
    s.add_response("put_object", {}, {**p, "IfNoneMatch": "*"})
    st = S3Store(c, bucket="b", lock_days=30)
    st.put_bytes(KEY, b"x", if_absent=False)
    st.put_bytes(KEY, b"x", if_absent=True)


def test_put_file_upload_carries_the_lock(tmp_path):
    from unittest.mock import MagicMock
    c = MagicMock()
    st = S3Store(c, bucket="b", spool_dir=tmp_path, lock_days=30)
    src = st.spool(KEY)
    src.write_bytes(b"x")
    st.put_file(KEY, src, if_absent=False)
    extra = c.upload_file.call_args.kwargs["ExtraArgs"]
    assert extra["ObjectLockMode"] == "COMPLIANCE"
    assert extra["ObjectLockRetainUntilDate"] == _Near(datetime.now(timezone.utc) + timedelta(days=30))
    assert not src.exists()


def test_put_file_upload_has_no_lock_args_at_zero_days(tmp_path):
    from unittest.mock import MagicMock
    c = MagicMock()
    st = S3Store(c, bucket="b", spool_dir=tmp_path)
    src = st.spool(KEY)
    src.write_bytes(b"x")
    st.put_file(KEY, src, if_absent=False)
    extra = c.upload_file.call_args.kwargs["ExtraArgs"] or {}
    assert "ObjectLockMode" not in extra and "ObjectLockRetainUntilDate" not in extra


def _s3_config(monkeypatch, lock_days):
    from worker import config
    for k, v in {"ARCHIVE_BACKEND": "s3", "ARCHIVE_S3_BUCKET": "b", "ARCHIVE_S3_ACCESS_KEY": "x",
                 "ARCHIVE_S3_SECRET_KEY": "x", "ARCHIVE_S3_ENDPOINT": "http://store.invalid:9000",
                 "ARCHIVE_S3_OBJECT_LOCK_DAYS": lock_days}.items():
        monkeypatch.setattr(config, k, v)


def test_from_config_uses_path_style_and_relaxed_checksums_without_lock(monkeypatch):
    from worker.archive.store import from_config
    _s3_config(monkeypatch, 0)
    cfg = from_config().client.meta.config
    assert cfg.s3["addressing_style"] == "path"
    assert cfg.request_checksum_calculation == "when_required"
    assert cfg.response_checksum_validation == "when_required"


def test_from_config_keeps_default_checksums_with_lock(monkeypatch):
    from worker.archive.store import from_config
    _s3_config(monkeypatch, 7)
    cfg = from_config().client.meta.config
    assert cfg.s3["addressing_style"] == "path"
    assert cfg.request_checksum_calculation == "when_supported"
