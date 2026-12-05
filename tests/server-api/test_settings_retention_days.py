"""Retention and disk-guard numbers are whole numbers in range. A worker reads a
broken value as "keep forever", so a typo or a negative number is refused."""
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi import BackgroundTasks, HTTPException

from app.api.routes.settings import update_setting
from app.schemas.schemas import SettingUpdate


class _DB:
    def __init__(self, setting):
        self.setting = setting

    async def execute(self, _q):
        return SimpleNamespace(scalar_one_or_none=lambda: self.setting)

    async def commit(self):
        pass

    async def refresh(self, _obj):
        pass


def _row(key, value):
    return SimpleNamespace(key=key, value=value, is_secret=False, description="", updated_by=None,
                           updated_at=datetime(2026, 12, 1, tzinfo=timezone.utc))


@pytest.mark.parametrize("key,value,stored", [
    ("retention_logs_days", "0", "0"), ("retention_archive_days", " 365 ", "365"),
    ("retention_restored_days", "3650", "3650"), ("es_disk_guard_percent", "99", "99"),
    ("es_disk_guard_keep_days", "1", "1"),
])
async def test_in_range_is_saved(key, value, stored):
    row = _row(key, "7")
    await update_setting(key, SettingUpdate(value=value), BackgroundTasks(), _DB(row), SimpleNamespace(id=None))
    assert row.value == stored


@pytest.mark.parametrize("key,value", [
    ("retention_logs_days", "-1"), ("retention_logs_days", "forever"), ("retention_logs_days", ""),
    ("retention_alerts_days", "3651"), ("retention_archive_days", "1.5"),
    ("es_disk_guard_percent", "100"), ("es_disk_guard_keep_days", "0"),
])
async def test_out_of_range_is_refused(key, value):
    row = _row(key, "7")
    with pytest.raises(HTTPException) as exc:
        await update_setting(key, SettingUpdate(value=value), BackgroundTasks(), _DB(row), SimpleNamespace(id=None))
    assert exc.value.status_code == 422 and row.value == "7"


@pytest.mark.parametrize("key,value", [("backup_keep", "0"), ("redis_stream_maxlen", "100"), ("dlq_maxlen", "999"),
                                       ("es_snapshot_retain_days", "0")])
async def test_infrastructure_numbers_have_a_floor(key, value):
    row = _row(key, "20")
    with pytest.raises(HTTPException):
        await update_setting(key, SettingUpdate(value=value), BackgroundTasks(), _DB(row), SimpleNamespace(id=None))
    assert row.value == "20"


@pytest.mark.parametrize("key,value,stored", [
    ("ingest_batch_size", "500", "500"), ("ingest_batch_size", " ", ""), ("ingest_concurrency_max", "32", "32"),
    ("ingest_concurrency_min", "", ""), ("es_logs_replicas", "0", "0"), ("es_logs_refresh_seconds", "30", "30"),
    ("es_logs_refresh_seconds", "", ""),
])
async def test_ingest_tuning_accepts_range_or_empty(key, value, stored):
    """Empty means "worker default / leave the index as it is"."""
    row = _row(key, "7")
    await update_setting(key, SettingUpdate(value=value), BackgroundTasks(), _DB(row), SimpleNamespace(id=None))
    assert row.value == stored


@pytest.mark.parametrize("key,value", [("ingest_batch_size", "5"), ("ingest_batch_size", "5001"),
                                       ("ingest_concurrency_max", "0"), ("es_logs_replicas", "6"),
                                       ("es_logs_refresh_seconds", "1m")])
async def test_ingest_tuning_refuses_out_of_range(key, value):
    row = _row(key, "7")
    with pytest.raises(HTTPException):
        await update_setting(key, SettingUpdate(value=value), BackgroundTasks(), _DB(row), SimpleNamespace(id=None))
    assert row.value == "7"
