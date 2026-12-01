import pytest
from unittest.mock import AsyncMock
from app.services.ingest import enqueue_log

@pytest.mark.asyncio
async def test_enqueue_log_calls_xadd():
    mock_redis = AsyncMock()
    mock_redis.xadd = AsyncMock(return_value="1234567890-0")
    payload = {
        "agent_id": "abc-123",
        "log_type": "linux_auth",
        "raw_message": "Failed password for root",
        "received_at": "2026-05-21T10:00:00+00:00",
        "hostname": "host1",
    }
    result = await enqueue_log(mock_redis, payload)
    assert result == "1234567890-0"
    mock_redis.xadd.assert_called_once()
    call_args = mock_redis.xadd.call_args
    assert call_args[0][0] == "siem:logs"


async def test_queue_size_reads_the_patched_session_factory(monkeypatch):
    """runtime_settings must use app.core.database.AsyncSessionLocal as it is at call time,
    so a test's (or fixture's) session factory is the one used, never a pooled one bound
    to another event loop."""
    from types import SimpleNamespace
    from app.core import database
    from app.services import runtime_settings

    class _Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def execute(self, _q):
            return [SimpleNamespace(key="redis_stream_maxlen", value="50000")]

    monkeypatch.setattr(database, "AsyncSessionLocal", lambda: _Session())
    monkeypatch.setattr(runtime_settings, "_cache", {"at": -1e9, "values": {}})
    assert await runtime_settings.int_setting("redis_stream_maxlen", 2_000_000, minimum=10_000) == 50_000
