"""The Redis read timeout must outlast every blocking read. redis-py 8 defaults
it to 5 s, the same as XREADGROUP block=5000: lines that arrived as the block
ended were delivered to the consumer but never read, and sat unacked for ten
minutes until stream_maintenance requeued them."""
import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../../worker"))

from worker import consumer, redis_client, redis_factory  # noqa: E402


def test_socket_timeout_outlasts_every_block():
    assert redis_client.MAX_BLOCK_SECONDS < redis_client.SOCKET_TIMEOUT
    assert consumer.CONSUME_BLOCK_MS / 1000 <= redis_client.MAX_BLOCK_SECONDS


def test_client_is_built_with_the_timeouts(monkeypatch):
    monkeypatch.setattr(redis_factory, "_client", None)
    client = asyncio.run(redis_client.get_redis())
    try:
        kwargs = client.connection_pool.connection_kwargs
        assert kwargs["socket_timeout"] == redis_client.SOCKET_TIMEOUT
        assert kwargs["health_check_interval"] == redis_client.HEALTH_CHECK_INTERVAL
    finally:
        monkeypatch.setattr(redis_factory, "_client", None)
