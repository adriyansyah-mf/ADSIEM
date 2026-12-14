"""The one place the worker builds its Redis client.

Without REDIS_SENTINELS the client is a plain from_url(REDIS_URL). With it, the
client is the Sentinel master for REDIS_SENTINEL_MASTER, so a failover follows
the master. server-api has its own copy in app/core/redis_factory.py: the two
images share no code.
"""
import redis.asyncio as aioredis
from redis.asyncio.sentinel import Sentinel

from worker import config
from worker.hosts import parse_hostports

SENTINEL_PORT = 26379

_client: aioredis.Redis | None = None


def make_client(url: str, sentinels: str, master: str, **opts) -> aioredis.Redis:
    if not sentinels.strip():
        return aioredis.from_url(url, **opts)
    # Sentinel queries ride the same timeouts as the data connection.
    sentinel_opts = {k: opts[k] for k in ("socket_timeout", "socket_connect_timeout") if k in opts}
    sentinel = Sentinel(parse_hostports(sentinels, SENTINEL_PORT), sentinel_kwargs=sentinel_opts)
    return sentinel.master_for(master, **opts)


async def get_client() -> aioredis.Redis:
    global _client
    if _client is None:
        from worker import redis_client as rc  # the timeout constants live there
        _client = make_client(config.REDIS_URL, config.REDIS_SENTINELS, config.REDIS_SENTINEL_MASTER,
                              decode_responses=True,
                              socket_timeout=rc.SOCKET_TIMEOUT,
                              socket_connect_timeout=rc.SOCKET_CONNECT_TIMEOUT,
                              health_check_interval=rc.HEALTH_CHECK_INTERVAL)
    return _client
