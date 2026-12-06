"""The one place server-api builds its Redis client.

Without REDIS_SENTINELS the client is a plain from_url(REDIS_URL). With it, the
client is the Sentinel master for REDIS_SENTINEL_MASTER. The worker has its own
copy in worker/worker/redis_factory.py: the two images share no code, so the
logic is duplicated on purpose. Routes share the one client; never aclose it
per request (close_client runs at shutdown).
"""
import redis.asyncio as aioredis
from redis.asyncio.sentinel import Sentinel

from app.core.config import settings
from app.core.db_engine import parse_hostports

SENTINEL_PORT = 26379

_client: aioredis.Redis | None = None


def make_client(url: str, sentinels: str, master: str, **opts) -> aioredis.Redis:
    if not sentinels.strip():
        return aioredis.from_url(url, **opts)
    sentinel_opts = {k: opts[k] for k in ("socket_timeout", "socket_connect_timeout") if k in opts}
    sentinel = Sentinel(parse_hostports(sentinels, SENTINEL_PORT), sentinel_kwargs=sentinel_opts)
    return sentinel.master_for(master, **opts)


async def get_client() -> aioredis.Redis:
    global _client
    if _client is None:
        _client = make_client(settings.REDIS_URL, settings.REDIS_SENTINELS, settings.REDIS_SENTINEL_MASTER,
                              decode_responses=True)
    return _client


async def close_client() -> None:
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None
