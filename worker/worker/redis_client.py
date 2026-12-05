# worker/worker/redis_client.py
import redis.asyncio as aioredis
from worker.config import REDIS_URL

# redis-py 8 reads with a 5 s socket timeout by default. The worker's blocking
# reads (XREADGROUP block=5000, BLPOP timeout=5) wait just as long, so the two
# race: when a line arrives as the block ends, Redis has already handed it to
# this consumer but the client gives up, and the line sits unacked until
# stream_maintenance requeues it ten minutes later. The read timeout must stay
# well above the longest block: no blocking call may wait longer than
# MAX_BLOCK_SECONDS.
MAX_BLOCK_SECONDS = 20
SOCKET_TIMEOUT = 30.0
SOCKET_CONNECT_TIMEOUT = 5.0
HEALTH_CHECK_INTERVAL = 30

_redis: aioredis.Redis | None = None

async def get_redis() -> aioredis.Redis:
    global _redis
    if _redis is None:
        _redis = aioredis.from_url(REDIS_URL, decode_responses=True,
                                   socket_timeout=SOCKET_TIMEOUT,
                                   socket_connect_timeout=SOCKET_CONNECT_TIMEOUT,
                                   health_check_interval=HEALTH_CHECK_INTERVAL)
    return _redis
