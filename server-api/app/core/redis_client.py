import redis.asyncio as aioredis
from app.core.redis_factory import close_client, get_client

async def get_redis() -> aioredis.Redis:
    return await get_client()

async def close_redis() -> None:
    await close_client()
