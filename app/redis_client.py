import redis.asyncio as aioredis
from app.config import settings

redis_client = aioredis.from_url(settings.redis_url, decode_responses=True)

async def blacklist_jti(jti: str, ttl_sec: int):
    await redis_client.setex(f"revoked:{jti}", ttl_sec, "1")

async def is_blacklisted(jti: str) -> bool:
    return await redis_client.exists(f"revoked:{jti}") > 0