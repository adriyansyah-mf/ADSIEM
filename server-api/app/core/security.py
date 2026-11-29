# server-api/app/core/security.py
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from passlib.context import CryptContext

from app.core.config import settings

pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

def generate_agent_token() -> str:
    return secrets.token_urlsafe(32)

def create_access_token(subject: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    return jwt.encode({"sub": subject, "exp": expire, "type": "access"}, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)

def refresh_lifetime(remember: bool) -> timedelta:
    """How long a refresh token lives: days with "Keep me signed in", hours without."""
    return timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS) if remember else timedelta(hours=settings.REFRESH_SESSION_HOURS)


def create_refresh_token(subject: str, jti: str | None = None, remember: bool = True) -> str:
    """jti identifies this refresh token in Redis (routes/auth.py), so it can be
    rotated on every refresh and revoked on logout. rem carries the sign-in's
    "Keep me signed in" choice through every rotation."""
    expire = datetime.now(timezone.utc) + refresh_lifetime(remember)
    claims = {"sub": subject, "exp": expire, "type": "refresh", "rem": remember}
    if jti:
        claims["jti"] = jti
    return jwt.encode(claims, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)

def decode_token(token: str) -> dict:
    return jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
