import hashlib
import hmac
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth.models import Client
from app.config.settings import get_settings
from app.exceptions import AuthenticationError


def hash_api_key(raw_key: str) -> str:
    """Hash an API key using HMAC-SHA256 with the application secret key as the salt."""
    settings = get_settings()
    return hmac.new(
        settings.secret_key.encode(),
        raw_key.encode(),
        hashlib.sha256,
    ).hexdigest()


async def authenticate(raw_key: str, db: AsyncSession) -> Client:
    """
    Validate the raw API key and return the associated Client.
    Raises AuthenticationError on any failure (invalid key, expired, inactive).
    Does NOT reveal whether the key exists (prevents enumeration).
    """
    if not raw_key or len(raw_key) < 24:
        raise AuthenticationError()

    key_hash = hash_api_key(raw_key)

    result = await db.execute(
        select(Client)
        .options(selectinload(Client.policy))
        .where(Client.api_key_hash == key_hash)
    )
    client: Client | None = result.scalar_one_or_none()

    # Grace period: check previous key hash if current key didn't match
    if client is None:
        from sqlalchemy import and_

        result = await db.execute(
            select(Client)
            .options(selectinload(Client.policy))
            .where(
                and_(
                    Client.previous_key_hash == key_hash,
                    Client.previous_key_expires_at > datetime.now(timezone.utc),
                )
            )
        )
        client = result.scalar_one_or_none()

    if client is None:
        raise AuthenticationError()

    if not client.active:
        raise AuthenticationError("API key has been revoked")

    if client.expires_at is not None:
        now = datetime.now(timezone.utc)
        if client.expires_at < now:
            raise AuthenticationError("API key has expired")

    return client


def extract_bearer_token(authorization_header: str | None) -> str | None:
    """Extract token from 'Bearer <token>' header value. Returns None if malformed."""
    if not authorization_header:
        return None
    parts = authorization_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1].strip() or None
