"""
Config encryption key rotation — re-encrypts all sensitive values in system_config.
Triggered via admin endpoint or management command.
"""
import logging

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.models import SystemConfig

logger = logging.getLogger(__name__)

_ENC_PREFIX = "enc:"
_SENSITIVE_KEYS = {"alerting.auth_header"}


async def rotate_encryption_key(
    db: AsyncSession, old_key: str, new_key: str
) -> dict:
    """Re-encrypt all sensitive config values from old_key to new_key."""
    try:
        old_fernet = Fernet(old_key.encode())
    except Exception:
        return {"success": False, "error": "Invalid old key"}
    try:
        new_fernet = Fernet(new_key.encode())
    except Exception:
        return {"success": False, "error": "Invalid new key"}

    rotated = 0
    errors = 0

    for key_name in _SENSITIVE_KEYS:
        row = (await db.execute(
            select(SystemConfig).where(SystemConfig.key == key_name)
        )).scalar_one_or_none()

        if not row or not row.value:
            continue

        val = str(row.value)
        if not val.startswith(_ENC_PREFIX):
            continue  # plaintext, skip

        ciphertext = val[len(_ENC_PREFIX):]
        try:
            plaintext = old_fernet.decrypt(ciphertext.encode())
            new_ciphertext = new_fernet.encrypt(plaintext).decode()
            row.value = f"{_ENC_PREFIX}{new_ciphertext}"  # type: ignore[assignment]
            rotated += 1
        except InvalidToken:
            logger.error("Failed to decrypt %s with old key", key_name)
            errors += 1

    if rotated > 0:
        await db.commit()

    return {"success": errors == 0, "rotated": rotated, "errors": errors}
