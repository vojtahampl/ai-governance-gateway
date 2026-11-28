"""
Config encryption key rotation for Fernet-encrypted values in `system_config`.

Triggered via the admin endpoint `POST /v1/compliance/rotate-encryption-key`.

WHAT IT ROTATES — exactly the keys in `_SENSITIVE_KEYS`:
* `alerting.auth_header` — webhook auth header for alerting
* `siem.auth_token` — bearer token for the SIEM forwarder

WHAT IT DOES **NOT** ROTATE: `client_provider_credentials.encrypted_secret`
(per-client provider API keys, encrypted with the same CONFIG_ENCRYPTION_KEY
via app/crypto.py). After changing CONFIG_ENCRYPTION_KEY those credentials
fail LOUDLY with `CredentialError` (app/adapters/credentials.py) and must be
re-saved through the admin API. This is a documented limitation, not an
oversight — do not read "rotation succeeded" as "every encrypted value in
the database now uses the new key".
"""
import logging

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.admin_config.models import SystemConfig

logger = logging.getLogger(__name__)

_ENC_PREFIX = "enc:"
#: Fernet-encrypted `system_config` keys this rotation covers. Both values
#: use the same `enc:` + Fernet mechanism (app/crypto.py). Keep in sync with
#: the module docstring and the endpoint docstring in
#: app/api/v1/compliance/operations.py.
_SENSITIVE_KEYS = {"alerting.auth_header", "siem.auth_token"}


async def rotate_encryption_key(
    db: AsyncSession, old_key: str, new_key: str
) -> dict:
    """Re-encrypt the `_SENSITIVE_KEYS` system_config values from old_key to new_key.

    Does NOT touch `client_provider_credentials` — see the module docstring.
    """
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
