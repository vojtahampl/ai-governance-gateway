"""Sprava credentials providera PER KLIENT.

Do opravy mel kazdy provider jediny klic ze prostredi, spolecny pro vsechny
klienty. Tenhle endpoint umoznuje dat kazdemu klientovi vlastni, takze spotrebu
lze pripsat u provideru, odvolani jednoho klienta nevyzaduje rotaci pro vsechny
a kompromitace jednoho neznamena kompromitaci pristupu vsech.

Tajemstvi se **nikdy nevraci** a nikdy neloguje. V databazi je sifrovane
(Fernet) — a kdyz sifrovani nelze provest, zapis se **odmitne**: API klic
provideru v plaintextu v databazi je horsi nez chybejici funkce.
"""
import logging
import uuid

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.credentials import SUPPORTED_PROVIDERS
from app.admin_config.models import ConfigChangeLog
from app.auth.models import Client, ClientProviderCredential
from app.auth.sso import SSOUser, require_role
from app.database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/v1/admin/clients", tags=["admin-client-credentials"])


class CredentialInput(BaseModel):
    provider: str = Field(..., description=f"Jeden z: {sorted(SUPPORTED_PROVIDERS)}")
    secret: str = Field(..., min_length=8, max_length=4096)
    label: str | None = Field(default=None, max_length=100)


def _fingerprint(encrypted: str) -> str:
    """Otisk ULOZENE hodnoty. Nejde z nej zrekonstruovat tajemstvi."""
    import hashlib

    return hashlib.sha256(encrypted.encode("utf-8")).hexdigest()[:8]


async def _require_client(db: AsyncSession, client_id: str) -> Client:
    try:
        parsed = uuid.UUID(client_id)
    except ValueError:
        raise HTTPException(status_code=422, detail={"error": {
            "code": "invalid_client_id", "message": "client_id must be a UUID"}})
    client = (
        await db.execute(select(Client).where(Client.id == parsed))
    ).scalar_one_or_none()
    if client is None:
        raise HTTPException(status_code=404, detail={"error": {
            "code": "client_not_found", "message": "no such client"}})
    return client


@router.get("/{client_id}/credentials")
async def list_credentials(
    client_id: str,
    operator: SSOUser = Depends(require_role("gateway_admin", "config_viewer")),
    db: AsyncSession = Depends(get_db),
):
    client = await _require_client(db, client_id)
    rows = (
        await db.execute(
            select(ClientProviderCredential).where(
                ClientProviderCredential.client_id == client.id
            )
        )
    ).scalars().all()
    return {
        "client_id": str(client.id),
        "credentials": [
            {
                "provider": row.provider,
                "label": row.label,
                "fingerprint": _fingerprint(row.encrypted_secret),
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "updated_at": row.updated_at.isoformat() if row.updated_at else None,
                "created_by": row.created_by,
            }
            for row in rows
        ],
        "providers_without_own_credentials": sorted(
            SUPPORTED_PROVIDERS - {row.provider for row in rows}
        ),
    }


@router.put("/{client_id}/credentials")
async def set_credential(
    client_id: str,
    body: CredentialInput,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    if body.provider not in SUPPORTED_PROVIDERS:
        raise HTTPException(status_code=422, detail={"error": {
            "code": "unsupported_provider",
            "message": f"provider must be one of {sorted(SUPPORTED_PROVIDERS)}",
        }})

    from app.crypto import encrypt_value, encryption_available

    if not encryption_available():
        # `encrypt_value` by pri chybejicim klici ulozil PLAINTEXT a jen zalogoval
        # varovani. U API klice provideru je to neprijatelne, takze se zapis odmitne.
        raise HTTPException(status_code=503, detail={"error": {
            "code": "encryption_unavailable",
            "message": "CONFIG_ENCRYPTION_KEY is not configured; refusing to store "
                       "a provider credential in plaintext",
        }})

    client = await _require_client(db, client_id)
    encrypted = encrypt_value(body.secret)

    existing = (
        await db.execute(
            select(ClientProviderCredential).where(
                ClientProviderCredential.client_id == client.id,
                ClientProviderCredential.provider == body.provider,
            )
        )
    ).scalar_one_or_none()

    if existing:
        existing.encrypted_secret = encrypted
        existing.label = body.label
        action = "update"
    else:
        db.add(ClientProviderCredential(
            client_id=client.id, provider=body.provider,
            encrypted_secret=encrypted, label=body.label, created_by=operator.email,
        ))
        action = "create"

    db.add(ConfigChangeLog(
        entity_type="client_provider_credential",
        entity_id=client.id,
        action=action,
        admin_user_id=operator.email,
        # Do auditu zmen jde provider a otisk, NIKDY tajemstvi.
        changes={"provider": body.provider, "fingerprint": _fingerprint(encrypted)},
    ))
    await db.commit()

    logger.info(
        "Client provider credential %sd", action,
        extra={"client_id": str(client.id), "provider": body.provider, "admin": operator.email},
    )
    return {
        "client_id": str(client.id),
        "provider": body.provider,
        "action": action,
        "fingerprint": _fingerprint(encrypted),
    }


@router.delete("/{client_id}/credentials/{provider}")
async def delete_credential(
    client_id: str,
    provider: str,
    operator: SSOUser = Depends(require_role("gateway_admin")),
    db: AsyncSession = Depends(get_db),
):
    """Odebere credential. Klient tim **padne zpet na spolecny klic** — nebo bude
    odmitan, kdyz je zapnute `provider_credentials_require_per_client`."""
    client = await _require_client(db, client_id)
    row = (
        await db.execute(
            select(ClientProviderCredential).where(
                ClientProviderCredential.client_id == client.id,
                ClientProviderCredential.provider == provider,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(status_code=404, detail={"error": {
            "code": "credential_not_found", "message": "no credential for that provider"}})

    await db.delete(row)
    db.add(ConfigChangeLog(
        entity_type="client_provider_credential",
        entity_id=client.id,
        action="delete",
        admin_user_id=operator.email,
        changes={"provider": provider},
    ))
    await db.commit()

    from app.config.settings import get_settings

    logger.warning(
        "Client provider credential deleted",
        extra={"client_id": str(client.id), "provider": provider, "admin": operator.email},
    )
    return {
        "client_id": str(client.id),
        "provider": provider,
        "deleted": True,
        "falls_back_to_shared_key": not get_settings().provider_credentials_require_per_client,
    }
