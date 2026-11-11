"""Resolvovani credentials providera pro konkretniho klienta.

Do opravy mel kazdy provider **jediny klic ze prostredi, spolecny pro vsechny
klienty**. Tri dusledky, kvuli kterym to byl nalez a ne detail:

* spotrebu nejde pripsat klientovi **u provideru** — jen v nasem auditu;
* odvolani jednoho klienta vyzaduje rotaci klice pro **vsechny**;
* kompromitace jednoho klienta znamena kompromitaci pristupu **vsech**.

Polarita prechodu: vychozi stav je **zaloha na spolecny klic**, aby se existujici
klienti nerozbili dřív, nez je naprovisionujes. Jakmile maji vlastni credentials,
da se vynutit `provider_credentials_require_per_client=true` a spolecny klic
prestane byt cestou.

**Selhani desifrovani se NEPREVADI na zalohu.** Kdyz credential existuje, ale
nejde precist, pozadavek se odmitne — tiche prepnuti na spolecny klic by znamenalo,
ze klient jede pod cizi identitou, aniz by to nekdo poznal.
"""
import logging

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

#: Providere, u kterych ma per-client credential smysl. `ollama-local` je lokalni
#: model bez autentizace, takze pro nej neni co delit.
SUPPORTED_PROVIDERS = frozenset({"openai", "anthropic", "azure-openai"})


class CredentialError(Exception):
    """Credential existuje, ale nelze ho pouzit."""


async def client_secret(db: AsyncSession, client_id: str, provider: str) -> str | None:
    """Tajemstvi klienta pro providera, nebo None, kdyz zadne nema.

    Vyhodi `CredentialError`, kdyz credential existuje a nejde desifrovat.
    """
    if provider not in SUPPORTED_PROVIDERS:
        return None

    from app.auth.models import ClientProviderCredential

    row = (
        await db.execute(
            select(ClientProviderCredential).where(
                ClientProviderCredential.client_id == client_id,
                ClientProviderCredential.provider == provider,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        return None

    from app.crypto import decrypt_value, is_decrypt_failure

    try:
        secret = decrypt_value(row.encrypted_secret)
        if is_decrypt_failure(secret):
            # `decrypt_value` vraci pri selhani SENTINEL, ne vyjimku. Bez teto
            # kontroly by se "***DECRYPT_FAILED***" poslal providerovi jako klic.
            raise CredentialError(
                f"credential for provider '{provider}' could not be decrypted "
                "(encryption key missing or rotated)"
            )
    except CredentialError:
        logger.critical(
            "CLIENT PROVIDER CREDENTIAL UNREADABLE — client=%s provider=%s",
            client_id, provider,
        )
        raise
    except Exception as exc:
        logger.critical(
            "CLIENT PROVIDER CREDENTIAL UNREADABLE — client=%s provider=%s: %s",
            client_id, provider, exc,
        )
        raise CredentialError(
            f"credential for provider '{provider}' cannot be decrypted"
        ) from exc

    if not secret:
        raise CredentialError(f"credential for provider '{provider}' is empty")
    return secret


async def count_clients_without_own_credentials(db: AsyncSession) -> dict:
    """Kolik aktivnich klientu jede na spolecnem klici.

    Vykazuje se, aby spolecny klic nebyl neviditelny stav.
    """
    from sqlalchemy import func

    from app.auth.models import Client, ClientProviderCredential

    active = int((
        await db.execute(
            select(func.count()).select_from(Client).where(Client.active.is_(True))
        )
    ).scalar_one())
    with_own = int((
        await db.execute(
            select(func.count(func.distinct(ClientProviderCredential.client_id)))
        )
    ).scalar_one())
    return {
        "active_clients": active,
        "clients_with_own_credentials": with_own,
        "clients_on_shared_key": max(0, active - with_own),
    }
