"""Sprava tokenu pro telemetrii — rotace bez vypadku.

Token byl env-only a zachyceny pri startu aplikace, takze rotace znamenala
recreate kontejneru. Tenhle modul drzi tokeny v `system_config` jako **hashe**
(cteni databaze token neprozradi) a umi mit vic platnych soucasne, aby se dal
novy zavest driv, nez dobihajici prestane platit.

Env token (`METRICS_TOKEN`) zustava platny jako zaloha: kdyby se databaze stala
necitelnou, telemetrie se neuzamkne natrvalo.
"""
import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.observability.metrics_auth import hash_token

logger = logging.getLogger(__name__)

CONFIG_KEY = "metrics.tokens"
#: `config_change_log` vyzaduje entity_id; tahle konfigurace je jedinacek.
_SENTINEL_ENTITY_ID = uuid.UUID("00000000-0000-0000-0000-000000000002")
DEFAULT_GRACE_HOURS = 24
_TOKEN_BYTES = 32


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _is_active(entry: dict, now: datetime) -> bool:
    expires = entry.get("expires_at")
    if not expires:
        return True
    try:
        return datetime.fromisoformat(expires) > now
    except (TypeError, ValueError):
        # Nerozpoznatelne datum se bere jako PROSLE. Token, u ktereho nevime,
        # jak dlouho plati, nema platit.
        logger.warning("Metrics token entry has an unreadable expires_at: %r", expires)
        return False


def _earlier(a: str | None, b: str) -> str:
    """Z dvou casu vrati ten drivejsi. `None` znamena "bez expirace", tedy pozdeji."""
    if not a:
        return b
    try:
        return a if datetime.fromisoformat(a) < datetime.fromisoformat(b) else b
    except (TypeError, ValueError):
        # Neplatny zapis se nahradi novym dobehem — nerozpoznatelna platnost
        # nesmi token drzet nazivu.
        return b


async def _load(db: AsyncSession) -> list[dict]:
    from app.admin_config.models import SystemConfig

    row = (
        await db.execute(select(SystemConfig).where(SystemConfig.key == CONFIG_KEY))
    ).scalar_one_or_none()
    value = row.value if row else None
    # Ulozeno jako dict `{"tokens": [...]}`, nikoli jako cisty seznam: sloupec je
    # typovany jako dict a dict se da pozdeji rozsirit o dalsi metadata.
    if isinstance(value, dict):
        tokens = value.get("tokens")
        return list(tokens) if isinstance(tokens, list) else []
    if isinstance(value, list):
        return list(value)  # zpetna kompatibilita, kdyby nekdo zapsal seznam
    return []


async def _store(db: AsyncSession, entries: list[dict], actor: str) -> None:
    from app.admin_config.models import ConfigChangeLog, SystemConfig

    row = (
        await db.execute(select(SystemConfig).where(SystemConfig.key == CONFIG_KEY))
    ).scalar_one_or_none()
    payload = {"tokens": entries}
    if row:
        row.value = payload
    else:
        db.add(SystemConfig(key=CONFIG_KEY, value=payload))
    db.add(ConfigChangeLog(
        entity_type="metrics_token",
        entity_id=_SENTINEL_ENTITY_ID,
        action="rotate",
        admin_user_id=actor,
        # Do auditu zmen jde jen POCET, nikdy hashe ani tokeny.
        changes={"active_tokens": len(entries)},
    ))


async def active_hashes(db: AsyncSession) -> set[str]:
    """Hashe tokenu, ktere prave plati."""
    now = _now()
    return {
        str(entry.get("sha256"))
        for entry in await _load(db)
        if entry.get("sha256") and _is_active(entry, now)
    }


async def describe(db: AsyncSession) -> list[dict]:
    """Metadata tokenu pro administraci — bez hashu a bez tokenu."""
    now = _now()
    return [
        {
            "label": entry.get("label"),
            "created_at": entry.get("created_at"),
            "expires_at": entry.get("expires_at"),
            "active": _is_active(entry, now),
            # Prvnich 8 znaku hashe staci na rozpoznani zaznamu a token z nich
            # zrekonstruovat nejde.
            "fingerprint": str(entry.get("sha256", ""))[:8],
        }
        for entry in await _load(db)
    ]


async def rotate(
    db: AsyncSession, *, actor: str, grace_hours: int = DEFAULT_GRACE_HOURS,
    label: str | None = None,
) -> str:
    """Vyrobi novy token, stavajicim nastavi dobeh a vrati novy token V PLAINTEXTU.

    Plaintext se vraci **jen tady a jen jednou** — nikde se neuklada.
    """
    now = _now()
    expiry = (now + timedelta(hours=max(0, grace_hours))).isoformat()

    entries = []
    for entry in await _load(db):
        if not _is_active(entry, now):
            continue  # prosle zaznamy se pri rotaci uklidi
        # Dobeh se nastavuje VSEM dosavadnim tokenum, nejen tem bez expirace.
        # Jinak by `grace_hours=0` nezneplatnil token, kteremu uz dobeh nekdo
        # nastavil driv — a dokumentovany vyznam "okamzite neplatne" by neplatil.
        # Nikdy se neprodluzuje: bere se to, co vyprsi driv.
        existing = entry.get("expires_at")
        entry = {**entry, "expires_at": _earlier(existing, expiry)}
        entries.append(entry)

    token = secrets.token_urlsafe(_TOKEN_BYTES)
    entries.append({
        "sha256": hash_token(token),
        "created_at": now.isoformat(),
        "expires_at": None,
        "label": label or f"rotated-{now.date().isoformat()}",
    })

    await _store(db, entries, actor)
    logger.critical(
        "METRICS TOKEN ROTATED by %s — %d token(s) valid, previous expire %s",
        actor, len(entries), expiry,
    )
    return token


async def revoke_all(db: AsyncSession, *, actor: str) -> int:
    """Okamzite zneplatni vsechny DB tokeny. Env token tim neotkne."""
    entries = await _load(db)
    await _store(db, [], actor)
    logger.critical("ALL METRICS TOKENS REVOKED by %s (%d removed)", actor, len(entries))
    return len(entries)
