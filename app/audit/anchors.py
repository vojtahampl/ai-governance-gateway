"""Kotvy segmentu auditniho retezce.

Retence odrezava zacatek retezce. Bez kotvy je prvni prezivsi zaznam
nerozeznatelny od zaznamu, pred kterym nekdo smazal historii: jeho `prev_hash`
ukazuje na neexistujici clanek. Kotva proto zaznamena, ktery hash byl na hranici
legitimne odriznut, kdy a kolik clanku zmizelo -- a je sama tamper-evident a
navazana na predchozi kotvu, aby nestacilo kotvu smazat.
"""
import logging
import os
import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import chain
from app.audit.models import AuditChainAnchor

logger = logging.getLogger(__name__)

KIND_RETENTION_PURGE = "retention_purge"
KIND_ALGORITHM_UPGRADE = "algorithm_upgrade"


async def _last_anchor(db: AsyncSession) -> AuditChainAnchor | None:
    return (
        await db.execute(
            select(AuditChainAnchor)
            .order_by(AuditChainAnchor.created_at.desc(), AuditChainAnchor.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()


async def create_anchor(
    db: AsyncSession,
    *,
    kind: str,
    boundary_hash: str | None,
    boundary_timestamp: datetime | None,
    records_removed: int | None,
    note: str | None = None,
) -> AuditChainAnchor:
    """Zalozi kotvu a navaze ji na predchozi. Commit je na volajicim."""
    previous = await _last_anchor(db)
    prev_anchor_hash = (previous.anchor_hash if previous else None) or chain.GENESIS

    anchor = AuditChainAnchor(
        id=uuid.uuid4(),
        created_at=datetime.now(timezone.utc),
        kind=kind,
        boundary_hash=boundary_hash,
        boundary_timestamp=boundary_timestamp,
        records_removed=records_removed,
        note=note,
        prev_anchor_hash=prev_anchor_hash,
    )

    hmac_key = os.environ.get("AUDIT_HMAC_KEY", "")
    if hmac_key:
        anchor.anchor_hash = chain.digest(hmac_key, chain.canonical_anchor(anchor, prev_anchor_hash))
    else:
        # Kotva bez hashe neni doklad. Ulozi se, aby hranice nezmizela uplne, ale
        # verifikace ji vykaze jako mezeru — nikoli jako potvrzenou hranici.
        logger.critical(
            "CHAIN ANCHOR WITHOUT HMAC — AUDIT_HMAC_KEY not set; boundary at %s is not provable",
            boundary_timestamp,
        )

    db.add(anchor)
    return anchor


async def verify_anchor_chain(db: AsyncSession, hmac_key: str) -> dict:
    """Overi retezec kotev a vrati hranici, na ktere smi zacinat prezivsi retezec.

    `expected_start` je hash, ktery ma mit `prev_hash` nejstarsiho prezivsiho
    zaznamu. Bez kotev je to genesis.
    """
    anchors = (
        await db.execute(
            select(AuditChainAnchor).order_by(
                AuditChainAnchor.created_at.asc(), AuditChainAnchor.id.asc()
            )
        )
    ).scalars().all()

    if not anchors:
        return {
            "valid": True,
            "anchors_checked": 0,
            "expected_start": chain.GENESIS,
            "unprovable_anchors": 0,
        }

    expected_prev = chain.GENESIS
    unprovable = 0
    checked = 0
    for anchor in anchors:
        if anchor.prev_anchor_hash != expected_prev:
            return {
                "valid": False,
                "anchors_checked": checked,
                "message": (
                    f"Anchor chain broken at {anchor.id}: expected prev_anchor_hash "
                    f"{expected_prev[:16]}..., got {(anchor.prev_anchor_hash or 'NULL')[:16]}..."
                ),
            }
        if anchor.anchor_hash is None:
            # Nehashovana kotva se nepocita jako platna, ale ani nerusi retezec —
            # vykazuje se zvlast, aby bylo videt, ze hranice neni dolozitelna.
            unprovable += 1
            expected_prev = chain.GENESIS
            checked += 1
            continue
        if not chain.matches(hmac_key, chain.canonical_anchor(anchor, anchor.prev_anchor_hash), anchor.anchor_hash):
            return {
                "valid": False,
                "anchors_checked": checked,
                "message": f"Anchor HMAC mismatch at {anchor.id}",
            }
        expected_prev = anchor.anchor_hash
        checked += 1

    latest = anchors[-1]
    return {
        "valid": True,
        "anchors_checked": checked,
        # Prezivsi retezec smi zacinat tam, kde skoncil odriznuty segment.
        # Kdyz kotva hranici nenese (boundary_hash NULL), zacatek dolozit nelze.
        "expected_start": latest.boundary_hash,
        "unprovable_anchors": unprovable,
        "latest_anchor_at": latest.created_at.isoformat() if latest.created_at else None,
    }
