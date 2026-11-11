"""Externi kotva auditniho retezce.

**Co to resi.** HMAC klic retezce (`AUDIT_HMAC_KEY`) je v env, ne v databazi.
Utocnik, ktery ma zapis do DB ale klic nema, tedy nedokaze vyrobit platne hashe
a verifikace ho odhali. Jenze kotvy segmentu (`audit_chain_anchors`) i zaznamy
lezi ve **stejne databazi**, takze kdo ma zapis do DB **a soucasne klic** —
root na hostiteli, nebo kompromitovana aplikace — muze prepsat historii cely,
vcetne kotev, a verifikace projde. Detekce takove zmeny vyzaduje referencni bod
**mimo system**.

**Co to je.** Checkpoint je periodicky publikovany stav retezce: pocet zaznamu,
posledni `record_hash`, cas. Pri verifikaci se porovna, jestli databaze s poslednim
checkpointem porad souhlasi. Kdo prepise historii, musi prepsat i checkpoint.

**Co to NEresi — rika se to natvrdo.** Checkpoint v souboru na tomtez hostiteli
nechrani proti rootovi na tom hostiteli. Posouva to pouze latku z "staci zapis do
DB a klic" na "potrebujes navic zapis do sinku". Skutecnou nezavislost da teprve
sink mimo hostitele (webhook do SIEM, append-only objektove ulozeni). Proto se
v `verify_chain` vykazuje, JAKY sink se pouzil — `file` neni totez co `webhook`.

**Samostatny klic.** Checkpoint se podepisuje `AUDIT_CHECKPOINT_KEY`, nikoli klicem
retezce. Kdyby byly stejne, kompromitace jednoho by umoznila podvrhnout oboji.
Bez toho klice se checkpoint zapise nepodepsany a verifikace ho vykaze jako
nedolozitelny — stejna polarita jako u kotev.
"""
import json
import logging
import os
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.chain import CHAIN_VERSION, digest, matches
from app.audit.models import AuditChainAnchor, AuditRecord

logger = logging.getLogger(__name__)

CHECKPOINT_VERSION = 1
SINK_FILE = "file"
SINK_WEBHOOK = "webhook"


@dataclass(frozen=True)
class Checkpoint:
    created_at: str
    chain_version: int
    record_count: int
    last_record_id: str | None
    last_record_hash: str | None
    last_record_timestamp: str | None
    anchor_count: int
    last_anchor_hash: str | None
    signature: str | None = None
    checkpoint_version: int = CHECKPOINT_VERSION

    def canonical(self) -> str:
        """Kanonikal pro podpis. `signature` se do nej samozrejme nepocita."""
        payload = [
            self.checkpoint_version,
            "checkpoint",
            self.created_at,
            self.chain_version,
            self.record_count,
            self.last_record_id,
            self.last_record_hash,
            self.last_record_timestamp,
            self.anchor_count,
            self.last_anchor_hash,
        ]
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True)


def checkpoint_key() -> str:
    return os.environ.get("AUDIT_CHECKPOINT_KEY", "")


async def build_checkpoint(db: AsyncSession) -> Checkpoint:
    """Secte aktualni stav retezce do checkpointu."""
    count = int((
        await db.execute(
            select(func.count())
            .select_from(AuditRecord)
            .where(AuditRecord.hash_version == CHAIN_VERSION)
        )
    ).scalar_one())

    last = (
        await db.execute(
            select(AuditRecord)
            .where(AuditRecord.hash_version == CHAIN_VERSION)
            .order_by(AuditRecord.timestamp.desc(), AuditRecord.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    anchor_count = int((
        await db.execute(select(func.count()).select_from(AuditChainAnchor))
    ).scalar_one())
    last_anchor = (
        await db.execute(
            select(AuditChainAnchor)
            .order_by(AuditChainAnchor.created_at.desc(), AuditChainAnchor.id.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    checkpoint = Checkpoint(
        created_at=datetime.now(timezone.utc).isoformat(),
        chain_version=CHAIN_VERSION,
        record_count=count,
        last_record_id=str(last.id) if last else None,
        last_record_hash=last.record_hash if last else None,
        last_record_timestamp=last.timestamp.isoformat() if last and last.timestamp else None,
        anchor_count=anchor_count,
        last_anchor_hash=last_anchor.anchor_hash if last_anchor else None,
    )

    key = checkpoint_key()
    if not key:
        # Nepodepsany checkpoint neni doklad. Zapise se, aby stav nezmizel uplne,
        # ale verifikace ho vykaze jako nedolozitelny.
        logger.critical(
            "AUDIT CHECKPOINT WITHOUT SIGNATURE — AUDIT_CHECKPOINT_KEY not set; "
            "the external anchor cannot be proven"
        )
        return checkpoint

    return replace(checkpoint, signature=digest(key, checkpoint.canonical()))


def signature_valid(checkpoint: Checkpoint, key: str) -> bool:
    if not checkpoint.signature:
        return False
    return matches(key, checkpoint.canonical(), checkpoint.signature)


def append_to_file(checkpoint: Checkpoint, path: str) -> None:
    """Prida checkpoint na konec souboru (JSONL).

    Otevira se v rezimu append, aby zapis nemohl prepsat historii. Trvalou
    append-only vlastnost ale zajistuje az uloziste, ne tenhle kod — na obycejnem
    filesystemu je to jen konvence.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(asdict(checkpoint), separators=(",", ":"), ensure_ascii=True)
    with open(target, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def read_last_from_file(path: str) -> Checkpoint | None:
    """Precte posledni checkpoint. Posledni platny radek, ne posledni radek."""
    target = Path(path)
    if not target.exists():
        return None

    last: Checkpoint | None = None
    with open(target, encoding="utf-8") as handle:
        for raw in handle:
            raw = raw.strip()
            if not raw:
                continue
            try:
                data = json.loads(raw)
                last = Checkpoint(**data)
            except (json.JSONDecodeError, TypeError) as exc:
                # Poskozeny radek se preskoci, ale nesmi se zamlcet: nekdo do
                # souboru zapisoval necim jinym, nez timhle kodem.
                logger.warning("Skipping unreadable checkpoint line in %s: %s", path, exc)
    return last


async def publish(checkpoint: Checkpoint, *, path: str | None, webhook: str | None) -> list[str]:
    """Publikuje checkpoint do nastavenych sinku. Vraci seznam uspesnych sinku."""
    delivered: list[str] = []

    if path:
        try:
            append_to_file(checkpoint, path)
            delivered.append(SINK_FILE)
        except Exception:
            logger.critical("CHECKPOINT FILE SINK FAILED for %s", path, exc_info=True)

    if webhook:
        try:
            import httpx

            from app.security.ssrf import validate_url_runtime

            await validate_url_runtime(webhook)
            async with httpx.AsyncClient(timeout=10) as client:
                response = await client.post(webhook, json=asdict(checkpoint))
            if response.status_code < 300:
                delivered.append(SINK_WEBHOOK)
            else:
                logger.critical(
                    "CHECKPOINT WEBHOOK SINK returned %d for %s",
                    response.status_code, webhook[:60],
                )
        except Exception:
            logger.critical("CHECKPOINT WEBHOOK SINK FAILED", exc_info=True)

    if not delivered:
        logger.critical(
            "AUDIT CHECKPOINT NOT PUBLISHED — the chain has no external anchor"
        )
    return delivered


async def compare_with_chain(db: AsyncSession, checkpoint: Checkpoint) -> dict:
    """Souhlasi databaze s checkpointem?

    Nesouhlas znamena, ze se historie zmenila jinak nez pripisovanim — tedy presne
    to, co ani HMAC retezec sam odhalit neumi, kdyz utocnik ma klic.
    """
    result: dict = {
        "checkpoint_at": checkpoint.created_at,
        "checkpoint_record_count": checkpoint.record_count,
        "signature_present": checkpoint.signature is not None,
    }

    key = checkpoint_key()
    if key:
        result["signature_valid"] = signature_valid(checkpoint, key)
        if not result["signature_valid"]:
            result["agrees"] = False
            result["message"] = "checkpoint signature does not verify — checkpoint was altered"
            return result
    else:
        result["signature_valid"] = None

    current_count = int((
        await db.execute(
            select(func.count())
            .select_from(AuditRecord)
            .where(AuditRecord.hash_version == CHAIN_VERSION)
        )
    ).scalar_one())
    result["current_record_count"] = current_count

    if checkpoint.last_record_id is None:
        result["agrees"] = True
        result["message"] = "checkpoint recorded an empty chain"
        return result

    record = (
        await db.execute(
            select(AuditRecord).where(AuditRecord.id == checkpoint.last_record_id)
        )
    ).scalar_one_or_none()

    if record is None:
        # Zaznam muze legitimne chybet, kdyz ho mezitim odrizla retence. Pak to
        # musi krýt kotva se stejnou hranici.
        covered = bool((
            await db.execute(
                select(AuditChainAnchor.boundary_hash).where(
                    AuditChainAnchor.boundary_hash == checkpoint.last_record_hash
                )
            )
        ).scalars().all())
        result["last_record_present"] = False
        result["covered_by_anchor"] = covered
        result["agrees"] = covered
        result["message"] = (
            "checkpointed record was pruned and an anchor records its hash"
            if covered
            else "checkpointed record is gone and NO anchor records its hash — "
                 "history was altered or pruned without an anchor"
        )
        return result

    result["last_record_present"] = True
    if record.record_hash != checkpoint.last_record_hash:
        result["agrees"] = False
        result["message"] = (
            f"record {checkpoint.last_record_id} has a different hash than the "
            "checkpoint recorded — history was rewritten"
        )
        return result

    if current_count < checkpoint.record_count:
        result["agrees"] = False
        result["message"] = (
            f"chain has {current_count} records but the checkpoint recorded "
            f"{checkpoint.record_count} — records disappeared"
        )
        return result

    result["agrees"] = True
    result["message"] = "chain agrees with the last external checkpoint"
    return result


async def write_checkpoint_now() -> dict:
    """Postavi a publikuje jeden checkpoint. Vraci, co se povedlo."""
    from app.config.settings import get_settings
    from app.database import get_session_factory

    settings = get_settings()
    async with get_session_factory()() as db:
        checkpoint = await build_checkpoint(db)

    delivered = await publish(
        checkpoint,
        path=settings.audit_checkpoint_path,
        webhook=settings.audit_checkpoint_webhook,
    )
    logger.info(
        "Audit checkpoint published",
        extra={"count": checkpoint.record_count, "result": ",".join(delivered) or "none"},
    )
    return {"checkpoint": asdict(checkpoint), "sinks": delivered}


async def start_checkpoint_task() -> None:
    """Periodicky publikuje checkpointy. Startuje se z lifespanu aplikace."""
    import asyncio

    from app.config.settings import get_settings

    settings = get_settings()
    if not settings.audit_checkpoint_enabled:
        logger.warning(
            "Audit checkpointing is disabled — the chain will have no external anchor"
        )
        return

    interval = settings.audit_checkpoint_interval_seconds
    logger.info("Audit checkpoint task started", extra={"count": interval})
    await asyncio.sleep(45)  # necht aplikace dobehne start

    while True:
        try:
            await write_checkpoint_now()
        except Exception:
            # Chybejici checkpoint znamena, ze retezec nema externi kotvu — to
            # musi byt hlasite, i kdyz to nema zastavit provoz.
            logger.critical("AUDIT CHECKPOINT CYCLE FAILED", exc_info=True)
        await asyncio.sleep(interval)
