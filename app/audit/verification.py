"""Prochazeni a overovani auditniho retezce.

Je to JEDINE misto, kde se retezec overuje. Driv bylo overovani napsane priamo
v endpointu, takze kazdy dalsi volajici (napr. kontrola obnovy ze zalohy) by si
ho musel opsat — a prave opsany vzorec na dvou mistech byl pricinou toho, ze
tamper evidence nefungovala a nikdo si toho nevsiml (nalez 1.7).
"""
import logging

from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.anchors import verify_anchor_chain
from app.audit.chain import CHAIN_VERSION, canonical_record
from app.audit.chain import matches as chain_matches
from app.audit.models import AuditRecord

logger = logging.getLogger(__name__)


async def _external_anchor_state(db: AsyncSession) -> dict:
    """Stav externi kotvy. Chybejici kotva se vykazuje, nikoli zamlcuje."""
    from app.audit.checkpoint import compare_with_chain, read_last_from_file
    from app.config.settings import get_settings

    settings = get_settings()
    if not settings.audit_checkpoint_enabled:
        return {
            "anchored": False,
            "sink": None,
            "message": "external checkpointing is disabled",
        }

    try:
        checkpoint = read_last_from_file(settings.audit_checkpoint_path)
    except Exception as exc:
        return {
            "anchored": False,
            "sink": "file",
            "message": f"checkpoint sink unreadable: {exc}",
        }

    if checkpoint is None:
        return {
            "anchored": False,
            "sink": "file",
            "path": settings.audit_checkpoint_path,
            "message": "no external checkpoint has been published yet",
        }

    state = await compare_with_chain(db, checkpoint)
    state["anchored"] = True
    state["sink"] = "file"
    # Soubor na tomtez hostiteli nechrani proti rootovi na nem. Rika se to
    # i ve vystupu, aby to nikdo necetl jako nezavisly doklad.
    state["independent_of_host"] = bool(settings.audit_checkpoint_webhook)
    return state


def anchor_disagreement_is_real(external: dict, snapshot_mode: bool) -> bool:
    """Je nesouhlas s externi kotvou NALEZ, nebo jen nesrovnatelna dvojice?

    Nad ZIVOU databazi je kazdy nesouhlas nalez: kotva se publikuje ze stejne
    databaze, takze "kotveny zaznam zmizel" znamena prepsanou historii.

    Nad OBNOVENYM SNIMKEM to tak neni. Snimek je starsi nez kotva, takze kotveny
    zaznam v nem chybet MUSI. Puvodni kod to hlasil jako „history was altered or
    pruned" — takze `verify-restore.sh` mohl projit jen tehdy, kdyby byla zaloha
    NOVEJSI nez posledni checkpoint, tedy prakticky nikdy. Kontrola, ktera nemuze
    dopadnout dobre, neni kontrola; je to tatáz trida jako brana hledajici
    podretezec „PROCEED".
    """
    if external.get("agrees") is not False:
        return False
    if not snapshot_mode:
        return True
    checkpointed = external.get("checkpoint_record_count")
    current = external.get("current_record_count")
    if isinstance(checkpointed, int) and isinstance(current, int) and checkpointed > current:
        # Kotva je novejsi nez snimek — nesrovnatelne, ne poskozene.
        return False
    # Snimek ma stejne nebo VIC zaznamu nez kotva a presto nesouhlasi: to uz
    # vysvetlit stárím nejde.
    return True


async def compare_prefix_with_live(
    snapshot_db: AsyncSession, live_db: AsyncSession
) -> dict:
    """Je obnoveny snimek PREFIXEM zijiciho retezce?

    Tohle je ta kontrola, ktera u obnovy ze zalohy opravdu neco dokazuje: posledni
    zaznam snimku se najde v produkci a porovna se jeho `record_hash` i `prev_hash`.
    Kdyz sedi, obnovena historie se s dnesni produkci srovnava. Kdyz nesedi, byla
    jedna z nich prepsana.
    """
    snap_last = (await snapshot_db.execute(
        select(AuditRecord)
        .where(AuditRecord.record_hash.is_not(None))
        .order_by(AuditRecord.timestamp.desc(), AuditRecord.id.desc())
        .limit(1)
    )).scalars().first()

    if snap_last is None:
        return {
            "comparable": False,
            "matches": None,
            "message": "snapshot carries no hashed record to compare",
        }

    live = (await live_db.execute(
        select(AuditRecord).where(AuditRecord.id == snap_last.id)
    )).scalars().first()

    if live is None:
        return {
            "comparable": False,
            "matches": None,
            "snapshot_last_id": str(snap_last.id),
            "message": (
                "the snapshot's last record is not in the live chain — it may have been "
                "purged by retention; comparison is inconclusive, not a finding"
            ),
        }

    matches = (
        live.record_hash == snap_last.record_hash
        and live.prev_hash == snap_last.prev_hash
    )
    return {
        "comparable": True,
        "matches": matches,
        "snapshot_last_id": str(snap_last.id),
        "message": (
            "snapshot is a prefix of the live chain"
            if matches
            else "HASH MISMATCH on the same record id — one of the two histories was rewritten"
        ),
    }


async def verify_chain(
    db: AsyncSession, hmac_key: str, limit: int = 10000, *, snapshot_mode: bool = False
) -> dict:
    """Overi kotvy, pokryti a HMAC jednotlivych zaznamu.

    Kanonikal se bere z `app.audit.chain`, tedy ze stejneho mista jako pri zapisu.

    `snapshot_mode=True` je pro overovani OBNOVENEHO snimku: externi kotva je pak
    novejsi nez data a jeji nesouhlas neni dukaz prepsane historie (viz
    `anchor_disagreement_is_real`).
    """
    if not hmac_key:
        # "valid": None znamena NELZE OVERIT, nikoli "v poradku". Volajici to musi
        # rozlisit, proto je tu i explicitni verifiable=False.
        return {
            "valid": None,
            "verifiable": False,
            "error": "AUDIT_HMAC_KEY not configured",
            "records_checked": 0,
            "unhashed_records": None,
        }

    # Kotvy se overuji PRVNI. Rikaji, na kterem hashi smi prezivsi retezec
    # legitimne zacinat po tom, co retence odrizla nejstarsi clanky.
    anchor_state = await verify_anchor_chain(db, hmac_key)
    if not anchor_state["valid"]:
        return {
            "valid": False,
            "verifiable": True,
            "records_checked": 0,
            "anchor_chain": anchor_state,
            "message": anchor_state.get("message", "Anchor chain verification failed"),
        }

    # Zaznamy BEZ hashe se drive filtrovaly pryc, takze mezery v retezci byly
    # neviditelne. Ted se pocitaji a vykazuji jako mezery.
    unhashed = (await db.execute(
        select(func.count()).select_from(AuditRecord).where(AuditRecord.record_hash.is_(None))
    )).scalar_one()

    # Zaznamy hashovane kanonikalem v1 overit nelze: ten vzorec nevazal vlastni
    # timestamp zaznamu (byl v okamziku vypoctu None), takze jeho hash neodpovida
    # zadnemu dosazeni realnych hodnot. Vykazuji se jako NEOVERITELNE, nikoli jako
    # platne a nikoli jako poskozene.
    legacy_v1 = (await db.execute(
        select(func.count()).select_from(AuditRecord)
        .where(AuditRecord.record_hash.is_not(None))
        .where(func.coalesce(AuditRecord.hash_version, 1) < CHAIN_VERSION)
    )).scalar_one()

    # Cely retezec se overuje po davkach velikosti `limit` (keyset podle
    # (timestamp, id)), ne jen prvnich `limit` zaznamu: expected_prev se nese
    # pres hranice davek, takze kontrola linkovani zustava end-to-end i pro
    # retezce delsi nez jedna davka. `limit` je velikost davky, ne strop.
    batch_size = max(1, limit)
    cursor = None  # (timestamp, id) posledniho overeneho zaznamu
    expected_prev = None
    chain_start_provable = None
    checked = 0
    saw_any = False
    while True:
        query = (
            select(AuditRecord)
            .where(AuditRecord.record_hash.is_not(None))
            .where(AuditRecord.hash_version == CHAIN_VERSION)
            .order_by(AuditRecord.timestamp.asc(), AuditRecord.id.asc())
            .limit(batch_size)
        )
        if cursor is not None:
            cur_ts, cur_id = cursor
            query = query.where(
                or_(
                    AuditRecord.timestamp > cur_ts,
                    and_(AuditRecord.timestamp == cur_ts, AuditRecord.id > cur_id),
                )
            )
        rows = (await db.execute(query)).scalars().all()
        if not rows:
            break
        if not saw_any:
            saw_any = True
            # Zacatek retezce: genesis/hranice z kotvy, jinak prev prvniho zaznamu.
            expected_prev = anchor_state.get("expected_start")
            chain_start_provable = expected_prev is not None
            if not chain_start_provable:
                expected_prev = rows[0].prev_hash
        for row in rows:
            if row.prev_hash != expected_prev:
                return {
                    "valid": False,
                    "verifiable": True,
                    "records_checked": checked,
                    "first_tampered_id": str(row.id),
                    "anchor_chain": anchor_state,
                    "message": (
                        f"Chain broken at record {row.id}: expected prev_hash "
                        f"{(expected_prev or 'NULL')[:16]}..., got {(row.prev_hash or 'NULL')[:16]}..."
                    ),
                }
            if not chain_matches(hmac_key, canonical_record(row, row.prev_hash or ""), row.record_hash):
                return {
                    "valid": False,
                    "verifiable": True,
                    "records_checked": checked,
                    "first_tampered_id": str(row.id),
                    "anchor_chain": anchor_state,
                    "message": f"HMAC mismatch at record {row.id}",
                }
            expected_prev = row.record_hash or ""
            checked += 1
        cursor = (rows[-1].timestamp, rows[-1].id)
        if len(rows) < batch_size:
            break

    if not saw_any:
        # Prazdny retezec drive vracel "valid": True. Nic overeno != v poradku.
        return {
            "valid": None,
            "verifiable": False,
            "records_checked": 0,
            "unhashed_records": unhashed,
            "legacy_v1_records": legacy_v1,
            "anchor_chain": anchor_state,
            "message": f"No records hashed with chain v{CHAIN_VERSION} found — nothing was verified",
        }

    # "valid" se vztahuje jen k retezci zaznamu verze v2. Zaznamy bez hashe nebo
    # s hashem v1 retezec NEPOKRYVAJI — vykazuji se zvlast, aby je nikdo neprecetl
    # jako "vse overeno".
    # Externi kotva: souhlasi databaze s poslednim publikovanym checkpointem?
    # Bez teto kontroly je vysledek "valid: true" tvrzeni o vnitrni konzistenci,
    # ne o tom, ze se historie nezmenila — kdo ma zapis do DB i HMAC klic, prepise
    # zaznamy i kotvy a retezec se prepocita jako platny.
    external = await _external_anchor_state(db)

    anchor_finding = external.get("anchored") and anchor_disagreement_is_real(
        external, snapshot_mode
    )

    gaps = []
    if not external.get("anchored"):
        gaps.append(external.get("message", "chain has no external anchor"))
    elif anchor_finding:
        gaps.append("chain DISAGREES with the last external checkpoint")
    elif external.get("agrees") is False:
        # Snimek je starsi nez kotva. Neni to nalez, ale ANI doklad — porovnani
        # s kotvou tady nic nerika a musi to byt videt ve vystupu.
        gaps.append(
            "external checkpoint is newer than this snapshot — anchor comparison "
            "says nothing here (compare the snapshot with the live chain instead)"
        )
    if unhashed:
        gaps.append(f"{unhashed} record(s) carry no hash")
    if legacy_v1:
        gaps.append(f"{legacy_v1} record(s) use chain v1, which is not verifiable")
    if not chain_start_provable:
        gaps.append("start of the surviving chain is not provable (anchor carries no boundary hash)")
    if anchor_state.get("unprovable_anchors"):
        gaps.append(f"{anchor_state['unprovable_anchors']} anchor(s) carry no HMAC")

    # Nesouhlas s externim checkpointem neni "mezera v pokryti", je to nalez:
    # vnitrne konzistentni retezec, ktery se nesrovnava s drive publikovanym
    # stavem, znamena prepsanou historii.
    if anchor_finding:
        return {
            "valid": False,
            "verifiable": True,
            "records_checked": checked,
            "anchor_chain": anchor_state,
            "external_anchor": external,
            "message": (
                "chain is internally consistent but DISAGREES with the last external "
                f"checkpoint: {external.get('message')}"
            ),
        }

    result = {
        "valid": True,
        "verifiable": True,
        "chain_version": CHAIN_VERSION,
        "external_anchor": external,
        "records_checked": checked,
        "unhashed_records": unhashed,
        "legacy_v1_records": legacy_v1,
        "chain_start_provable": chain_start_provable,
        "anchor_chain": anchor_state,
        "message": f"All {checked} records hashed with chain v{CHAIN_VERSION} verified",
        "has_more": False,  # cely retezec overen po davkach
    }
    if gaps:
        result["coverage_gap"] = True
        result["message"] = (
            f"All {checked} records hashed with chain v{CHAIN_VERSION} verified, but: "
            + "; ".join(gaps)
        )
    return result
