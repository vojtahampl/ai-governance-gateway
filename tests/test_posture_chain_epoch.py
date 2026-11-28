"""Epocha posture retezce roste s kazdym prorezem audit_records (nalez Z1).

Retenci prepocitany retezec je pro konzumenta se stavem nerozlisitelny od
prepsane historie — epocha je jediny signal, ktery mu rika „re-ankoruj,
tohle byla legitimni purge". Kdyby se pocitadlo nezvedlo, konzument by
feed navzdy odmital jako tampering.
"""
import os

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.retention.purge import _bump_posture_chain_epoch

pytestmark = pytest.mark.skipif(
    not os.environ.get("DATABASE_URL"),
    reason="vyzaduje testovaci databazi (CI service container)",
)

_KEY = "posture.chain_epoch"


async def _read_epoch(db) -> int | None:
    row = (await db.execute(
        text("select value from system_config where key = :k"), {"k": _KEY}
    )).first()
    if not row or row[0] is None:
        return None
    return int(str(row[0]).strip('"'))


async def test_epocha_se_zvysi_po_kazdem_prorezu():
    engine = create_async_engine(os.environ["DATABASE_URL"])
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as db:
            await db.execute(
                text("delete from system_config where key = :k"), {"k": _KEY}
            )
            await db.commit()
            assert await _read_epoch(db) is None

            await _bump_posture_chain_epoch(db, records_removed=5)
            assert await _read_epoch(db) == 1

            await _bump_posture_chain_epoch(db, records_removed=3)
            assert await _read_epoch(db) == 2

            await db.execute(
                text("delete from system_config where key = :k"), {"k": _KEY}
            )
            await db.commit()
    finally:
        await engine.dispose()


async def test_shared_bump_increments_the_same_counter():
    """The shared `bump_posture_chain_epoch` (used by MCP rename/delete for
    audit X1) moves the same counter purge uses, so a consumer re-anchors."""
    from app.posture.events import bump_posture_chain_epoch

    engine = create_async_engine(os.environ["DATABASE_URL"])
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with factory() as db:
            await db.execute(text("delete from system_config where key = :k"), {"k": _KEY})
            await db.commit()
            await bump_posture_chain_epoch(db, reason="mcp server x renamed")
            assert await _read_epoch(db) == 1
            await bump_posture_chain_epoch(db, reason="mcp server x deleted")
            assert await _read_epoch(db) == 2
            await db.execute(text("delete from system_config where key = :k"), {"k": _KEY})
            await db.commit()
    finally:
        await engine.dispose()
