"""Rucni zapis a kontrola externi kotvy auditniho retezce.

    DATABASE_URL=... AUDIT_CHECKPOINT_KEY=... python scripts/audit_checkpoint.py --write
    DATABASE_URL=... AUDIT_CHECKPOINT_KEY=... python scripts/audit_checkpoint.py --verify

`--write` publikuje aktualni stav retezce do nastavenych sinku.
`--verify` porovna databazi s poslednim publikovanym checkpointem a konci:
    0 = souhlasi · 1 = NESOUHLASI (historie se zmenila) · 2 = nelze overit

Urceno i pro cron na JINEM stroji, nez kde bezi databaze — prave v tom je smysl
externi kotvy. Checkpoint v souboru na tomtez hostiteli nechrani proti rootovi
na nem; posouva to latku z "staci zapis do DB a klic" na "potrebujes navic zapis
do sinku".
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


async def _write() -> int:
    from app.audit.checkpoint import write_checkpoint_now

    result = await write_checkpoint_now()
    print(json.dumps(result, indent=2, default=str))
    if not result["sinks"]:
        print("CHYBA: checkpoint se nepodarilo publikovat do zadneho sinku", file=sys.stderr)
        return 1
    if result["checkpoint"].get("signature") is None:
        print(
            "VAROVANI: checkpoint je NEPODEPSANY (AUDIT_CHECKPOINT_KEY neni nastaveny) "
            "— jako doklad neplati",
            file=sys.stderr,
        )
        return 1
    return 0


async def _verify() -> int:
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.audit.checkpoint import compare_with_chain, read_last_from_file
    from app.config.settings import get_settings

    settings = get_settings()
    checkpoint = read_last_from_file(settings.audit_checkpoint_path)
    if checkpoint is None:
        print(
            f"NELZE OVERIT: v {settings.audit_checkpoint_path} neni zadny checkpoint",
            file=sys.stderr,
        )
        return 2

    url = os.environ.get("DATABASE_URL")
    if not url:
        print("NELZE OVERIT: DATABASE_URL chybi", file=sys.stderr)
        return 2

    engine = create_async_engine(url)
    session = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session() as db:
            state = await compare_with_chain(db, checkpoint)
    finally:
        await engine.dispose()

    print(json.dumps(state, indent=2, default=str))
    if state.get("agrees") is True:
        return 0
    if state.get("agrees") is False:
        return 1
    return 2


def main() -> int:
    if "--write" in sys.argv:
        return asyncio.run(_write())
    if "--verify" in sys.argv:
        return asyncio.run(_verify())
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
