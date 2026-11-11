"""Overi auditni retezec v OBNOVENE databazi.

Pouziva `app.audit.verification.verify_chain`, tedy tentyz kod jako endpoint —
zamerne, aby nevznikl druhy opsany vzorec. Prave dve kopie overovani byly
pricinou toho, ze tamper evidence nefungovala a nikdo si toho nevsiml.

Overuje se ve dvou krocich, protoze ani jeden sam nestaci:

 1. **Vnitrni konzistence snimku** — hashe a vazby `prev_hash` v obnovene databazi.
    Bezi v `snapshot_mode`, takze nesouhlas s externi kotvou NENI automaticky nalez:
    snimek je starsi nez kotva, takze kotveny zaznam v nem chybet musi. Puvodni
    verze to hlasila jako „history was altered or pruned" a dusledek byl, ze
    `verify-restore.sh` mohl projit jen u zalohy NOVEJSI nez posledni checkpoint,
    tedy prakticky nikdy.

 2. **Srovnani se ZIJICIM retezcem** — posledni zaznam snimku se najde v produkcni
    databazi a porovnaji se hashe. Tohle je to, co u obnovy opravdu neco dokazuje:
    obnovena historie je prefixem te dnesni. Bez toho by krok 1 byl jen „snimek
    si neodporuje sam se sebou".

Usage (uvnitr kontejneru):
    RESTORE_DATABASE_URL=postgresql+asyncpg://... python scripts/verify_restored_chain.py

Exit kody:  0 = overeno  ·  1 = NEPLATI (prepsana historie)  ·  2 = nelze overit
"""
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


async def main() -> int:
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.audit.verification import verify_chain

    url = os.environ.get("RESTORE_DATABASE_URL")
    if not url:
        print("RESTORE_DATABASE_URL chybi", file=sys.stderr)
        return 2

    key = os.environ.get("AUDIT_HMAC_KEY", "")
    if not key:
        print(json.dumps({
            "verifiable": False,
            "error": "AUDIT_HMAC_KEY not available — restored chain cannot be verified",
        }))
        return 2

    engine = create_async_engine(url)
    session = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with session() as db:
            result = await verify_chain(db, key, limit=100000, snapshot_mode=True)

            # Krok 2 ma smysl jen u snimku, ktery sam o sobe obstal.
            if result.get("valid") is True:
                result["live_comparison"] = await _compare_with_live(db)
    finally:
        await engine.dispose()

    print(json.dumps(result, default=str, indent=2))

    # Polarita: "nelze overit" NENI uspech. Obnova, u ktere nejde dolozit
    # integrita auditu, neni dolozena obnova.
    if result.get("valid") is not True:
        return 1 if result.get("valid") is False else 2

    live = result.get("live_comparison") or {}
    if live.get("matches") is True:
        return 0
    if live.get("matches") is False:
        return 1
    # Srovnani se zijicim retezcem se neprovedlo (produkce nedosazitelna, zaznam
    # odriznuty retenci). Snimek je vnitrne konzistentni, ale prefix dolozeny neni.
    return 2


async def _compare_with_live(snapshot_db) -> dict:
    """Srovna snimek s produkcni databazi. Chybejici pristup je STAV, ne detail."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.audit.verification import compare_prefix_with_live

    live_url = os.environ.get("DATABASE_URL")
    if not live_url:
        return {
            "comparable": False,
            "matches": None,
            "message": "DATABASE_URL neni k dispozici — snimek nelze srovnat s produkci",
        }

    live_engine = create_async_engine(live_url)
    live_session = async_sessionmaker(live_engine, expire_on_commit=False)
    try:
        async with live_session() as live_db:
            return await compare_prefix_with_live(snapshot_db, live_db)
    except Exception as exc:  # produkce nedosazitelna
        return {
            "comparable": False,
            "matches": None,
            "message": f"produkcni databaze nedosazitelna: {exc}",
        }
    finally:
        await live_engine.dispose()


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
