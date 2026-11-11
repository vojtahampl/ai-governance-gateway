"""Zapise doklad o posledni zaloze do system_config.

Bez dokladu nelze odpovedet na otazku "kdy byla posledni zaloha, byla sifrovana
a lezi nekde jinde" — a prave tu si kladou BCP i audit. Spousti se z backup.sh
uvnitr kontejneru, aby mel DATABASE_URL.
"""
import asyncio
import os
import sys

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

_KEYS = (
    ("bcp.last_backup_at", "BACKUP_AT"),
    ("bcp.last_backup_encrypted", "ENCRYPTED"),
    ("bcp.last_offsite_copy_at", "OFFSITE_AT"),
)


async def main() -> int:
    url = os.environ.get("DATABASE_URL")
    if not url:
        print("DATABASE_URL chybi", file=sys.stderr)
        return 1

    engine = create_async_engine(url)
    try:
        async with engine.begin() as conn:
            for key, env_name in _KEYS:
                value = os.environ.get(env_name, "")
                if not value:
                    # Prazdna hodnota znamena "neproslo" — stary zapis se NEmaze,
                    # aby se nezahladilo, kdy to naposledy proslo.
                    continue
                await conn.execute(
                    text(
                        "INSERT INTO system_config (key, value) "
                        "VALUES (:k, to_jsonb(CAST(:v AS text))) "
                        "ON CONFLICT (key) DO UPDATE SET value = to_jsonb(CAST(:v AS text))"
                    ),
                    {"k": key, "v": value},
                )
    finally:
        await engine.dispose()
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
