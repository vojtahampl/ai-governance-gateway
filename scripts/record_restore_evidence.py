"""Zapise doklad o overeni obnovy do system_config."""
import asyncio
import os
import sys

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

_KEYS = (
    ("bcp.last_restore_test_at", "RESTORE_TEST_AT"),
    ("bcp.last_restore_test_result", "RESTORE_TEST_RESULT"),
    ("bcp.last_restore_test_rows", "RESTORE_TEST_ROWS"),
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
