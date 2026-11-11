#!/bin/sh
set -e

# RUN_MIGRATIONS governs schema changes at container start:
#   auto  (default) — run `alembic upgrade head` before the app starts.
#                     Convenient for single-node compose; the trade-off is an
#                     IMPLICIT schema change on every start, so take a backup
#                     before upgrading images (scripts/backup.sh).
#   never           — refuse to touch the schema; operator runs
#                     `docker compose exec gateway alembic upgrade head`
#                     deliberately. Recommended for anything regulated —
#                     see docs/UPGRADE.md for the full procedure.
RUN_MIGRATIONS="${RUN_MIGRATIONS:-auto}"

case "$RUN_MIGRATIONS" in
  auto)
    echo "RUN_MIGRATIONS=auto: applying database migrations (take backups before image upgrades)..."
    alembic upgrade head
    echo "Migrations complete."
    ;;
  never)
    echo "RUN_MIGRATIONS=never: not touching the schema; run 'alembic upgrade head' yourself (docs/UPGRADE.md)."
    ;;
  *)
    echo "ERROR: RUN_MIGRATIONS must be 'auto' or 'never', got '$RUN_MIGRATIONS'" >&2
    exit 1
    ;;
esac

exec "$@"
