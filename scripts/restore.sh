#!/bin/bash
# AI Governance Gateway — PostgreSQL restore script
# Usage: ./scripts/restore.sh backups/gateway_20260616_020000.sql.gz
#
# Steps:
#   1. Stop gateway: docker compose stop gateway
#   2. Restore: ./scripts/restore.sh backups/<file>.sql.gz
#   3. Start gateway: docker compose start gateway (auto-migrate via entrypoint)
set -euo pipefail

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    cat <<'HELP'
OBNOVI produkcni databazi ze zalohy. ZMENI DATA — neni to kontrola.

Pouziti:
  ./scripts/restore.sh backups/gateway_RRRRMMDD_HHMMSS.sql.gz
  ./scripts/restore.sh --help    tato napoveda

Postup:
  1. docker compose stop gateway
  2. ./scripts/restore.sh backups/<soubor>.sql.gz
  3. docker compose start gateway

Chces jen OVERIT, ze zaloha jde obnovit? Pouzij `./scripts/verify-restore.sh` —
ten obnovuje do scratch databaze a produkce se nedotkne.
HELP
    exit 0
fi

if [ $# -ne 1 ]; then
  echo "Usage: $0 <backup_file.sql.gz>"
  echo "Example: $0 backups/gateway_20260616_020000.sql.gz"
  exit 1
fi

BACKUP_FILE="$1"

if [ ! -f "${BACKUP_FILE}" ]; then
  echo "ERROR: File not found: ${BACKUP_FILE}" >&2
  exit 1
fi

echo "WARNING: This will overwrite the current database."
echo "File: ${BACKUP_FILE}"
echo "Press Ctrl+C to abort, or Enter to continue..."
read -r

cd "$(dirname "$0")/.."

echo "Restoring from ${BACKUP_FILE}..."
# Backup/restore asymetrie (INFRA-08): backup.sh produkuje .sql.gz.age, ale
# restore umel jen .sql.gz — obnova ze skutecne zalohy vyzadovala rucni krok,
# ktery si clovek pamatuje presne do prvniho incidentu. Age vetev potrebuje
# privatni klic (drzeny MIMO hostitele; sem ho prinasi operator):
#   AGE_IDENTITY=/path/to/backup-age.key ./scripts/restore.sh backups/<f>.sql.gz.age
case "${BACKUP_FILE}" in
  *.sql.gz.age)
    if ! command -v age >/dev/null 2>&1; then
      echo "ERROR: 'age' is required to restore an encrypted backup" >&2
      exit 1
    fi
    if [ -z "${AGE_IDENTITY:-}" ] || [ ! -f "${AGE_IDENTITY}" ]; then
      echo "ERROR: set AGE_IDENTITY=/path/to/private-age-key (the key lives OFF this host by design)" >&2
      exit 1
    fi
    age -d -i "${AGE_IDENTITY}" "${BACKUP_FILE}" | gunzip -c       | docker compose exec -T postgres psql -U gateway -d gateway --quiet
    ;;
  *.sql.gz)
    gunzip -c "${BACKUP_FILE}" | docker compose exec -T postgres psql -U gateway -d gateway --quiet
    ;;
  *)
    echo "ERROR: expected .sql.gz or .sql.gz.age, got: ${BACKUP_FILE}" >&2
    exit 1
    ;;
esac

echo "Restore complete. Start gateway with: docker compose start gateway"
echo "(Alembic auto-migrate will run on startup to apply any newer migrations.)"
