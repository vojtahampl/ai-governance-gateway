#!/usr/bin/env bash
# Overi obnovu ze zalohy do CISTE databaze a integritu auditu po obnove.
#
# Proc samostatne od dr-test.sh: ten meri failover (zastavit gateway, zmerit
# dobu nabehu). Neoveruje, ze se ze zalohy da skutecne obnovit — a nikdy
# neprovedena obnova je zaloha, o ktere se jen predpoklada, ze funguje.
#
# Obnova jde do SCRATCH databaze, produkcni se nedotyka.
#
# Usage: ./scripts/verify-restore.sh [cesta/k/zaloze.sql.gz[.age]]
set -euo pipefail
cd "$(dirname "$0")/.."

# `--help` tenhle skript neznal a bral ho za cestu k zaloze, takze
# `verify-restore.sh --help` skoncil hlaskou "zadna zaloha k overeni" —
# zatimco `backup.sh` i `dr-test.sh` napovedu maji a brany nasazeni to u nich
# testuji. Doplneno pro tentyz tvar u vsech tri.
if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    cat <<'HELP'
Overi OBNOVU ze zalohy do scratch databaze. Produkcni databaze se nedotyka.

Pouziti:
  ./scripts/verify-restore.sh                 nejnovejsi zaloha z ./backups
  ./scripts/verify-restore.sh cesta/k/zaloze  konkretni zaloha (.sql.gz nebo .age)
  ./scripts/verify-restore.sh --help          tato napoveda

Promenne prostredi:
  BACKUP_DIR            kde hledat zalohy (vychozi ./backups)
  BACKUP_AGE_IDENTITY   privatni klic k desifrovani zalohy .age

Co se overuje:
  1. obnova ze zalohy vubec projde
  2. auditni retezec je v obnovene databazi vnitrne konzistentni
  3. obnoveny snimek je PREFIXEM zijiciho retezce (hashe posledniho zaznamu
     snimku se shoduji s produkci)

Exit: 0 = overeno · 1 = retezec NEPLATI · 2 = nelze overit

Souvisejici: ./scripts/dr-test.sh meri failover (a zpusobi kratkou nedostupnost) —
to je jina vec nez obnova, kterou overuje tenhle skript.
HELP
    exit 0
fi

BACKUP_DIR="${BACKUP_DIR:-./backups}"
BACKUP_FILE="${1:-}"
SCRATCH_DB="gateway_restore_check_$(date -u +%Y%m%d%H%M%S)"

if [ -z "$BACKUP_FILE" ]; then
    BACKUP_FILE=$(find "$BACKUP_DIR" -name 'gateway_*.sql.gz*' -type f -printf '%T@ %p\n' 2>/dev/null \
        | sort -rn | head -1 | cut -d' ' -f2-)
fi
if [ -z "$BACKUP_FILE" ] || [ ! -f "$BACKUP_FILE" ]; then
    echo "ERROR: zadna zaloha k overeni (hledano v $BACKUP_DIR)" >&2
    exit 1
fi

echo "==> Overuji obnovu ze: $BACKUP_FILE"
echo "==> Scratch databaze:  $SCRATCH_DB"

cleanup() {
    docker compose exec -T postgres dropdb -U gateway --if-exists "$SCRATCH_DB" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker compose exec -T postgres createdb -U gateway "$SCRATCH_DB"

# Desifrovani, kdyz je zaloha sifrovana. Privatni klic na hostiteli byt nemusi —
# pak se obnova overit neda a je to STAV, ne detail.
decrypt_and_feed() {
    case "$BACKUP_FILE" in
        *.age)
            if [ -z "${BACKUP_AGE_IDENTITY:-}" ]; then
                echo "ERROR: zaloha je sifrovana, ale BACKUP_AGE_IDENTITY neni nastaveny." >&2
                echo "       Obnovu nelze overit — a to znamena, ze neni dolozena." >&2
                exit 1
            fi
            age -d -i "$BACKUP_AGE_IDENTITY" "$BACKUP_FILE" | gunzip -c
            ;;
        *) gunzip -c "$BACKUP_FILE" ;;
    esac
}

echo "==> Obnovuji..."
decrypt_and_feed | docker compose exec -T postgres psql -U gateway -d "$SCRATCH_DB" --quiet >/dev/null

ROWS=$(docker compose exec -T postgres psql -U gateway -d "$SCRATCH_DB" -tAc \
    "SELECT count(*) FROM audit_records" 2>/dev/null || echo "0")
echo "==> Obnoveno auditnich zaznamu: $ROWS"

echo "==> Overuji auditni retezec v obnovene databazi..."
set +e
CHAIN_OUT=$(docker compose exec -T \
    -e RESTORE_DATABASE_URL="postgresql+asyncpg://gateway:${POSTGRES_PASSWORD:-gateway}@postgres:5432/${SCRATCH_DB}" \
    gateway python /app/scripts/verify_restored_chain.py 2>&1)
CHAIN_RC=$?
set -e
echo "$CHAIN_OUT"

RESULT="failed"
case "$CHAIN_RC" in
    0) RESULT="verified"; echo "==> Retezec v obnovene databazi OVEREN" ;;
    1) RESULT="tampered"; echo "==> CHYBA: retezec v obnovene databazi NEPLATI" >&2 ;;
    *) RESULT="unverifiable"; echo "==> CHYBA: retezec nelze overit (viz vystup)" >&2 ;;
esac

# Doklad do system_config — "obnova funguje" je tvrzeni, dokud nekde nestoji, kdy
# se naposledy provedla a jak skoncila.
docker compose exec -T \
    -e RESTORE_TEST_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    -e RESTORE_TEST_RESULT="$RESULT" \
    -e RESTORE_TEST_ROWS="$ROWS" \
    gateway python /app/scripts/record_restore_evidence.py >/dev/null 2>&1 \
  || echo "==> VAROVANI: doklad o overeni obnovy se nepodarilo zapsat" >&2

[ "$CHAIN_RC" -eq 0 ]
