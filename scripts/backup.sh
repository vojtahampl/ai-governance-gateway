#!/bin/bash
# AI Governance Gateway — PostgreSQL backup script
# Usage: ./scripts/backup.sh
# Cron example: 0 2 * * * /opt/gateway/scripts/backup.sh >> /var/log/gateway-backup.log 2>&1
set -euo pipefail

usage() {
    cat <<'USAGE'
Zaloha databaze gateway.

Pouziti:
  ./scripts/backup.sh              poridi zalohu
  ./scripts/backup.sh --dry-run    vypise, co by se stalo, a NIC neudela
  ./scripts/backup.sh --help       tato napoveda

Promenne prostredi:
  BACKUP_DIR              kam ukladat (vychozi: <repo>/backups)
  RETENTION_DAYS          po kolika dnech mazat stare zalohy (vychozi: 7)
  BACKUP_AGE_RECIPIENT    VEREJNY age klic pro sifrovani; bez nej je zaloha nesifrovana
  BACKUP_OFFSITE_TARGET   rsync cil pro kopii mimo hostitele

Konci kodem 3, kdyz zaloha vznikne, ale bez sifrovani nebo bez odvozu kopie.
USAGE
}

DRY_RUN=false
for arg in "$@"; do
    case "$arg" in
        --help|-h) usage; exit 0 ;;
        --dry-run) DRY_RUN=true ;;
        *)
            # Skript drive argumenty IGNOROVAL, takze `--help` spustil zalohu.
            # Neznamy argument je proto chyba, ne tichy "pokracuj".
            echo "ERROR: neznamy argument '$arg'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

BACKUP_DIR="${BACKUP_DIR:-$(cd "$(dirname "$0")/.." && pwd)/backups}"
RETENTION_DAYS="${RETENTION_DAYS:-7}"
TIMESTAMP=$(date -u +%Y%m%d_%H%M%S)

# Nastaveni sifrovani a odvozu se cte i z `.env`, protoze tenhle skript spousti
# CRON — a ten zadne promenne prostredi nema. Nastavit `BACKUP_AGE_RECIPIENT`
# jen v `.env` by tedy znamenalo, ze rucni beh sifruje a nocni ne, pricemz by to
# nikde nebylo videt. Cte se VYHRADNE dve klice, aby se tim do skriptu nedostaly
# databazove ani providerske tajemnosti. Promenna z prostredi ma prednost.
ENV_FILE="${BACKUP_ENV_FILE:-$(cd "$(dirname "$0")/.." && pwd)/.env}"
if [ -f "${ENV_FILE}" ]; then
    while IFS='=' read -r _key _value; do
        case "${_key}" in
            BACKUP_AGE_RECIPIENT)
                [ -z "${BACKUP_AGE_RECIPIENT:-}" ] && BACKUP_AGE_RECIPIENT="${_value}"
                ;;
            BACKUP_OFFSITE_TARGET)
                [ -z "${BACKUP_OFFSITE_TARGET:-}" ] && BACKUP_OFFSITE_TARGET="${_value}"
                ;;
        esac
    done < <(grep -E '^BACKUP_(AGE_RECIPIENT|OFFSITE_TARGET)=' "${ENV_FILE}" || true)
fi

# Sifrovani: zaloha je kompletni kopie produkcni databaze vcetne auditu a
# osobnich udaju. Lezela nesifrovana na hostiteli, takze kdokoli se ctenim toho
# adresare mel cely obsah. `age` recipient je VEREJNY klic — pro obnovu je
# potreba privatni klic, ktery na hostiteli byt nemusi.
AGE_RECIPIENT="${BACKUP_AGE_RECIPIENT:-}"
# Kopie mimo hostitele: rsync/scp cil, napr. "user@host:/srv/backups/gateway".
OFFSITE_TARGET="${BACKUP_OFFSITE_TARGET:-}"

if [ -n "${AGE_RECIPIENT}" ]; then
  FILENAME="gateway_${TIMESTAMP}.sql.gz.age"
else
  FILENAME="gateway_${TIMESTAMP}.sql.gz"
fi

# Stav se sbira a vyhodnocuje na konci: lokalni zaloha se ma porizovat i tehdy,
# kdyz sifrovani nebo odvoz nejsou nastavene — ale nesmi to projit potichu.
WARNINGS=0

# Ensure backup directory exists
mkdir -p "${BACKUP_DIR}"

# pg_dump via the postgres container
# Pracovni adresar se odvozuje z umisteni skriptu, ne z pevne cesty. Zadratovane
# an absolute path znamenalo, ze skript spadl na `cd` vsude jinde —
# vcetne CI, kde se tim nedal otestovat.
cd "$(dirname "$0")/.."
if [ "${DRY_RUN}" = true ]; then
  echo "DRY RUN — nic se neprovede"
  echo "  cil:        ${BACKUP_DIR}/${FILENAME}"
  echo "  sifrovani:  $([ -n "${AGE_RECIPIENT}" ] && echo "age -r ${AGE_RECIPIENT:0:16}..." || echo 'ZADNE')"
  echo "  odvoz:      ${OFFSITE_TARGET:-ZADNY}"
  echo "  retence:    ${RETENTION_DAYS} dni"
  exit 0
fi

if [ -n "${AGE_RECIPIENT}" ]; then
  if ! command -v age >/dev/null 2>&1; then
    echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) ERROR: BACKUP_AGE_RECIPIENT je nastaveny, ale age chybi" >&2
    exit 1
  fi
  docker compose exec -T postgres pg_dump -U gateway -d gateway \
    --no-owner --no-privileges \
    | gzip | age -r "${AGE_RECIPIENT}" > "${BACKUP_DIR}/${FILENAME}"
else
  docker compose exec -T postgres pg_dump -U gateway -d gateway \
    --no-owner --no-privileges \
    | gzip > "${BACKUP_DIR}/${FILENAME}"
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) VAROVANI: BACKUP_AGE_RECIPIENT neni nastaveny — zaloha je NESIFROVANA" >&2
  WARNINGS=$((WARNINGS+1))
fi

# Verify non-empty
if [ ! -s "${BACKUP_DIR}/${FILENAME}" ]; then
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) ERROR: Backup file is empty — aborting" >&2
  rm -f "${BACKUP_DIR}/${FILENAME}"
  exit 1
fi

SIZE=$(du -h "${BACKUP_DIR}/${FILENAME}" | cut -f1)
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) OK: ${BACKUP_DIR}/${FILENAME} (${SIZE})"

# Kopie mimo hostitele. Zaloha na tomtez stroji jako databaze nechrani proti
# tomu, co zalohy nejcasteji potrebuje: ztrate stroje.
OFFSITE_AT=""
if [ -n "${OFFSITE_TARGET}" ]; then
  if rsync -a --timeout=120 "${BACKUP_DIR}/${FILENAME}" "${OFFSITE_TARGET}/" 2>/dev/null; then
    OFFSITE_AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) OK: kopie odvezena na ${OFFSITE_TARGET}"
  else
    echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) ERROR: odvoz kopie na ${OFFSITE_TARGET} SELHAL" >&2
    WARNINGS=$((WARNINGS+1))
  fi
else
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) VAROVANI: BACKUP_OFFSITE_TARGET neni nastaveny — zaloha lezi jen na hostiteli" >&2
  WARNINGS=$((WARNINGS+1))
fi

# Doklad do system_config, aby stav umelo precist vykaznictvi (BCP).
if [ -n "${AGE_RECIPIENT}" ]; then ENCRYPTED=yes; else ENCRYPTED=no; fi
BACKUP_AT="${TIMESTAMP}" ENCRYPTED="${ENCRYPTED}" OFFSITE_AT="${OFFSITE_AT}" \
  docker compose exec -T \
    -e BACKUP_AT -e ENCRYPTED -e OFFSITE_AT \
    gateway python /app/scripts/record_backup_evidence.py >/dev/null 2>&1 \
  || echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) VAROVANI: doklad o zaloze se nepodarilo zapsat" >&2

# Prune old backups (vcetne sifrovanych)
DELETED=$(find "${BACKUP_DIR}" -name "gateway_*.sql.gz*" -mtime "+${RETENTION_DAYS}" -delete -print | wc -l)
if [ "${DELETED}" -gt 0 ]; then
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) Pruned ${DELETED} backup(s) older than ${RETENTION_DAYS} days"
fi

# Zaloha existuje, ale stav neni takovy, jaky ma byt — musi to byt videt v logu
# cronu i v exit kodu. Tiche "OK" u nesifrovane zalohy bez odvozu je horsi nez
# chybejici zaloha, protoze vytvari dojem, ze je o zalohy postarano.
if [ "${WARNINGS}" -gt 0 ]; then
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) ZALOHA PORIZENA, ALE S ${WARNINGS} VYHRADAMI (viz vyse)" >&2
  exit 3
fi
