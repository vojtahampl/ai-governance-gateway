#!/usr/bin/env bash
# Spusti celou testovaci sadu tak, jak ji spousti CI — v kontejnerech, nad CISTOU databazi.
#
# Proc skript: na hostiteli to NEJDE (systemovy interpret nema zavislosti a chybi
# `python3.12-venv`), a kdyz se to poskladalo rucne, dalo se snadno splest ve trech
# vecech, ktere kazda vypadaji jako "rozbita sada":
#   1. Postgres a Redis MUSI byt ve SHODNEM sitovem jmennem prostoru — `tests/conftest.py`
#      ma `DATABASE_URL` a `REDIS_URL` natvrdo na `localhost`. Jinak padne 23 testu v 6 souborech.
#   2. Bez `alembic upgrade head` padne 11 testu (RBAC, transparency) na chybejici schema.
#   3. Bez promennych `GATEWAY_*_EMAILS` padne dalsich 11 testu na RBAC — CI je nastavuje,
#      takze lokalne "rozbite" a v CI zelene znamena jen tohle.
# A hlavne: databaze MUSI byt cista. Pri druhem behu nad tou samou DB selze
# `test_dlp_create_allowed_for_dlp_admin` na UNIQUE — test po sobe neuklidi a v CI
# to nikdy nevyleze, protoze CI startuje s prazdnou DB.
#
# Usage:
#   ./scripts/run-tests.sh                      # cela sada bez e2e (jako CI)
#   ./scripts/run-tests.sh tests/test_rbac.py   # jen vybrane testy
#   KEEP=1 ./scripts/run-tests.sh               # nechat kontejnery bezet pro dalsi beh
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    cat <<'HELP'
Spusti testovaci sadu v kontejnerech s paritou CI, nad CISTOU databazi.

Pouziti:
  ./scripts/run-tests.sh                      cela sada bez e2e (jako CI)
  ./scripts/run-tests.sh tests/test_rbac.py   jen vybrane testy
  ./scripts/run-tests.sh --help               tato napoveda

Promenne:
  KEEP=1    nechat kontejnery bezet pro dalsi beh (rychlejsi iterace)
  FRESH=1   postavit kontejnery znovu, i kdyz uz bezi

Bez teto obalky je snadne splest se ve ctyrech vecech, kde kazda vypada jako
rozbita sada: netns Postgresu a Redisu, chybejici migrace, chybejici
GATEWAY_*_EMAILS a spinava databaze z predchoziho behu.
HELP
    exit 0
fi

PG=gw-test-pg
RD=gw-test-redis
RUN=gw-test-run
KEEP="${KEEP:-}"

cleanup() {
    [ -n "$KEEP" ] && { echo "==> KEEP=1: kontejnery $PG/$RD/$RUN zustavaji"; return; }
    docker rm -f "$PG" "$RD" "$RUN" >/dev/null 2>&1 || true
}
trap cleanup EXIT

REUSE=
if [ -z "${FRESH:-}" ] && [ -n "$(docker ps -q -f "name=^${RUN}$")" ] \
        && [ -n "$(docker ps -q -f "name=^${PG}$")" ]; then
    REUSE=1
    echo "==> Pouzivam uz bezici kontejnery (FRESH=1 je postavi znovu)"
else
    echo "==> Startuji efemerni Postgres a Redis (shodny netns)"
    docker rm -f "$PG" "$RD" "$RUN" >/dev/null 2>&1 || true
    docker run -d --name "$PG" -e POSTGRES_USER=test -e POSTGRES_PASSWORD=test \
        -e POSTGRES_DB=test postgres:16-alpine >/dev/null
    docker run -d --name "$RD" --network "container:$PG" redis:7-alpine >/dev/null
    docker run -d --name "$RUN" --network "container:$PG" -v "$PWD":/src:ro -w /w \
        python:3.12-slim sleep infinity >/dev/null
fi

echo "==> Cekam na databazi"
for _ in $(seq 1 30); do
    docker exec "$PG" pg_isready -U test -d test >/dev/null 2>&1 && break
    sleep 1
done
docker exec "$PG" pg_isready -U test -d test >/dev/null 2>&1 || {
    echo "CHYBA: Postgres nenabehl" >&2; exit 1; }

echo "==> Kopiruji repozitar"
docker exec "$RUN" bash -c 'cp -a /src/. /w/'
if [ -n "$REUSE" ] && docker exec "$RUN" python -c "import pytest" >/dev/null 2>&1; then
    echo "==> Dev zavislosti uz v kontejneru jsou (preskakuji instalaci)"
else
    echo "==> Instaluji dev lock (to je ta pomala cast)"
    docker exec "$RUN" bash -c 'pip install --quiet --no-cache-dir -r /w/requirements-dev.lock'
fi

# Cista databaze pri KAZDEM behu. Druhy beh nad tou samou DB jinak selze na UNIQUE
# (`test_dlp_create_allowed_for_dlp_admin` po sobe neuklidi) a vypada to jako regrese.
echo "==> Prazdnim testovaci databazi"
docker exec "$PG" psql -U test -d postgres -q \
    -c 'DROP DATABASE IF EXISTS test WITH (FORCE);' -c 'CREATE DATABASE test;' >/dev/null

# Shodne s CI: .github/workflows/ci.yml, kroky "Run migrations" a "Run tests".
ENV_ARGS=(
    -e DATABASE_URL=postgresql+asyncpg://test:test@localhost:5432/test
    -e REDIS_URL=redis://localhost:6379/0
    -e SECRET_KEY=test-secret-key-for-ci
    -e TRUSTED_PROXY_IPS=127.0.0.1
    -e GATEWAY_ADMIN_EMAILS=admin@test.com
    -e GATEWAY_DLP_ADMIN_EMAILS=dlp@test.com
    -e GATEWAY_RATE_LIMIT_ADMIN_EMAILS=ratelimit@test.com
    -e GATEWAY_VIEWER_EMAILS=viewer@test.com
    -e ENVIRONMENT=development
)

echo "==> Migrace"
docker exec "${ENV_ARGS[@]}" "$RUN" bash -c 'cd /w && alembic upgrade head' >/dev/null 2>&1

TARGET=("$@")
if [ ${#TARGET[@]} -eq 0 ]; then
    TARGET=(tests/ --ignore=tests/test_e2e_live.py)
fi

echo "==> pytest ${TARGET[*]}"
docker exec "${ENV_ARGS[@]}" "$RUN" bash -c "cd /w && pytest ${TARGET[*]} -q --no-header -p no:cacheprovider"
