#!/usr/bin/env bash
# DR (Disaster Recovery) Test — measures actual RTO
# Runs a controlled failover: stop gateway, measure recovery time, verify health
set -euo pipefail

# Skript ZASTAVUJE gateway, takze spusteni omylem je drahe. Argumenty se proto
# rozpoznavaji a cokoli neznameho je chyba.
if [ $# -gt 0 ]; then
    case "$1" in
        --help|-h)
            cat <<'USAGE'
DR test: zastavi gateway, zmeri dobu nabehu (RTO) a zapise doklad do system_config.

POZOR: zpusobi kratkou nedostupnost sluzby.

Pouziti:
  ./scripts/dr-test.sh          provede test
  ./scripts/dr-test.sh --help   tato napoveda

Souvisejici: ./scripts/verify-restore.sh overuje OBNOVU ZE ZALOHY (nedotyka se
produkcni databaze) — to je jina vec nez failover, ktery meri tenhle skript.
USAGE
            exit 0
            ;;
        *)
            echo "ERROR: neznamy argument '$1'" >&2
            echo "Napoveda: $0 --help" >&2
            exit 2
            ;;
    esac
fi

cd "$(dirname "$0")/.."

echo "==> DR Test starting at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
START=$(date +%s)

echo "==> Stopping gateway..."
docker compose stop gateway

echo "==> Simulating outage (10 seconds)..."
sleep 10

echo "==> Restarting gateway..."
docker compose up -d --no-deps gateway

echo "==> Waiting for health..."
for i in $(seq 1 30); do
    if docker compose exec -T gateway python -c \
        "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" 2>/dev/null; then
        END=$(date +%s)
        RTO=$((END - START))
        echo "==> Gateway recovered in ${RTO}s"

        # Record evidence
        # `system_config.value` je JSONB. Puvodni verze vkladala prosty retezec,
        # takze zapis VZDY selhal na "invalid input syntax for type json" —
        # skript to spolkl do varovani a presto vypsal PASSED. Doklad o DR testu
        # tedy nikdy nevznikl, zatimco vykaznictvi ho cte z `bcp.last_dr_test_at`.
        # Zmereno 27. 10. 2026. Proto `to_jsonb(cast(:val as text))` a nenulovy exit niz.
        # Zapis `:val::text` NEFUNGUJE: SQLAlchemy `text()` si dvojtecku v castu
        # splete s dalsim bindparametrem a skonci "syntax error at or near :".
        # Prvni oprava na tom padla, proto je tu forma `cast(... as text)`.
        docker compose exec -T gateway python -c "
import asyncio
from sqlalchemy import text
from app.database import get_session_factory
from datetime import datetime, timezone

async def record():
    async with get_session_factory()() as db:
        await db.execute(text(
            \"INSERT INTO system_config (key, value) VALUES ('bcp.last_dr_test_at', to_jsonb(cast(:val as text))) \"
            \"ON CONFLICT (key) DO UPDATE SET value = to_jsonb(cast(:val as text))\"
        ), {'val': datetime.now(timezone.utc).isoformat()})
        await db.execute(text(
            \"INSERT INTO system_config (key, value) VALUES ('bcp.measured_rto_seconds', to_jsonb(cast(:val as text))) \"
            \"ON CONFLICT (key) DO UPDATE SET value = to_jsonb(cast(:val as text))\"
        ), {'val': str($RTO)})
        await db.commit()
        print('DR evidence recorded: RTO=${RTO}s')

asyncio.run(record())
" || EVIDENCE_FAILED=1

        if [ "${EVIDENCE_FAILED:-0}" = 1 ]; then
            echo "==> Failover probehl (RTO: ${RTO}s), ale DOKLAD SE NEZAPSAL." >&2
            echo "    DR test, o kterem neni zapis, neni dolozeny DR test —" >&2
            echo "    vykaznictvi cte 'bcp.last_dr_test_at'. Konci nenulove zamerne." >&2
            exit 2
        fi

        echo "==> DR Test PASSED (RTO: ${RTO}s)"
        exit 0
    fi
    sleep 2
done

echo "==> DR Test FAILED — gateway did not recover within 60s"
exit 1
