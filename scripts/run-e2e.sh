#!/usr/bin/env bash
# Spusti e2e testy proti BEZICI instanci gateway.
#
# Proc to neni v CI (rozhodnuti 17. 10. 2026): e2e testy potrebuji bezici sluzbu
# a REALNE credentials provideru. Dat je do GitHub Secrets by znamenalo, ze
# produkcni klice k placenym uctum lezi u tretí strany a ze je vidi kazdy workflow
# — vcetne pripadneho prispevku z forku. Vymenou za to e2e nebezi automaticky
# a musi se spustit rucne pred nasazenim.
#
# Usage:
#   ./scripts/run-e2e.sh           testuje http://localhost:8000
#   ./scripts/run-e2e.sh --help
set -euo pipefail
cd "$(dirname "$0")/.."

if [ $# -gt 0 ]; then
    case "$1" in
        --help|-h)
            sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "ERROR: neznamy argument '$1'" >&2
            exit 2
            ;;
    esac
fi

if ! curl -sS -o /dev/null --max-time 3 http://localhost:8000/health 2>/dev/null; then
    echo "ERROR: gateway na http://localhost:8000 neodpovida." >&2
    echo "       E2E testy potrebuji bezici instanci — spust 'docker compose up -d'." >&2
    echo "       (Testy by se jinak jen PRESKOCILY a vypadalo by to jako uspech.)" >&2
    exit 1
fi

echo "==> Gateway odpovida, spoustim e2e testy"
exec python3 -m pytest tests/test_e2e_live.py -v --tb=short
