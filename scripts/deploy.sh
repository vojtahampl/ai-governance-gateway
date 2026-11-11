#!/usr/bin/env bash
# Build and deploy the gateway with version from git tag.
# Checks CI status before deploying — refuses to deploy if CI is failing.
#
# Usage:
#   ./scripts/deploy.sh          # uses current git tag
#   ./scripts/deploy.sh v1.3.0   # override version explicitly
#   ./scripts/deploy.sh --force  # skip CI check (emergency only)
set -euo pipefail

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    cat <<'HELP'
Postavi image a nasadi gateway. PRED nasazenim overi, ze CI pro HEAD je zelene.

Pouziti:
  ./scripts/deploy.sh            verze z `git describe`
  ./scripts/deploy.sh v1.3.0     verze explicitne
  ./scripts/deploy.sh --force    PRESKOCI branu CI (jen v nouzi)
  ./scripts/deploy.sh --help     tato napoveda

Po nabehu spusti `verify-deployment.sh`; kdyz ten neprojde, nasazeni se NEvykaze
jako uspesne. Verejnou adresu pro kontrolu perimetru predas pres PUBLIC_BASE_URL.
HELP
    exit 0
fi

cd "$(dirname "$0")/.."

FORCE=false
VERSION=""

for arg in "$@"; do
    if [ "$arg" = "--force" ]; then
        FORCE=true
    elif [ -z "$VERSION" ]; then
        VERSION="$arg"
    fi
done

VERSION="${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}"
export APP_VERSION="$VERSION"

echo "==> Deploying version: $VERSION"

# ── CI gate: check if latest commit passed CI ──
#
# Puvodni verze mela trojí fail-open: chybejici `gh` celou branu TICHE preskocil
# (`command -v gh` byl v podmince), bezici CI znamenalo "Proceeding..." a
# neznamy stav taky "Proceeding...". Brana, ktera pri nejistote pusti, nehlida nic.
if [ "$FORCE" = true ]; then
    echo "==> WARNING: --force pouzit, brana CI se preskakuje."
else
    if ! command -v gh &>/dev/null; then
        echo "==> ERROR: gh neni k dispozici, takze stav CI nelze zjistit."
        echo "    Chybejici nastroj neni duvod nasazovat naslepo."
        echo "    Nainstaluj gh, nebo pouzij --force (jen kdyz vis, co delas)."
        exit 1
    fi

    echo "==> Checking CI status..."
    COMMIT=$(git rev-parse HEAD)
    CI_STATUS=$(gh run list --commit "$COMMIT" --json conclusion --jq '.[0].conclusion' 2>/dev/null || echo "unknown")

    case "$CI_STATUS" in
        success)
            echo "==> CI passed."
            ;;
        failure)
            echo "==> ERROR: CI je pro commit $COMMIT cervene. Oprav CI pred nasazenim."
            echo "    --force prebije (jen v nouzi)."
            exit 1
            ;;
        ""|null)
            echo "==> ERROR: CI pro $COMMIT jeste nedobehlo nebo se nespustilo."
            echo "    Nasazovat pred dobehnutim CI znamena nasazovat bez vysledku."
            exit 1
            ;;
        *)
            echo "==> ERROR: stav CI je '$CI_STATUS', tedy neni potvrzeny uspech."
            exit 1
            ;;
    esac
fi

echo "==> Building gateway image..."
docker compose build gateway

echo "==> Restarting gateway..."
docker compose up -d --no-deps gateway

echo "==> Waiting for health check..."
HEALTHY=false
for i in $(seq 1 15); do
    if docker compose exec -T gateway python -c \
        "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')" 2>/dev/null; then
        echo "==> Gateway is healthy (version: $VERSION)"
        HEALTHY=true
        break
    fi
    sleep 2
done

if [ "$HEALTHY" = true ]; then
    # Zdravy proces neznamena spravne nastaveny proces. Drive se overovala jen
    # cesta zdraví, takze instance s otevrenou telemetrii nebo bez auditniho
    # klice prosla jako uspesne nasazeni.
    echo "==> Overuji nasazene kontroly..."
    if ./scripts/verify-deployment.sh "${PUBLIC_BASE_URL:-}"; then
        echo "==> Nasazeni dokonceno a kontroly overeny (version: $VERSION)"
        exit 0
    fi
    echo "==> ERROR: instance bezi, ale kontroly neprosly."
    echo "    Nasazeni NELZE povazovat za uspesne — viz vypis vyse."
    exit 1
fi

echo "==> WARNING: Gateway did not become healthy within 30s"
docker compose logs gateway --tail=20
exit 1
