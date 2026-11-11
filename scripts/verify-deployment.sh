#!/usr/bin/env bash
# Overi, ze nasazena instance ma zapnute ty kontroly, ktere se nasazenim meli.
#
# Proc samostatny skript: `deploy.sh` kontroloval jen cestu zdraví
# (`/health` -> 200), takze instance s vypnutymi kontrolami — nebo s telemetrii
# otevrenou do internetu — proslа jako uspesne nasazeni. Zdravy proces a spravne
# nastaveny proces nejsou totez.
#
# Spustitelne i samostatne (po ruce, z cronu) — nejen pri nasazeni.
#
# Usage: ./scripts/verify-deployment.sh [public_base_url]
set -uo pipefail
cd "$(dirname "$0")/.."

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    cat <<'HELP'
Overi, ze NASAZENA instance ma zapnute kontroly, ktere mit ma.

Pouziti:
  ./scripts/verify-deployment.sh [verejna_url]   bez url se vynecha kontrola perimetru
  ./scripts/verify-deployment.sh --help          tato napoveda

Kontroluje: /health · /metrics bez tokenu i s tokenem · navazani hlavniho endpointu ·
AUDIT_HMAC_KEY · AUDIT_CHECKPOINT_KEY a zapisovatelnost adresare kotev ·
shodu zavislosti s lockem · pritomnost vsech poskytovatelu v provider_registry ·
a pri zadane url i verejne /metrics.

Zdravy proces a spravne nastaveny proces nejsou totez — proto tenhle skript existuje.
HELP
    exit 0
fi

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
FAILED=0
PUBLIC_URL="${1:-}"

pass() { echo -e "  ${GREEN}PASS${NC} $1"; }
fail() { echo -e "  ${RED}FAIL${NC} $1"; FAILED=1; }
warn() { echo -e "  ${YELLOW}WARN${NC} $1"; }

in_container() {
    docker compose exec -T gateway python -c "$1" 2>/dev/null
}

echo "==> Overeni nasazenych kontrol"

# --- 1. Proces odpovida ---
if in_container "import urllib.request; urllib.request.urlopen('http://localhost:8000/health')"; then
    pass "/health odpovida"
else
    fail "/health neodpovida — dalsi kontroly nemaji co merit"
    exit 1
fi

# --- 2. Telemetrie NESMI byt pristupna bez tokenu ---
# Tohle je ta kontrola, kvuli ktere skript existuje: 1. 10. bylo /metrics
# verejne a nasazeni to nijak nepoznalo.
CODE=$(in_container "
import urllib.request, urllib.error
try:
    urllib.request.urlopen('http://localhost:8000/metrics')
    print(200)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print(0)
")
case "$CODE" in
    401|403) pass "/metrics bez tokenu odmitnuto ($CODE)" ;;
    200)     fail "/metrics bez tokenu vraci 200 — telemetrie je otevrena" ;;
    *)       fail "/metrics bez tokenu: necekana odpoved '$CODE'" ;;
esac

# --- 3. Telemetrie MUSI byt pristupna s tokenem ---
# Bez teto kontroly by rozbity endpoint (vzdy 401) vypadal jako funkcni guard.
TOKEN=$(docker compose exec -T gateway printenv METRICS_TOKEN 2>/dev/null | tr -d '\r\n')
if [ -z "$TOKEN" ]; then
    fail "METRICS_TOKEN neni v kontejneru nastaveny — guard nelze overit a /metrics nikdo necte"
else
    CODE=$(in_container "
import urllib.request, urllib.error, os
req = urllib.request.Request('http://localhost:8000/metrics')
req.add_header('Authorization', 'Bearer ' + os.environ['METRICS_TOKEN'])
try:
    print(urllib.request.urlopen(req).status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print(0)
")
    if [ "$CODE" = "200" ]; then
        pass "/metrics s tokenem vraci 200"
    else
        fail "/metrics s tokenem vraci $CODE — guard odmita i opravneny pristup"
    fi
fi

# --- 3b. Hlavni endpoint musi byt navazany na svuj handler ---
# Proc: pri upravach se dekorator `@router.post("/chat/completions")` odlepil od
# `chat_completions` a prilepil k nasledujici pomocne funkci. Endpoint pak vracel
# 422 s pozadavkem na query parametry — bez autentizace, bez DLP, bez auditu.
# Sada testu to nevidela (vola handler primo) a /health hlasil `ok`. Nasazeni
# tedy musi overit tu cestu samo, a to bez klice: spravne navazany handler
# odmitne pozadavek bez hlavicky s 401.
CODE=$(in_container "
import json, urllib.request, urllib.error
telo = json.dumps({'model': 'gpt-4o', 'messages': [{'role': 'user', 'content': 'x'}]}).encode()
req = urllib.request.Request('http://localhost:8000/v1/chat/completions', data=telo,
                             headers={'Content-Type': 'application/json'}, method='POST')
try:
    print(urllib.request.urlopen(req).status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception:
    print(0)
")
case "$CODE" in
    401|403) pass "/v1/chat/completions bez klice odmitnuto ($CODE)" ;;
    422)     fail "/v1/chat/completions vraci 422 — endpoint NENI navazany na svuj handler (ocekava jine parametry)" ;;
    200)     fail "/v1/chat/completions bez klice vraci 200 — cesta je bez autentizace" ;;
    *)       fail "/v1/chat/completions bez klice: necekana odpoved '$CODE'" ;;
esac

# --- 4. Auditni retezec musi mit klic ---
# `audit_chain_required` ma fail-closed default, takze bez klice gateway
# pozadavky odmita. Lepsi to zjistit tady nez z provozu.
# POZOR na prazdnou hodnotu, ne jen na chybejici promennou: compose mapuje
# `AUDIT_HMAC_KEY=${AUDIT_HMAC_KEY:-}`, takze kdyz hodnota v `.env` neni, promenna
# v kontejneru EXISTUJE a je prazdna. `printenv` na ni vraci 0, takze puvodni
# podoba teto kontroly by takovy stav prohlasila za splneny — brana, ktera
# nejcastejsi realny defekt nepozna.
HMAC_KEY=$(docker compose exec -T gateway printenv AUDIT_HMAC_KEY 2>/dev/null | tr -d '\r\n')
if [ -n "$HMAC_KEY" ]; then
    pass "AUDIT_HMAC_KEY je v kontejneru nastaveny"
else
    fail "AUDIT_HMAC_KEY chybi nebo je prazdny — audit chain je povinny, gateway bude pozadavky odmitat"
fi

# --- 4b. Externi kotva auditniho retezce ---
# Bez ni je tamper evidence silna jen proti aplikaci: kdo ma zapis do DB
# a soucasne HMAC klic, prepise zaznamy i kotvy segmentu a retezec se prepocita
# jako platny.
# Tataz past jako u 4, jen horsi: compose mapuje `AUDIT_CHECKPOINT_KEY=${AUDIT_CHECKPOINT_KEY}`
# BEZ vychozi hodnoty, takze chybejici zapis v `.env` da prazdnou promennou, kod
# zapise checkpoint nepodepsany a kontrola by na to rekla PASS.
CP_KEY=$(docker compose exec -T gateway printenv AUDIT_CHECKPOINT_KEY 2>/dev/null | tr -d '\r\n')
if [ -n "$CP_KEY" ]; then
    pass "AUDIT_CHECKPOINT_KEY je nastaveny"
else
    fail "AUDIT_CHECKPOINT_KEY chybi nebo je prazdny — checkpointy budou nepodepsane, tedy bez dokladu"
fi

CP_DIR=$(in_container "
from app.config.settings import get_settings
import os
p = get_settings().audit_checkpoint_path
print(os.path.dirname(p))
" || echo "")
if [ -n "$CP_DIR" ]; then
    if in_container "import os, sys; sys.exit(0 if os.access('$CP_DIR', os.W_OK) else 1)"; then
        pass "adresar pro checkpointy je zapisovatelny ($CP_DIR)"
    else
        fail "adresar pro checkpointy NENI zapisovatelny ($CP_DIR) — kotva by tise neexistovala"
    fi
fi

# --- 5. Nasazene == testovane ---
if [ -f requirements.lock ] && [ -f scripts/verify_image_pins.py ]; then
    # `pip freeze` uz nelze: runtime image pip zamerne neobsahuje (vendoruje
    # knihovny se znamymi CVE). Vypis jde ze standardni knihovny.
    if docker compose exec -T gateway python /app/scripts/list_installed.py 2>/dev/null \
            | python3 scripts/verify_image_pins.py requirements.lock >/dev/null; then
        pass "zavislosti v kontejneru odpovidaji locku"
    else
        fail "zavislosti v kontejneru NEodpovidaji locku — nasazene != testovane"
    fi
else
    warn "lock nebo verifikator chybi — nasazene vs testovane nelze overit"
fi

# --- 5b. Kazdy poskytovatel z registru modelu musi byt v registru poskytovatelu ---
# Proc: `provider_registry` mel klic `ollama_local`, zatimco kod routuje na
# `ollama-local`. Vyhledani tim tise minulo a do auditu se zapsal
# `data_region = unknown` — tedy jurisdikce "nevime" u pozadavku, ktery probehl.
# Vylezlo to 27. 10. 2026 pri prvnim skutecnem pozadavku na tu cestu, protoze
# do te doby po ni nic neslo. Zadny test to najit nemohl: je to rozpor mezi
# KODEM a DATY v produkci.
MISSING=$(in_container "
import asyncio
from app.config.model_registry import MODEL_REGISTRY
from app.database import get_session_factory
from sqlalchemy import text

async def main():
    need = {m.provider for m in MODEL_REGISTRY.values() if m.enabled}
    async with get_session_factory()() as db:
        have = {r[0] for r in (await db.execute(text('select provider_key from provider_registry'))).all()}
    print(','.join(sorted(need - have)))

asyncio.run(main())
")
if [ -z "$MISSING" ]; then
    pass "vsichni poskytovatele z registru modelu jsou v provider_registry"
else
    fail "poskytovatele bez zaznamu v provider_registry: $MISSING — audit u nich zapise data_region 'unknown'"
fi

# --- 6. Perimetr, kdyz je zadana verejna adresa ---
if [ -n "$PUBLIC_URL" ]; then
    CODE=$(curl -sS -o /dev/null -w "%{http_code}" "${PUBLIC_URL%/}/metrics" 2>/dev/null || echo 0)
    case "$CODE" in
        401|403) pass "verejne /metrics odmitnuto ($CODE)" ;;
        200)     fail "verejne /metrics vraci 200 — telemetrie je dostupna z internetu" ;;
        *)       warn "verejne /metrics: odpoved '$CODE' (nedosazitelne?)" ;;
    esac
fi

echo ""
if [ $FAILED -ne 0 ]; then
    echo -e "${RED}==> Overeni NEPROSLO. Nasazeni nelze povazovat za uspesne.${NC}"
    exit 1
fi
echo -e "${GREEN}==> Vsechny nasazene kontroly overeny.${NC}"
