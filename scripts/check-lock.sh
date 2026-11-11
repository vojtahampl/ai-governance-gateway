#!/usr/bin/env bash
# Overi, ze lock implementuje deklaraci z pyproject.toml.
#
# Tenka obalka nad scripts/check_lock.py — shellovy vstupni bod zustava, protoze
# ho vola CI i pre-push hook.
#
# HISTORIE (dulezita pro to, aby se to nevratilo): prvni verze porovnavala lock
# s vystupem `uv pip compile` spusteneho v tu chvili. To je casove zavisle —
# jakmile kterykoli balicek vyda novou verzi v ramci povolenych hranic, resoluce
# se zmeni a kontrola zcervena BEZ ZMENY U NAS. 17. 10. to v CI nastalo
# u requirements-dev.lock. Kontrola, ktera cervena sama od sebe, uci lidi ji
# ignorovat nebo lock pregenerovat naslepo.
#
# Ted se overuje vlastnost, ktera o locku skutecne ma platit, offline
# a deterministicky: deklarovane zavislosti jsou v locku, jejich verze splnuji
# hranice, a kazdy zapis ma hash.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    cat <<'HELP'
Overi, ze lock implementuje deklaraci z pyproject.toml — OFFLINE a deterministicky.

Pouziti:
  ./scripts/check-lock.sh          overi requirements.lock i requirements-dev.lock
  ./scripts/check-lock.sh --help   tato napoveda

Zamerne se NEOVERUJE, ze je lock nejnovejsi: to neni vlastnost locku a kontrola
by cervenala sama od sebe, kdykoli kdokoli vyda novou verzi.
HELP
    exit 0
fi
exec python3 scripts/check_lock.py "$@"
