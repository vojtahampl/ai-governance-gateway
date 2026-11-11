#!/usr/bin/env bash
# Testy bran nasazeni s PODSTRCENYMI nastroji (zadny docker, zadna sit).
#
# Proc shell test a ne pytest: brany jsou shellove skripty a jejich defekty byly
# shellove (tichy preskok pri chybejicim `gh`, "Proceeding..." pri neznamem stavu
# CI, overovani jen cesty zdraví).
set -uo pipefail
cd "$(dirname "$0")/.."
REPO="$PWD"
PASS=0; FAIL=0
ok()  { echo "  PASS $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL $1"; FAIL=$((FAIL+1)); }

SANDBOX=$(mktemp -d); trap 'rm -rf "$SANDBOX"' EXIT
BIN="$SANDBOX/bin"; mkdir -p "$BIN"

# --- falesny docker: scenare se ridi env promennymi ---
cat > "$BIN/docker" <<'FAKE'
#!/usr/bin/env bash
args="$*"
case "$args" in
  *"printenv METRICS_TOKEN"*)   [ "${FAKE_NO_TOKEN:-0}" = 1 ] && exit 1; echo "tok3n"; exit 0 ;;
  *"printenv AUDIT_HMAC_KEY"*)  [ "${FAKE_NO_HMAC:-0}" = 1 ] && exit 1
                                [ "${FAKE_EMPTY_HMAC:-0}" = 1 ] && { echo ""; exit 0; }
                                echo "hmac"; exit 0 ;;
  *"printenv AUDIT_CHECKPOINT_KEY"*) [ "${FAKE_NO_CPKEY:-0}" = 1 ] && exit 1
                                [ "${FAKE_EMPTY_CPKEY:-0}" = 1 ] && { echo ""; exit 0; }
                                echo "cpkey"; exit 0 ;;
  *audit_checkpoint_path*)      echo "/var/lib/gateway"; exit 0 ;;
  *os.access*)                  exit "${FAKE_CPDIR_RO:-0}" ;;
  *list_installed*)             cat "${FAKE_FREEZE:-/dev/null}"; exit 0 ;;
  *"/health"*)                  [ "${FAKE_UNHEALTHY:-0}" = 1 ] && exit 1; exit 0 ;;
  *"urlopen('http://localhost:8000/metrics')"*) echo "${FAKE_METRICS_NOAUTH:-401}"; exit 0 ;;
  *"/v1/chat/completions"*)     echo "${FAKE_CHAT_NOAUTH:-401}"; exit 0 ;;
  *"Authorization"*)            echo "${FAKE_METRICS_AUTH:-200}"; exit 0 ;;
  *)                            exit 0 ;;
esac
FAKE
chmod +x "$BIN/docker"

# freeze, ktery odpovida locku (jen pro scenar 1)
python3 - <<'PY' > "$SANDBOX/freeze_ok.txt"
import sys; sys.path.insert(0, 'scripts')
from verify_image_pins import parse_lock
for n, v in sorted(parse_lock('requirements.lock').items()):
    print(f"{n}=={v}")
PY

run_verify() { PATH="$BIN:$PATH" bash "$REPO/scripts/verify-deployment.sh" "$@" 2>&1; }

echo "== verify-deployment.sh =="

out=$(FAKE_FREEZE="$SANDBOX/freeze_ok.txt" run_verify); rc=$?
[ $rc -eq 0 ] && ok "zdrava instance se zavrenou telemetrii projde" \
  || bad "zdrava instance neprosla (rc=$rc): $(echo "$out" | tail -3)"

out=$(FAKE_METRICS_NOAUTH=200 FAKE_FREEZE="$SANDBOX/freeze_ok.txt" run_verify); rc=$?
if [ $rc -ne 0 ] && echo "$out" | grep -q "telemetrie je otevrena"; then
    ok "/metrics bez tokenu s 200 zastavi nasazeni"
else
    bad "otevrena telemetrie NEZASTAVILA nasazeni (rc=$rc)"
fi

out=$(FAKE_METRICS_AUTH=401 FAKE_FREEZE="$SANDBOX/freeze_ok.txt" run_verify); rc=$?
if [ $rc -ne 0 ] && echo "$out" | grep -q "odmita i opravneny"; then
    ok "rozbity guard (401 i s tokenem) se nevyda za funkcni"
else
    bad "rozbity guard prosel jako funkcni (rc=$rc)"
fi

# Odlepeny dekorator: endpoint existuje, ale obsluhuje ho pomocna funkce, takze
# misto autentizace vraci 422 za chybejici query parametry.
out=$(FAKE_CHAT_NOAUTH=422 FAKE_FREEZE="$SANDBOX/freeze_ok.txt" run_verify); rc=$?
if [ $rc -ne 0 ] && echo "$out" | grep -q "NENI navazany na svuj handler"; then
    ok "422 na /v1/chat/completions zastavi nasazeni"
else
    bad "odlepeny handler hlavniho endpointu prosel (rc=$rc)"
fi

out=$(FAKE_CHAT_NOAUTH=200 FAKE_FREEZE="$SANDBOX/freeze_ok.txt" run_verify); rc=$?
if [ $rc -ne 0 ] && echo "$out" | grep -q "cesta je bez autentizace"; then
    ok "200 bez klice na /v1/chat/completions zastavi nasazeni"
else
    bad "chat endpoint bez autentizace prosel (rc=$rc)"
fi

out=$(FAKE_NO_HMAC=1 FAKE_FREEZE="$SANDBOX/freeze_ok.txt" run_verify); rc=$?
if [ $rc -ne 0 ] && echo "$out" | grep -q "AUDIT_HMAC_KEY chybi"; then
    ok "chybejici AUDIT_HMAC_KEY zastavi nasazeni"
else
    bad "chybejici auditni klic prosel (rc=$rc)"
fi

out=$(FAKE_FREEZE=/dev/null run_verify); rc=$?
if [ $rc -ne 0 ] && echo "$out" | grep -q "NEodpovidaji locku"; then
    ok "kontejner neodpovidajici locku zastavi nasazeni"
else
    bad "nasazene != testovane proslo (rc=$rc)"
fi

out=$(FAKE_NO_CPKEY=1 FAKE_FREEZE="$SANDBOX/freeze_ok.txt" run_verify); rc=$?
if [ $rc -ne 0 ] && echo "$out" | grep -q "AUDIT_CHECKPOINT_KEY chybi"; then
    ok "chybejici klic externi kotvy zastavi nasazeni"
else
    bad "chybejici klic externi kotvy prosel (rc=$rc)"
fi

# Prazdna hodnota, ne chybejici promenna. Tohle je stav, ktery compose vyrobi,
# kdyz zapis v `.env` chybi: promenna v kontejneru je, hodnotu nema. `printenv`
# na ni vraci 0, takze kontrola zalozena jen na jeho exit kodu by rekla PASS.
out=$(FAKE_EMPTY_HMAC=1 FAKE_FREEZE="$SANDBOX/freeze_ok.txt" run_verify); rc=$?
if [ $rc -ne 0 ] && echo "$out" | grep -q "AUDIT_HMAC_KEY chybi"; then
    ok "PRAZDNY AUDIT_HMAC_KEY zastavi nasazeni"
else
    bad "prazdny auditni klic prosel jako nastaveny (rc=$rc)"
fi

out=$(FAKE_EMPTY_CPKEY=1 FAKE_FREEZE="$SANDBOX/freeze_ok.txt" run_verify); rc=$?
if [ $rc -ne 0 ] && echo "$out" | grep -q "AUDIT_CHECKPOINT_KEY chybi"; then
    ok "PRAZDNY AUDIT_CHECKPOINT_KEY zastavi nasazeni"
else
    bad "prazdny klic externi kotvy prosel jako nastaveny (rc=$rc)"
fi

out=$(FAKE_CPDIR_RO=1 FAKE_FREEZE="$SANDBOX/freeze_ok.txt" run_verify); rc=$?
if [ $rc -ne 0 ] && echo "$out" | grep -q "NENI zapisovatelny"; then
    ok "nezapisovatelny adresar pro checkpointy zastavi nasazeni"
else
    bad "nezapisovatelny adresar pro checkpointy prosel (rc=$rc)"
fi

out=$(FAKE_UNHEALTHY=1 run_verify); rc=$?
[ $rc -ne 0 ] && ok "nezdrava instance selze" || bad "nezdrava instance prosla"

echo "== deploy.sh: brana CI =="
# PATH ZAMERNE bez gh — jen nastroje, ktere skript potrebuje. `gh` je na tomhle
# stroji v /usr/bin, takze /usr/bin v PATH nechat nelze, jinak test nic nemeri.
EMPTY="$SANDBOX/nogh"; mkdir -p "$EMPTY"
for t in git bash dirname sed cat tr sleep seq; do
    src=$(command -v "$t" 2>/dev/null) && ln -sf "$src" "$EMPTY/$t"
done
if PATH="$EMPTY" command -v gh >/dev/null 2>&1; then
    bad "sandbox PATH obsahuje gh — scenar nelze izolovat"
fi
out=$(cd "$REPO" && PATH="$EMPTY" bash scripts/deploy.sh 2>&1); rc=$?
if [ $rc -ne 0 ] && echo "$out" | grep -q "gh neni k dispozici"; then
    ok "chybejici gh zastavi nasazeni misto tiheho preskoku"
else
    bad "chybejici gh nasazeni nezastavil (rc=$rc): $(echo "$out" | tail -2)"
fi

cat > "$BIN/gh" <<'FAKE'
#!/usr/bin/env bash
echo "${FAKE_CI_STATUS:-null}"
FAKE
chmod +x "$BIN/gh"
for status in "" "null" "in_progress" "cancelled"; do
    out=$(cd "$REPO" && FAKE_CI_STATUS="$status" PATH="$BIN:$PATH" bash scripts/deploy.sh 2>&1); rc=$?
    if [ $rc -ne 0 ]; then
        ok "stav CI '${status:-prazdny}' zastavi nasazeni"
    else
        bad "stav CI '${status:-prazdny}' nasazeni NEZASTAVIL"
    fi
done

echo "== backup.sh =="
# Falesny docker uz existuje; pg_dump musi neco vypsat, aby zaloha nebyla prazdna.
cat > "$BIN/docker" <<'FAKE2'
#!/usr/bin/env bash
args="$*"
case "$args" in
  *pg_dump*) echo "-- fake dump"; echo "SELECT 1;"; exit 0 ;;
  *record_backup_evidence*) exit 0 ;;
  *"printenv METRICS_TOKEN"*)   [ "${FAKE_NO_TOKEN:-0}" = 1 ] && exit 1; echo "tok3n"; exit 0 ;;
  *"printenv AUDIT_HMAC_KEY"*)  [ "${FAKE_NO_HMAC:-0}" = 1 ] && exit 1
                                [ "${FAKE_EMPTY_HMAC:-0}" = 1 ] && { echo ""; exit 0; }
                                echo "hmac"; exit 0 ;;
  *"printenv AUDIT_CHECKPOINT_KEY"*) [ "${FAKE_NO_CPKEY:-0}" = 1 ] && exit 1
                                [ "${FAKE_EMPTY_CPKEY:-0}" = 1 ] && { echo ""; exit 0; }
                                echo "cpkey"; exit 0 ;;
  *audit_checkpoint_path*)      echo "/var/lib/gateway"; exit 0 ;;
  *os.access*)                  exit "${FAKE_CPDIR_RO:-0}" ;;
  *list_installed*)             cat "${FAKE_FREEZE:-/dev/null}"; exit 0 ;;
  *"/health"*)                  [ "${FAKE_UNHEALTHY:-0}" = 1 ] && exit 1; exit 0 ;;
  *"urlopen('http://localhost:8000/metrics')"*) echo "${FAKE_METRICS_NOAUTH:-401}"; exit 0 ;;
  *"Authorization"*)            echo "${FAKE_METRICS_AUTH:-200}"; exit 0 ;;
  *) exit 0 ;;
esac
FAKE2
chmod +x "$BIN/docker"

BK="$SANDBOX/backups"; mkdir -p "$BK"
OFF="$SANDBOX/offsite"; mkdir -p "$OFF"

# `BACKUP_ENV_FILE=/dev/null` je tu PODSTATNY: skript cte `BACKUP_AGE_RECIPIENT`
# a `BACKUP_OFFSITE_TARGET` i z `.env` (jinak by nocni cron, ktery zadne promenne
# nema, sifroval jinak nez rucni beh). Bez tohohle pinu by test mereil konfiguraci
# tohohle stroje, ne chovani skriptu — a presne na to narazil 27. 10. 2026.
out=$(PATH="$BIN:$PATH" BACKUP_DIR="$BK" BACKUP_ENV_FILE=/dev/null \
      bash "$REPO/scripts/backup.sh" 2>&1); rc=$?
if [ $rc -eq 3 ] && echo "$out" | grep -q "NESIFROVANA"; then
    ok "nesifrovana zaloha bez odvozu skonci nenulove (exit 3)"
else
    bad "nesifrovana zaloha prosla jako OK (rc=$rc)"
fi
[ -n "$(ls "$BK" 2>/dev/null)" ] && ok "zaloha se presto porídila (hodnota se nezahazuje)"   || bad "zaloha se neporidila"

if command -v age >/dev/null 2>&1; then
    rm -f "$BK"/*
    KEY="$SANDBOX/age.key"
    age-keygen -o "$KEY" 2>/dev/null
    RECIP=$(grep -oP '(?<=public key: )age1\S+' "$KEY")
    out=$(PATH="$BIN:$PATH" BACKUP_DIR="$BK" BACKUP_AGE_RECIPIENT="$RECIP" \
          BACKUP_OFFSITE_TARGET="$OFF" bash "$REPO/scripts/backup.sh" 2>&1); rc=$?
    if [ $rc -eq 0 ]; then
        ok "sifrovana zaloha s odvozem projde"
    else
        bad "sifrovana zaloha s odvozem selhala (rc=$rc): $(echo "$out" | tail -2)"
    fi
    ls "$BK"/*.age >/dev/null 2>&1 && ok "vznikl sifrovany artefakt (.age)" || bad "sifrovany artefakt nevznikl"
    ls "$OFF"/*.age >/dev/null 2>&1 && ok "kopie lezi i mimo zalohovaci adresar" || bad "odvoz kopie neprobehl"
    if [ -f "$BK"/*.age ]; then
        if grep -qa "SELECT 1" "$BK"/*.age 2>/dev/null; then
            bad "obsah zalohy je citelny bez desifrovani"
        else
            ok "obsah zalohy neni citelny bez desifrovani"
        fi
    fi
    # Cron zadne promenne prostredi nema, takze `.env` je jediny zdroj, ze ktereho
    # se nocni zaloha dozvi, ze ma sifrovat. Kdyz se to rozbije, nocni zalohy
    # tise prestanou byt sifrovane a rucni beh bude dal vypadat spravne.
    rm -f "$BK"/*
    ENVF="$SANDBOX/backup.env"
    printf 'BACKUP_AGE_RECIPIENT=%s\n' "$RECIP" > "$ENVF"
    out=$(PATH="$BIN:$PATH" BACKUP_DIR="$BK" BACKUP_ENV_FILE="$ENVF" \
          bash "$REPO/scripts/backup.sh" 2>&1); rc=$?
    if ls "$BK"/*.age >/dev/null 2>&1; then
        ok "recipient z .env se uplatni (nocni cron sifruje)"
    else
        bad "recipient z .env se NEuplatnil (rc=$rc): $(echo "$out" | tail -2)"
    fi
    # Promenna prostredi ma mit prednost pred souborem.
    rm -f "$BK"/*
    printf 'BACKUP_AGE_RECIPIENT=age1neplatny\n' > "$ENVF"
    out=$(PATH="$BIN:$PATH" BACKUP_DIR="$BK" BACKUP_ENV_FILE="$ENVF" \
          BACKUP_AGE_RECIPIENT="$RECIP" bash "$REPO/scripts/backup.sh" 2>&1); rc=$?
    if ls "$BK"/*.age >/dev/null 2>&1; then
        ok "promenna prostredi prebije .env"
    else
        bad "promenna prostredi neprebila .env (rc=$rc)"
    fi
else
    echo "  SKIP age neni k dispozici"
fi

echo "== .githooks/lib/toolenv.sh =="
# Regrese: `uv venv` nad existujicim venv selze. Pri kazde zmene locku se tedy
# prostredi kontrol nepostavilo a gate push zablokoval — spravna polarita, ale
# ze spatneho duvodu. Podstrceny `uv` to chovani napodobuje.
TENV="$SANDBOX/toolrepo"; mkdir -p "$TENV"
cp requirements-dev.lock "$TENV/"
UVBIN="$SANDBOX/uvbin"; mkdir -p "$UVBIN"
cat > "$UVBIN/uv" <<'FAKEUV'
#!/usr/bin/env bash
if [ "$1" = "venv" ]; then
    clear=0; target=""
    shift
    for a in "$@"; do
        case "$a" in --clear) clear=1 ;; -q) ;; *) [ -z "$target" ] && target="$a" ;; esac
    done
    if [ -d "$target" ] && [ "$clear" -eq 0 ]; then
        echo "error: A virtual environment already exists at: $target" >&2
        exit 1
    fi
    mkdir -p "$target/bin" && : > "$target/bin/pip-audit" && chmod +x "$target/bin/pip-audit"
    exit 0
fi
exit 0
FAKEUV
chmod +x "$UVBIN/uv"

( set +u
  PATH="$UVBIN:$PATH"
  source "$REPO/.githooks/lib/toolenv.sh"
  # 1. beh: prostredi neexistuje
  ensure_tool_env "$TENV" >/dev/null 2>&1 || exit 10
  # zmena locku -> stamp nesedi -> obnova nad EXISTUJICIM venv
  echo "# zmena" >> "$TENV/requirements-dev.lock"
  ensure_tool_env "$TENV" >/dev/null 2>&1 || exit 11
) 
rc=$?
case $rc in
  0)  ok "zmena locku prostavi existujici venv (ne selhani)" ;;
  10) bad "prvni postaveni prostredi selhalo" ;;
  11) bad "obnova nad existujicim venv selhala (chybi --clear)" ;;
  *)  bad "neocekavany vysledek toolenv testu (rc=$rc)" ;;
esac

( set +u
  PATH="$SANDBOX/nouv:$PATH"
  mkdir -p "$SANDBOX/nouv"
  # PATH bez uv nelze snadno izolovat (uv je v ~/.local/bin), takze se overuje
  # aspon chybejici lock.
  source "$REPO/.githooks/lib/toolenv.sh"
  out=$(ensure_tool_env "$SANDBOX/prazdno" 2>&1) && exit 1
  echo "$out" | grep -q "requirements-dev.lock chybi" || exit 2
)
[ $? -eq 0 ] && ok "chybejici dev lock je selhani s jasnou zpravou" || bad "chybejici dev lock neselhal"

echo "== .githooks/pre-commit: obsah ve stagi =="
# Scenar, ktery puvodni kontrola minula: tajemstvi se nasadi do stage a pracovni
# kopie se pak prepise. Do commitu jde verze ze stage, ale kontrola cetla
# pracovni kopii.
GITREPO="$SANDBOX/gitrepo"
mkdir -p "$GITREPO/.githooks"
cp "$REPO/.githooks/pre-commit" "$GITREPO/.githooks/"
(
  cd "$GITREPO"
  git init -q
  git config user.email t@t; git config user.name t
  printf 'x = 1\n' > app.py
  git add app.py && git commit -qm init

  # 1) tajemstvi ve stagi, pracovni kopie prepsana na cistou
  printf 'api_key = "AKIAIOSFODNN7EXAMPLE123"\n' > app.py
  git add app.py
  printf 'x = 2\n' > app.py
  out=$(bash .githooks/pre-commit 2>&1); rc=$?
  if [ $rc -ne 0 ] && echo "$out" | grep -q "BLOCKED"; then echo "SCENAR1_OK"; else echo "SCENAR1_FAIL rc=$rc"; fi

  # 2) cista stage musi projit, i kdyz pracovni kopie tajemstvi MA
  git checkout -q -- . 2>/dev/null || true
  printf 'y = 3\n' > app.py
  git add app.py
  printf 'api_key = "AKIAIOSFODNN7EXAMPLE123"\n' > app.py
  out=$(bash .githooks/pre-commit 2>&1); rc=$?
  if [ $rc -eq 0 ]; then echo "SCENAR2_OK"; else echo "SCENAR2_FAIL rc=$rc"; fi
) > "$SANDBOX/gitout.txt" 2>&1

grep -q SCENAR1_OK "$SANDBOX/gitout.txt" \
  && ok "tajemstvi ve stagi je zachyceno i po prepsani pracovni kopie" \
  || bad "tajemstvi ve stagi proslo ($(grep SCENAR1 "$SANDBOX/gitout.txt"))"
grep -q SCENAR2_OK "$SANDBOX/gitout.txt" \
  && ok "cista stage projde, i kdyz pracovni kopie tajemstvi ma" \
  || bad "cista stage neprosla ($(grep SCENAR2 "$SANDBOX/gitout.txt"))"

# Regrese: odkaz na promennou neni tajemstvi. `redis://:${REDIS_PASSWORD}@` je
# deklarace, ze hodnota prijde z prostredi; puvodni podoba kontroly to hlasila
# jako nalez, takze docker-compose.yml neslo commitnout bez SKIP_VULN_SCAN=1.
(
  cd "$GITREPO"
  printf 'services:\n  app:\n    environment:\n      - REDIS_URL=redis://:${REDIS_PASSWORD}@redis:6379/0\n      - DB=postgres://gw:${DB_PASSWORD}@postgres:5432/gw\n' > compose-ok.yml
  git add compose-ok.yml
  out=$(bash .githooks/pre-commit 2>&1); rc=$?
  if [ $rc -eq 0 ]; then echo "PLACEHOLDER_OK"; else echo "PLACEHOLDER_FAIL $out"; fi
  git reset -q

  # Literalni heslo v tomtez tvaru URL musi dal blokovat.
  printf 'services:\n  app:\n    environment:\n      - REDIS_URL=redis://:hunter2hunter2@redis:6379/0\n' > compose-bad.yml
  git add compose-bad.yml
  out=$(bash .githooks/pre-commit 2>&1); rc=$?
  if [ $rc -ne 0 ] && echo "$out" | grep -q "BLOCKED"; then echo "LITERAL_OK"; else echo "LITERAL_FAIL rc=$rc"; fi
  git reset -q

  # Soubor, ktery ma oboji, musi blokovat kvuli tomu literalnimu.
  printf 'a: redis://:${REDIS_PASSWORD}@redis:6379/0\nb: redis://:hunter2hunter2@redis:6379/0\n' > compose-mix.yml
  git add compose-mix.yml
  out=$(bash .githooks/pre-commit 2>&1); rc=$?
  if [ $rc -ne 0 ]; then echo "MIX_OK"; else echo "MIX_FAIL rc=$rc"; fi
  git reset -q
) > "$SANDBOX/placeholder.txt" 2>&1

grep -q PLACEHOLDER_OK "$SANDBOX/placeholder.txt" \
  && ok 'odkaz na promennou v URL projde (dolar-slozene-zavorky)' \
  || bad "zastupny symbol blokovan ($(grep PLACEHOLDER "$SANDBOX/placeholder.txt" | head -1))"
grep -q LITERAL_OK "$SANDBOX/placeholder.txt" \
  && ok "literalni heslo v URL dal blokuje" \
  || bad "literalni heslo proslo ($(grep LITERAL "$SANDBOX/placeholder.txt" | head -1))"
grep -q MIX_OK "$SANDBOX/placeholder.txt" \
  && ok "soubor se zastupnym symbolem I literalem blokuje" \
  || bad "mix proslo ($(grep MIX "$SANDBOX/placeholder.txt" | head -1))"

# Regrese: kontrola citlivych souboru blokovala podle NAZVU, takze
# `app/adapters/credentials.py` a dokument s "credentials" v nazvu neslo
# commitnout bez SKIP_VULN_SCAN=1 — tatáz patologie jako `.env.example` (4.2e).
(
  cd "$GITREPO"
  mkdir -p app/adapters workspace/audit config
  printf 'x = 1\n' > app/adapters/credentials.py
  printf '# doc\n' > workspace/audit/b4-credentials-per-klient.md
  git add app/adapters/credentials.py workspace/audit/b4-credentials-per-klient.md
  out=$(bash .githooks/pre-commit 2>&1); rc=$?
  if [ $rc -eq 0 ]; then echo "SRC_OK"; else echo "SRC_FAIL $out"; fi
  git reset -q

  printf '{"api_key":"AKIAIOSFODNN7EXAMPLE123"}\n' > config/credentials.json
  git add -f config/credentials.json
  out=$(bash .githooks/pre-commit 2>&1); rc=$?
  if [ $rc -ne 0 ] && echo "$out" | grep -q "Sensitive files"; then echo "STORE_OK"; else echo "STORE_FAIL rc=$rc"; fi
  git reset -q
) > "$SANDBOX/gitout2.txt" 2>&1

grep -q SRC_OK "$SANDBOX/gitout2.txt" \
  && ok "zdrojovy soubor se slovem credentials v nazvu projde" \
  || bad "zdrojovy soubor s credentials v nazvu blokovan ($(grep SRC_FAIL "$SANDBOX/gitout2.txt" | head -c 120))"
grep -q STORE_OK "$SANDBOX/gitout2.txt" \
  && ok "skutecny sklad tajemstvi (credentials.json) je blokovan" \
  || bad "credentials.json nebyl blokovan ($(grep STORE_FAIL "$SANDBOX/gitout2.txt"))"

echo "== --help u VSECH skriptu (C2) =="
# Proc smycka a ne vycet: `backup.sh --help` spoustel zalohu a `verify-restore.sh --help`
# hledal zalohu v souboru jmenem "--help". Jednotlive opravy ten vzorec nezastavily —
# 27. 10. 2026 jich sest `--help` porad neznalo, vcetne `restore.sh`, ktery MENI DATA.
# Tahle smycka plati i na skripty, ktere jeste nikdo nenapsal.
for script in "$REPO"/scripts/*.sh; do
    name=$(basename "$script")
    probe="$SANDBOX/helpprobe"; rm -rf "$probe"; mkdir -p "$probe"
    out=$(cd "$probe" && timeout 20 bash "$script" --help 2>&1); rc=$?
    if [ $rc -ne 0 ]; then
        bad "$name --help skoncil rc=$rc"
    elif ! echo "$out" | grep -qiE "pouziti|usage"; then
        bad "$name --help nic nevypsal (nebo bez napovedy)"
    elif [ -n "$(ls -A "$probe" 2>/dev/null)" ]; then
        bad "$name --help NECO VYTVORIL — napoveda nesmi nic provadet"
    else
        ok "$name --help"
    fi
done

echo "== rozpoznavani argumentu =="
# `backup.sh --help` drive SPUSTIL zalohu, protoze skript argumenty ignoroval.
for spec in "backup.sh:--help:0" "backup.sh:--dry-run:0" "backup.sh:--neco:2" \
            "dr-test.sh:--help:0" "dr-test.sh:--neco:2"; do
    script="${spec%%:*}"; rest="${spec#*:}"; arg="${rest%%:*}"; want="${rest#*:}"
    BACKUP_DIR="$SANDBOX/argtest" PATH="$BIN:$PATH" \
        bash "$REPO/scripts/$script" "$arg" >/dev/null 2>&1
    got=$?
    if [ "$got" = "$want" ]; then
        ok "$script $arg -> exit $got"
    else
        bad "$script $arg -> exit $got (ocekavano $want)"
    fi
done
if [ -d "$SANDBOX/argtest" ] && [ -n "$(ls -A "$SANDBOX/argtest" 2>/dev/null)" ]; then
    bad "--help nebo --dry-run neco vytvoril"
else
    ok "--help ani --dry-run nic nevytvorily"
fi

echo ""
echo "  celkem: $PASS proslo, $FAIL selhalo"
[ $FAIL -eq 0 ]
