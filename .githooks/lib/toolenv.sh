# Spolecne prostredi pro bezpecnostni kontroly.
#
# Proc venv a ne systemove nastroje: puvodni hooky volaly `pip-audit` bez `-r`,
# takze auditovaly ambientni Python (na tomhle stroji 10 z 10 balicku v jine verzi
# nez kontejner) a `bandit`/`pip-audit` v libovolne verzi, ktera byla nahodou po ruce.
# Nastroje se proto berou z requirements-dev.lock — tedy pevne a dolozitelne.
#
# Prostredi se stavi jen pri zmene locku; dalsi behy jsou z uv cache.

ensure_tool_env() {
    local repo_root="$1"
    local lock="$repo_root/requirements-dev.lock"
    local env_dir="$repo_root/.vuln-scan-reports/.toolenv"
    local stamp="$env_dir/.lock-sha256"

    if [ ! -f "$lock" ]; then
        echo "requirements-dev.lock chybi — kontroly nemaji z ceho vzit nastroje"
        return 1
    fi
    if ! command -v uv >/dev/null 2>&1; then
        echo "uv neni k dispozici (https://docs.astral.sh/uv/) — prostredi kontrol nelze postavit"
        return 1
    fi

    local want have
    want=$(sha256sum "$lock" | cut -d' ' -f1)
    have=$(cat "$stamp" 2>/dev/null || true)

    if [ ! -x "$env_dir/bin/pip-audit" ] || [ "$have" != "$want" ]; then
        # `--clear` je podstatny: `uv venv` nad existujicim venv SELZE
        # ("A virtual environment already exists"). Bez nej se pri KAZDE zmene
        # locku prostredi nepostavi a gate push zablokuje — coz je sice spravna
        # polarita, ale ze spatneho duvodu.
        if ! uv venv --clear "$env_dir" -q >/dev/null 2>&1; then
            echo "uv venv --clear selhalo pro $env_dir"
            return 1
        fi
        if ! VIRTUAL_ENV="$env_dir" uv pip install --require-hashes -r "$lock" -q >/dev/null 2>&1; then
            echo "instalace nastroju z requirements-dev.lock selhala"
            return 1
        fi
        printf '%s\n' "$want" > "$stamp"
    fi

    TOOL_ENV="$env_dir"
    export TOOL_ENV
    return 0
}
