# Vendorovany kontrakt posture feedu (agentspm v0.1)

**Vlastnikem kontraktu je agentspm, ne tenhle repozitar** (ADR-0002). Tady lezi jen
**pinnutá kopie**, aby bylo cim overit, ze se implementace neposunula proti necemu
jinemu, nez se testovalo.

* `v0.1/openapi.yaml` — kopie `agentspm/contracts/gateway/v0.1/openapi.yaml`
* `v0.1/openapi.yaml.sha256` — pin obsahu; hlida `tests/test_posture_contract.py`

## Kdyz se kontrakt zmeni

1. Zkopirovat novou verzi z agentspm (vcetne jeho `contracts/CHANGELOG.md`).
2. Prepsat pin: `sha256sum contracts/agentspm/v0.1/openapi.yaml | awk '{print $1}' > contracts/agentspm/v0.1/openapi.yaml.sha256`
3. Spustit `./scripts/run-tests.sh tests/test_posture_contract.py` — testy ukazou,
   co se v implementaci musi dorovnat.

Pin se **nikdy** neprepisuje proto, aby test zezelenal. Rozpor s kontraktem je nalez.

## Priznane odchylky implementace

| Odchylka | Proc | Stav |
|---|---|---|
| `POSTURE_READER_TOKEN` jako alternativa k OIDC client-credentials | attestovana cesta vyzaduje registraci aplikace v Entra; do te doby by feed nebyl odzkousitelny | dokumentovana, vypnutelna (nenastaveno = vypnuto) |
| `agents: []` v podepsanem seznamu | registrace `client_id x agent_urn` neexistuje, takze neni co attestovat (ADR-0004) | zamerne; prazdny seznam je pravdive tvrzeni |
| `agent_id: null` u vsech udalosti | URN agenta deklaruje volajici hlavickou `X-Agent-Id` a gateway ho NIKDY neodvozuje z `client_id` ani `use_case` | zamerne, kontrakt to povoluje |
| retezec udalosti se pocita pri CTENI | pri dnesnim objemu levnejsi nez sloupec v DB; strop `MAX_EVENTS` je explicitni | pri vetsim objemu patri do zapisove cesty |
