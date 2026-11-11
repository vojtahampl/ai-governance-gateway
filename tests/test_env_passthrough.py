"""Nastaveni v `.env` plati jen tehdy, kdyz ho compose preda do kontejneru.

Proc tenhle test existuje: **`SSO_ISSUER` byl 27. 10. 2026 nastaveny v `.env`, ale
`docker-compose.yml` ho do sluzby `gateway` nepredaval.** Kontejner ho tedy nevidel,
overeni vydavatele tokenu bylo vypnute a aplikace to pri startu hlasila jako ERROR,
ktereho si nikdo nevsiml. Tataz trida vady jako nepredavana telemetrie z 18. 10. 2026.

Je to kontrola proti TRIDE vad, ne proti jedne: zapomenuty radek v compose se nijak
neprojevi — `.env` hodnotu ma, `printenv` v kontejneru nic, a kod pouzije vychozi
hodnotu, jako by nikdo nic nenastavil.

Stdlib only (yaml je v dev locku, ale tenhle test nema duvod na nem zaviset).
"""
import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
COMPOSE = REPO / "docker-compose.yml"
ENV_EXAMPLE = REPO / ".env.example"

#: Promenne, bez kterych je nektera BEZPECNOSTNI kontrola vypnuta nebo oslabena.
#: Kazda z nich musi byt ve `environment` sluzby `gateway`.
SECURITY_CRITICAL = {
    "SECRET_KEY",
    "ADMIN_JWT_SECRET",
    "CONFIG_ENCRYPTION_KEY",
    "AUDIT_HMAC_KEY",
    "AUDIT_CHECKPOINT_KEY",
    "METRICS_TOKEN",
    "TRUSTED_PROXY_IPS",
    "SSO_ISSUER",
    "SSO_JWKS_URL",
    "SSO_AUDIENCE",
    "CORS_ALLOWED_ORIGINS",
    "GATEWAY_ADMIN_EMAILS",
    # Posture feedy: bez tokenu/klice by feed vracel 401 resp. 503 a tvarilo
    # by se to jako vada sberace.
    "POSTURE_READER_TOKEN",
    "POSTURE_SIGNING_KEY_B64",
    "POSTURE_SIGNING_KID",
}


def _service_env_keys(service: str) -> set[str]:
    """Nazvy promennych ve bloku `environment` dane sluzby.

    Parsuje se radkove zamerne: test ma selhat i tehdy, kdyz je compose rozbity
    tak, ze by ho yaml nenacetl.
    """
    text = COMPOSE.read_text(encoding="utf-8")
    lines = text.splitlines()

    try:
        start = next(
            i for i, line in enumerate(lines)
            if re.match(rf"^  {re.escape(service)}:\s*$", line)
        )
    except StopIteration:  # pragma: no cover
        raise AssertionError(f"docker-compose.yml nema sluzbu `{service}`") from None

    keys: set[str] = set()
    in_env = False
    for line in lines[start + 1:]:
        if re.match(r"^  \S", line):  # dalsi sluzba
            break
        if re.match(r"^    environment:\s*$", line):
            in_env = True
            continue
        if in_env:
            if re.match(r"^    \S", line):  # dalsi klic sluzby
                in_env = False
                continue
            m = re.match(r"^\s*-\s*([A-Z0-9_]+)=", line)
            if m:
                keys.add(m.group(1))
    return keys


def _gateway_env_keys() -> set[str]:
    return _service_env_keys("gateway")


class TestGatewayEnvPassthrough(unittest.TestCase):
    def test_bezpecnostni_promenne_jsou_predane(self):
        passed = _gateway_env_keys()
        missing = sorted(SECURITY_CRITICAL - passed)
        self.assertEqual(
            missing, [],
            "compose nepredava do kontejneru promenne, bez kterych je kontrola "
            f"vypnuta: {missing}. Nastaveni v .env je v takovem pripade bez ucinku.",
        )

    def test_vse_z_env_example_se_predava_nebo_je_vedome_jinde(self):
        """Co je zdokumentovane v `.env.example`, ma bud dojit do kontejneru, nebo mit duvod.

        Vyjimky maji doloditelny duvod:
        * `ADMIN_UI_KEY` uz aplikace nepouziva (nahradilo ho SSO),
        * `DB_PASSWORD`/`DATABASE_URL`/`REDIS_URL` compose sklada do URL primo,
        * `ENVIRONMENT`/`LOG_LEVEL` jsou v compose zadratovane natvrdo,
        * `BACKUP_*` cte `scripts/backup.sh` na HOSTITELI (kvuli cronu), do kontejneru
          nepatri — zaloha se porizuje zvenci, ne z aplikace.
        """
        documented = {
            m.group(1)
            for m in re.finditer(r"^([A-Z0-9_]+)=", ENV_EXAMPLE.read_text(encoding="utf-8"), re.M)
        }
        known_exceptions = {
            "ADMIN_UI_KEY", "DB_PASSWORD", "REDIS_PASSWORD", "DATABASE_URL", "REDIS_URL",
            "ENVIRONMENT", "LOG_LEVEL",
            "BACKUP_AGE_RECIPIENT", "BACKUP_OFFSITE_TARGET",
            # Compose-level interpolace, ne app-env: vybira tag v `image:`
            # (gateway sluzba), do kontejneru se nepredava a zadnou
            # bezpecnostni kontrolu nevypina.
            "GATEWAY_VERSION",
        }
        # OAUTH2_PROXY_* jde do sluzby oauth2-proxy, vsechno ostatni do gateway.
        # Stejna trida chyby jako SSO_ISSUER z 27. 10.: nastavene v .env,
        # nepredane do sluzby = kontrola tise vypnuta.
        passed_gateway = _gateway_env_keys()
        passed_proxy = _service_env_keys("oauth2-proxy")
        missing = sorted(
            name for name in documented - known_exceptions
            if name not in (
                passed_proxy if name.startswith("OAUTH2_PROXY_") else passed_gateway
            )
        )
        self.assertEqual(
            missing, [],
            f"zdokumentovane, ale nepredavane promenne: {missing}",
        )

    def test_parser_opravdu_neco_nasel(self):
        """Kontrola proti sobe same: prazdna mnozina by znamenala PASS nad nicim."""
        self.assertGreater(len(_gateway_env_keys()), 10)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
