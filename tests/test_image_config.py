"""Image/compose konfiguracni brany (nalezy G5, G7, GL7).

Proc samostatny test a ne jen ocni kontrola: tyhle tri defekty jsou "tiche" —
projevi se az u konzumenta pri `docker compose pull` / `docker run`, ne v CI
aplikace. Test je vaze zpet ke zdroji pravdy (verze v pyproject.toml, omezeni
na 1 worker z docs/HA.md) tak, aby je pristi zmena nerozpojila.

Spusteni: `python -m pytest tests/test_image_config.py -q`
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

COMPOSE_FILES = [
    REPO / "docker-compose.yml",
    REPO / "docker-compose.poc.yml",
]
ENV_EXAMPLE = REPO / ".env.example"
DOCKERFILE = REPO / "Dockerfile"


def _pyproject_version() -> str:
    data = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    return data["project"]["version"]


def _expected_tag() -> str:
    """Verze, kterou nese pracovni strom, s prefixem `v` (napr. v2.2.2)."""
    return "v" + _pyproject_version()


# --- G5: vychozi image tag musi existovat / odpovidat verzi stromu -----------

def test_compose_default_tag_matches_pyproject():
    expected = _expected_tag()
    # Zachyti `${GATEWAY_VERSION:-vX.Y.Z}` na radku s image:
    pat = re.compile(
        r"ghcr\.io/vojtahampl/ai-governance-gateway:"
        r"\$\{GATEWAY_VERSION:-(?P<tag>[^}]+)\}"
    )
    for compose in COMPOSE_FILES:
        text = compose.read_text(encoding="utf-8")
        m = pat.search(text)
        assert m, f"{compose.name}: nenalezen image radek s vychozi hodnotou GATEWAY_VERSION"
        assert m.group("tag") == expected, (
            f"{compose.name}: vychozi tag {m.group('tag')!r} != verze stromu {expected!r} "
            f"(pyproject {_pyproject_version()}). Nesmi ukazovat na neexistujici image."
        )


def test_env_example_default_tag_matches_pyproject():
    expected = _expected_tag()
    text = ENV_EXAMPLE.read_text(encoding="utf-8")
    m = re.search(r"^GATEWAY_VERSION=(?P<tag>\S+)\s*$", text, re.MULTILINE)
    assert m, ".env.example: chybi radek GATEWAY_VERSION="
    assert m.group("tag") == expected, (
        f".env.example: GATEWAY_VERSION={m.group('tag')} != verze stromu {expected} "
        f"(pyproject {_pyproject_version()})."
    )


# --- G7: jeden worker (2+ zdvoji purge/checkpointy/alerty, viz docs/HA.md) ----

def _dockerfile_cmd_tokens() -> list[str]:
    """Posledni CMD v exec forme jako seznam tokenu."""
    cmd_line = None
    for line in DOCKERFILE.read_text(encoding="utf-8").splitlines():
        if line.startswith("CMD"):
            cmd_line = line
    assert cmd_line is not None, "Dockerfile: nenalezen CMD"
    # exec forma: CMD ["a", "b", ...]
    return re.findall(r'"([^"]*)"', cmd_line)


def test_dockerfile_cmd_not_two_workers():
    tokens = _dockerfile_cmd_tokens()
    # Primy test nalezu: v CMD nesmi byt dvojice --workers 2.
    for i, tok in enumerate(tokens):
        if tok == "--workers":
            assert tokens[i + 1] != "2", (
                "Dockerfile CMD: --workers 2 neni podporovano (1x1); "
                "povoleno je jen 1 nebo zadny worker flag"
            )
    joined = " ".join(tokens)
    assert "--workers 2" not in joined, "Dockerfile CMD stale obsahuje --workers 2"


# --- GL7: OCI label org.opencontainers.image.source --------------------------

def test_dockerfile_has_oci_source_label():
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert "org.opencontainers.image.source=" in text, (
        "Dockerfile: chybi LABEL org.opencontainers.image.source "
        "(GHCR bez nej neprova image s repozitarem)"
    )
    m = re.search(
        r'org\.opencontainers\.image\.source="(?P<url>[^"]+)"', text
    )
    assert m, "Dockerfile: org.opencontainers.image.source nema hodnotu v uvozovkach"
    assert m.group("url").startswith("https://github.com/"), (
        f"Dockerfile: necekana hodnota image.source: {m.group('url')!r}"
    )
