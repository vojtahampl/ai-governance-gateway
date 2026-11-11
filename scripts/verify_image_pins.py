"""Overi, ze bezici image obsahuje presne to, co je v locku.

Bez teto kontroly je "nasazene == testovane" tvrzeni, ne mereni: lock muze byt
v repu a image postaveny z neceho jineho (starsi vrstva, ruzny build, rucni
`pip install` v kontejneru).

Pouziti:
    docker run --rm --entrypoint python <image> /app/scripts/list_installed.py | \\
        python scripts/verify_image_pins.py requirements.lock

Konci nenulove, kdyz se sada neshoduje.
"""
import sys

from packaging.markers import Marker
from packaging.utils import canonicalize_name

# Nastroje, ktere do image patri z baze nebo z build fáze a v locku byt nemaji.
BUILD_TOOLING = {"pip", "setuptools", "wheel", "packaging", "ai-llm-gateway"}

# Cilove prostredi image: python:3.12-slim, linux, CPython.
TARGET_ENV = {
    "sys_platform": "linux",
    "platform_system": "Linux",
    "platform_machine": "x86_64",
    "os_name": "posix",
    "python_version": "3.12",
    "python_full_version": "3.12.0",
    "implementation_name": "cpython",
    "platform_python_implementation": "CPython",
    "extra": "",
}


def parse_lock(path: str) -> dict[str, str]:
    """Vybere z locku jen zavislosti, ktere na cilove platforme skutecne plati."""
    pins: dict[str, str] = {}
    for raw in open(path, encoding="utf-8"):
        line = raw.rstrip("\n")
        if not line or line.startswith((" ", "\t", "#")):
            continue
        spec = line.split("\\")[0].strip()
        if "==" not in spec:
            continue
        marker = None
        if ";" in spec:
            spec, _, marker_text = spec.partition(";")
            marker = marker_text.strip()
            spec = spec.strip()
        if marker and not Marker(marker).evaluate(TARGET_ENV):
            # Napr. sys_platform == 'emscripten' — do linuxoveho image nepatri.
            continue
        name, _, version = spec.partition("==")
        pins[canonicalize_name(name)] = version.strip()
    return pins


def parse_freeze(stream) -> dict[str, str]:
    pins: dict[str, str] = {}
    for raw in stream:
        line = raw.strip()
        if not line or line.startswith("#") or "==" not in line:
            continue
        name, _, version = line.partition("==")
        pins[canonicalize_name(name)] = version.strip()
    return pins


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2

    expected = parse_lock(sys.argv[1])
    installed = {
        n: v for n, v in parse_freeze(sys.stdin).items() if n not in BUILD_TOOLING
    }
    expected = {n: v for n, v in expected.items() if n not in BUILD_TOOLING}

    missing = sorted(set(expected) - set(installed))
    extra = sorted(set(installed) - set(expected))
    mismatched = sorted(
        (n, expected[n], installed[n])
        for n in set(expected) & set(installed)
        if expected[n] != installed[n]
    )

    for name in missing:
        print(f"CHYBI v imagi: {name}=={expected[name]}")
    for name in extra:
        print(f"NAVIC v imagi (neni v locku): {name}=={installed[name]}")
    for name, want, got in mismatched:
        print(f"JINA VERZE: {name} lock={want} image={got}")

    if missing or extra or mismatched:
        print(
            f"\nNESHODA: {len(missing)} chybi, {len(extra)} navic, "
            f"{len(mismatched)} v jine verzi — nasazene NEodpovida testovanemu."
        )
        return 1

    print(f"OK: image obsahuje presne {len(expected)} zavislosti z locku.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
