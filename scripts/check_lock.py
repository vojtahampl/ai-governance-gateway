"""Overi, ze lock IMPLEMENTUJE deklaraci z pyproject.toml.

**Proc ne porovnani s cerstvou resoluci.** Prvni verze teto kontroly porovnavala
lock s vystupem `uv pip compile` spusteneho v tu chvili. To je ale casove zavisle:
jakmile kterykoli balicek vyda novou verzi v ramci povolenych hranic, resoluce se
zmeni a kontrola zcervena — **bez jakekoli zmeny u nas**. Presne to se 17. 10.
stalo v CI u `requirements-dev.lock`. Kontrola, ktera cervena sama od sebe, uci
lidi ji ignorovat nebo lock pregenerovat naslepo.

Tahle verze proto overuje vlastnost, ktera o lock souboru skutecne ma platit, a je
**deterministicka a offline**:

1. kazda deklarovana zavislost je v locku,
2. jeji zamcena verze **splnuje** deklarovane hranice,
3. kazdy zapis v locku ma hash (bez nich `--require-hashes` neznamena nic).

Co tim ZAMERNE neoverujeme: ze je lock nejnovejsi mozny. To neni vlastnost locku,
to je rozhodnuti kdy aktualizovat.
"""
import sys
import tomllib
from pathlib import Path

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

ROOT = Path(__file__).resolve().parent.parent


def declared(extra: str | None = None) -> list[Requirement]:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = data.get("project", {})
    raw = list(project.get("dependencies", []))
    if extra:
        raw += list((project.get("optional-dependencies") or {}).get(extra, []))
    return [Requirement(item) for item in raw]


def locked(path: Path) -> dict[str, tuple[str, int]]:
    """{jmeno: (verze, pocet hashu)} z lock souboru."""
    entries: dict[str, tuple[str, int]] = {}
    current: str | None = None
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        if not line.startswith((" ", "\t")):
            spec = line.split("\\")[0].split(";")[0].strip()
            if "==" not in spec:
                current = None
                continue
            name, _, version = spec.partition("==")
            current = canonicalize_name(name.strip())
            entries[current] = (version.strip(), 0)
        elif current and "--hash=" in line:
            version, count = entries[current]
            entries[current] = (version, count + 1)
    return entries


def check(lock_name: str, extra: str | None) -> list[str]:
    path = ROOT / lock_name
    if not path.exists():
        return [f"{lock_name} chybi"]

    problems: list[str] = []
    entries = locked(path)
    if not entries:
        # Prazdny lock neni "zadny rozpor", je to chybejici mereni.
        return [f"{lock_name} neobsahuje zadne zamcene verze"]

    for requirement in declared(extra):
        name = canonicalize_name(requirement.name)
        if name not in entries:
            problems.append(f"{lock_name}: deklarovana zavislost '{requirement.name}' chybi")
            continue
        version, hashes = entries[name]
        try:
            parsed = Version(version)
        except InvalidVersion:
            problems.append(f"{lock_name}: '{requirement.name}' ma neplatnou verzi '{version}'")
            continue
        if requirement.specifier and not requirement.specifier.contains(parsed, prereleases=True):
            problems.append(
                f"{lock_name}: '{requirement.name}' je zamcen na {version}, "
                f"coz NESPLNUJE deklaraci '{requirement.specifier}'"
            )
        if hashes == 0:
            problems.append(f"{lock_name}: '{requirement.name}' nema hash")

    without_hash = [name for name, (_v, count) in entries.items() if count == 0]
    if without_hash:
        problems.append(
            f"{lock_name}: {len(without_hash)} zapisu bez hashe "
            f"(--require-hashes by neznamenalo nic): {', '.join(sorted(without_hash)[:5])}"
        )
    return problems


def main() -> int:
    all_problems: list[str] = []
    for lock_name, extra in (("requirements.lock", None), ("requirements-dev.lock", "dev")):
        problems = check(lock_name, extra)
        if problems:
            all_problems.extend(problems)
        else:
            print(f"[lock-check] OK: {lock_name} implementuje deklaraci z pyproject.toml")

    if all_problems:
        for problem in all_problems:
            print(f"[lock-check] CHYBA: {problem}", file=sys.stderr)
        print(
            "[lock-check] Regenerace: uv pip compile pyproject.toml [--extra dev] "
            "--generate-hashes --python-version 3.12 --universal -o <lock>",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
