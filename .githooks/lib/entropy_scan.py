"""Hleda ve stagi retezce s vysokou entropii — tedy kandidaty na tajemstvi.

**Proc vedle vzoru.** Kontrola podle vzoru (`api_key = "..."`) najde jen to, co
nekdo pojmenoval. Nahodny 32bajtovy token prilepeny do shellskriptu nebo do
souboru bez pripony projde. Vzory take nelze rozsirit na vsechny soubory, protoze
sam hook obsahuje jejich DEFINICE a testy obsahuji vzorove klice z dokumentace —
sken "vseho" pak hlasi falesne nalezy na vlastnim repu.

**Proc jen VAROVANI a nikdy blokace.** Entropie je heuristika: hashe, base64
obrazky, vygenerovane identifikatory a testovaci fixtury maji entropii taky.
Kontrola, ktera blokuje na heuristice, si vynuti `SKIP_VULN_SCAN=1` — a bypass
pak plati na VSECHNO, vcetne pravdivych nalezu. Varovani s konkretnim
`soubor:radek` dela presne to, co ma: ukazuje, kam se podivat.

Cte seznam souboru na stdin (jeden na radek), obsah bere ze stage (`git show`).
"""
import math
import re
import subprocess
import sys

#: Minimalni delka kandidata. Kratsi retezce maji entropii nespolehlivou.
MIN_LENGTH = 24
#: Shannonova entropie na znak. 4.0 je nad beznym textem i nad hex retezci.
MIN_ENTROPY = 4.0

_CANDIDATE = re.compile(r"[A-Za-z0-9+/=_\-]{%d,}" % MIN_LENGTH)
_HEX_ONLY = re.compile(r"^[0-9a-fA-F]+$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)

#: Soubory, kde jsou vysoke entropie ocekavane a nezajimave.
_SKIP_FILES = re.compile(r"(\.lock$|\.min\.(js|css)$|\.(png|jpe?g|gif|ico|pdf|woff2?)$)")
#: Radky, kde jsou vysoke entropie ocekavane.
_SKIP_LINES = ("--hash=", "sha256:", "sha512:", "integrity=", "-----BEGIN")

#: Vyslovny marker na radku. Pouziva se pro TESTOVACI vektory teto heuristiky
#: a pro vzorove klice z dokumentace — bez nej skener nasel svoje vlastni fixtury
#: a sumici varovani se zacne ignorovat. Marker je ZAMERNE vyslovny: nejde
#: o automatickou vyjimku pro cele soubory nebo adresare.
ALLOW_MARKER = "entropy-ok"


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def is_interesting(token: str) -> bool:
    """Je to kandidat na tajemstvi, nebo ocekavany vysokoentropicky retezec?"""
    if len(token) < MIN_LENGTH:
        return False
    if _UUID.match(token):
        return False
    if _HEX_ONLY.match(token):
        # Hashe a git sha jsou hex. Tajemstvi obvykle neni cisty hex.
        return False
    if token.count("-") > 4 or token.count("_") > 6:
        # Slug nebo jmeno promenne s podtrzitky, ne token.
        return False

    # Cesta: obsahuje `/` a zadne velke pismeno. `workspace/audit/2026-10-17-b4`
    # ma entropii 4.44 a tri tridy znaku, takze by prosla — ale base64 nebo
    # nahodny klic s lomitkem ma skoro vzdy i velka pismena.
    if "/" in token and not any(c.isupper() for c in token):
        return False

    # Pocet tridy znaku. Cesta jako `githooks/lib/entropy_scan` ma entropii 4.05,
    # tedy nad prahem — ale jen DVE tridy (mala pismena a oddelovac). Nahodny klic
    # ma skoro vzdy aspon tri. Zmereno na vlastnim hooku, kde to byl falesny nalez.
    classes = sum((
        any(c.islower() for c in token),
        any(c.isupper() for c in token),
        any(c.isdigit() for c in token),
        any(not c.isalnum() for c in token),
    ))
    value = entropy(token)
    if classes >= 3:
        return value >= MIN_ENTROPY
    # Dve tridy jen pri vyrazne vyssi entropii, aby se neztratily napr. tokeny
    # tvorene jen velkymi pismeny a cislicemi.
    return classes >= 2 and value >= MIN_ENTROPY + 0.5


def staged_content(path: str) -> str:
    try:
        result = subprocess.run(
            ["git", "show", f":{path}"], capture_output=True, text=True, timeout=10
        )
        return result.stdout if result.returncode == 0 else ""
    except Exception:
        return ""


def scan(paths: list[str]) -> list[tuple[str, int, str]]:
    findings: list[tuple[str, int, str]] = []
    for path in paths:
        if not path or _SKIP_FILES.search(path):
            continue
        content = staged_content(path)
        if not content or "\0" in content[:4096]:
            continue
        for number, line in enumerate(content.splitlines(), start=1):
            if any(marker in line for marker in _SKIP_LINES):
                continue
            if ALLOW_MARKER in line:
                continue
            for token in _CANDIDATE.findall(line):
                if is_interesting(token):
                    # Vypisuje se jen ZACATEK tokenu: upozorneni nema tajemstvi
                    # zopakovat do logu nebo do CI vystupu.
                    findings.append((path, number, token[:8] + "..."))
                    break
    return findings


def main() -> int:
    paths = [line.strip() for line in sys.stdin if line.strip()]
    findings = scan(paths)
    if not findings:
        print("PASS zadny kandidat s vysokou entropii")
        return 0
    print(f"WARN {len(findings)} kandidatu s vysokou entropii")
    for path, number, preview in findings[:15]:
        print(f"  {path}:{number} ({preview})")
    # Vzdy 0: tohle je heuristika a nema blokovat. Viz docstring.
    return 0


if __name__ == "__main__":
    sys.exit(main())
