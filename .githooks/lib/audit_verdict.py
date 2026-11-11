"""Rozhodne, jestli vysledek pip-auditu blokuje push.

Severita se ZAMERNE nebere z popisu CVE. pip-audit v JSONu zadne pole se severitou
nevraci, takze puvodni `grep -ic critical` nad `--desc` vystupem pocital vyskyty
slova "critical" v prose popisu — kontrola tedy meritko severity jen predstirala.

Pravidlo je proto jine a dolozitelne:
  * zranitelnost, na kterou EXISTUJE oprava  -> BLOCK (je co udelat)
  * zranitelnost BEZ dostupne opravy         -> WARN a zapis do reportu
  * prazdny nebo neparsovatelny vystup       -> ERROR, tedy selhani, ne pruchod

Cte JSON na stdin. Exit: 0 = pruchod, 1 = blokovat, 2 = kontrolu nelze provest.
"""
import json
import sys


def main() -> int:
    raw = sys.stdin.read().strip()
    if not raw:
        print("ERROR audit nevratil zadny vystup")
        return 2
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"ERROR audit nevratil platny JSON: {exc}")
        return 2

    deps = data.get("dependencies")
    if not deps:
        # Prazdny seznam znamena, ze se neauditovalo nic. Drive to vypadalo jako
        # "zadne CVE" — tedy jako uspech.
        print("ERROR audit neprojel zadny balicek")
        return 2

    fixable: list[str] = []
    unfixable: list[str] = []
    for dep in deps:
        for vuln in dep.get("vulns", []):
            label = f"{dep.get('name')}=={dep.get('version')} {vuln.get('id')}"
            fixes = vuln.get("fix_versions") or []
            if fixes:
                fixable.append(f"{label} -> oprava v {', '.join(fixes)}")
            else:
                unfixable.append(label)

    if fixable:
        print(
            f"BLOCK {len(fixable)} zranitelnosti s dostupnou opravou"
            f" ({len(unfixable)} bez opravy, {len(deps)} balicku auditovano)"
        )
        for item in fixable[:10]:
            print(f"  {item}")
        for item in unfixable[:5]:
            print(f"  (bez opravy) {item}")
        return 1

    if unfixable:
        print(
            f"WARN {len(unfixable)} zranitelnosti bez dostupne opravy"
            f" ({len(deps)} balicku auditovano)"
        )
        for item in unfixable[:10]:
            print(f"  {item}")
        return 0

    print(f"PASS {len(deps)} balicku, zadna znama zranitelnost")
    return 0


if __name__ == "__main__":
    sys.exit(main())
