"""Rozhodne, jestli vysledek banditu blokuje push.

Severita se tu bere z pole `issue_severity` ve strukturovanem vystupu, nikoli
z grepu nad textem. Prazdny nebo neparsovatelny vystup je ERROR, ne pruchod —
driv se `|| echo 0` prevedlo na nulu a chybejici mereni vypadalo jako cisty vysledek.

Cte JSON na stdin. Exit: 0 = pruchod, 1 = blokovat, 2 = kontrolu nelze provest.
"""
import json
import sys

BLOCKING = {"HIGH"}


def main() -> int:
    raw = sys.stdin.read().strip()
    if not raw:
        print("ERROR bandit nevratil zadny vystup")
        return 2
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"ERROR bandit nevratil platny JSON: {exc}")
        return 2
    if "results" not in data:
        print("ERROR bandit vystup neobsahuje results")
        return 2

    results = data["results"]
    by_severity: dict[str, list[dict]] = {}
    for item in results:
        by_severity.setdefault(item.get("issue_severity", "UNDEFINED"), []).append(item)

    high = [i for sev, items in by_severity.items() if sev in BLOCKING for i in items]
    medium = by_severity.get("MEDIUM", [])

    if high:
        print(f"BLOCK {len(high)} nalezu severity HIGH ({len(medium)} MEDIUM)")
        for item in high[:10]:
            print(f"  {item.get('filename')}:{item.get('line_number')} "
                  f"{item.get('test_id')} {item.get('issue_text')}")
        return 1

    if medium:
        print(f"WARN {len(medium)} nalezu severity MEDIUM")
        for item in medium[:5]:
            print(f"  {item.get('filename')}:{item.get('line_number')} {item.get('test_id')}")
        return 0

    print(f"PASS zadny nalez severity HIGH ani MEDIUM ({len(results)} celkem)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
