"""Vypise nainstalovane distribuce ve formatu `jmeno==verze`.

Nahrazuje `pip freeze`: runtime image pip zamerne neobsahuje, protoze balicky
za behu neinstaluje a pip s sebou vendoruje vlastni kopie knihoven
(`pip/_vendor/urllib3`, `pip/_vendor/msgpack`), ktere nesly znama CVE.

Pouziva jen standardni knihovnu, takze funguje i v minimalnim imagi.
"""
import importlib.metadata as metadata
import sys


def main() -> int:
    seen: dict[str, str] = {}
    for dist in metadata.distributions():
        name = dist.metadata["Name"]
        if not name:
            continue
        # Jedna distribuce se muze objevit vickrat (napr. ruzne cesty); drzi se
        # prvni nalez, aby byl vystup stabilni.
        seen.setdefault(name, dist.version)
    for name in sorted(seen):
        print(f"{name}=={seen[name]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
