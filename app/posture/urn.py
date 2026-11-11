"""URN pro posture assety — tvorba a validace podle schematu agentspm v0.1.

Vzor ze kontraktu:
    ^agentspm:(agent|model|tool|skill|datastore|identity|consumer|enforcement)
     :[a-z0-9][a-z0-9-]*:[A-Za-z0-9][A-Za-z0-9._@-]*$

Dve veci, ktere se tady resi a nikde jinde:

1. **Jmena z provozu do URN nepasuji.** Klient se jmenuje „Admin UI" (mezera),
   model `qwen2.5:1.5b` (dvojtecka, ktera je v URN oddelovac). Prevod musi byt
   deterministicky, protoze z URN je rekonciliacni klic: kdyby se tentyz asset
   jednou prevedl jinak, vznikne duplikat a graf lze.

2. **Agent se tu NETVORI.** ADR-0004: klient gateway je `Identity` + `Consumer`,
   nikdy `Agent`. Proto tenhle modul ani nema funkci, ktera by agentni URN
   z klienta odvodila — aby to nikdo "nedoplnil pozdeji".
"""
import re

#: Kinds, ktere gateway o sobe a svych klientech skutecne vi.
KIND_IDENTITY = "identity"
KIND_CONSUMER = "consumer"
KIND_MODEL = "model"
KIND_TOOL = "tool"
KIND_ENFORCEMENT = "enforcement"

URN_PATTERN = re.compile(
    r"^agentspm:(agent|model|tool|skill|datastore|identity|consumer|enforcement)"
    r":[a-z0-9][a-z0-9-]*:[A-Za-z0-9][A-Za-z0-9._@-]*$"
)

_NAMESPACE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_LOCAL_ALLOWED = re.compile(r"[^A-Za-z0-9._@-]")


def normalize_namespace(raw: str) -> str:
    """Namespace musi vyhovet `[a-z0-9][a-z0-9-]*`; jinak je URN neplatne."""
    candidate = re.sub(r"[^a-z0-9-]", "-", raw.strip().lower()).strip("-")
    if not candidate or not _NAMESPACE_PATTERN.match(candidate):
        return "gateway"
    return candidate


def slug(raw: str) -> str:
    """Deterministicky prevod jmena na lokalni cast URN.

    Nepovolene znaky -> `-`; prazdny vysledek -> `unknown`. Zadna nahodnost,
    zadny hash: stejny vstup da vzdy stejny vystup a je to citelne.
    """
    candidate = _LOCAL_ALLOWED.sub("-", raw.strip())
    candidate = re.sub(r"-{2,}", "-", candidate).strip("-._@")
    if not candidate or not re.match(r"^[A-Za-z0-9]", candidate):
        candidate = f"x-{candidate}" if candidate else "unknown"
    return candidate


def build(kind: str, namespace: str, local: str) -> str:
    """Postavi URN a OVERI ho proti vzoru ze schematu.

    Validuje se zamerne tady, ne u spotrebitele: neplatne URN je vada produkce
    feedu, ne vada sberace, a mlcky poslat ho dal by znamenalo, ze davka spadne
    az na druhe strane.
    """
    urn = f"agentspm:{kind}:{normalize_namespace(namespace)}:{slug(local)}"
    if not URN_PATTERN.match(urn):  # pragma: no cover — obrana proti sobe
        raise ValueError(f"vznikle URN neodpovida schematu: {urn!r}")
    return urn
