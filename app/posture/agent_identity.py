"""Deklarovane URN agenta z hlavicky `X-Agent-Id` (ADR-0004).

Pravidlo, ktere tenhle modul vynucuje: **URN agenta deklaruje volajici a gateway
ho NIKDY neodvozuje** z `client_id` ani z `use_case`. Odvozeni by bylo tvrzeni
vydavane za mereni — presne ta trida vady, kterou ma posture hledat.

Tri stavy, ktere musi zustat rozlisitelne:

* **hlavicka chybi** -> `agent_id` je `null`. Kontrakt to povoluje a spotrebitel
  to cte jako neverejne routovani (EGRESS-001). NENI to chyba.
* **hlavicka je a URN je neplatne** -> pozadavek se ODMITNE (400). Hlavicka je
  nepovinna; kdo ji posle, posila ji spravne. Tise ji zahodit by znamenalo, ze
  volajici si mysli, ze je jeho provoz oznaceny, a pritom neni.
* **hlavicka je a URN je platne** -> zaznamena se jako deklarace. `attested` je
  jen tehdy, kdyz tu dvojici `client_id x agent_urn` gateway sama registruje;
  jinak `declared` — zaznamenane, neduveryhodne.
"""
import logging
import re
import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

logger = logging.getLogger(__name__)

HEADER_NAME = "X-Agent-Id"

#: Vzor pro URN agenta ze schematu agentspm v0.1. Zamerne jen `agent`: jiny kind
#: v teto hlavicce neni "jine URN", je to zamena pojmu.
AGENT_URN_PATTERN = re.compile(
    r"^agentspm:agent:[a-z0-9][a-z0-9-]*:[A-Za-z0-9][A-Za-z0-9._@-]*$"
)

#: Strop delky, aby se hlavickou nedal nafouknout radek v DB.
MAX_URN_LENGTH = 255


class InvalidAgentUrnError(ValueError):
    """Hlavicka je, ale URN neodpovida schematu."""


def parse_agent_urn(raw: str | None) -> str | None:
    """Vrati platne URN, `None` kdyz hlavicka chybi, nebo vyhodi vyjimku."""
    if raw is None:
        return None
    candidate = raw.strip()
    if not candidate:
        # Prazdna hlavicka = jako by nebyla. Odmitat ji by trestalo klienta za
        # prazdnou promennou v konfiguraci, aniz by to cokoli chranilo.
        return None
    if len(candidate) > MAX_URN_LENGTH:
        raise InvalidAgentUrnError(
            f"{HEADER_NAME} is longer than {MAX_URN_LENGTH} characters"
        )
    if not AGENT_URN_PATTERN.match(candidate):
        raise InvalidAgentUrnError(
            f"{HEADER_NAME} must match the agentspm agent URN pattern "
            "(agentspm:agent:<namespace>:<name>)"
        )
    return candidate


async def is_registered(db: AsyncSession, *, client_id, agent_urn: str) -> bool:
    """Registruje gateway tuhle dvojici klient x agent?

    Bez registrace zustava deklarace `declared`. Registrace je many-to-many
    zamerne (ADR-0004, bod 4): jedna aplikace muze hostit vic agentu a jeden
    agent muze mit vic klicu.
    """
    if client_id is None:
        return False
    row = (await db.execute(
        text(
            "select 1 from agent_registrations "
            "where client_id = :cid and agent_urn = :urn limit 1"
        ),
        {"cid": str(client_id), "urn": agent_urn},
    )).first()
    return row is not None


async def record_declaration(
    db: AsyncSession, *, request_id: str, client_id, agent_urn: str, attested: bool
) -> None:
    """Zapise deklaraci. Nikdy nerozbije pozadavek kvuli vlastnimu selhani...

    ...ale selhani zaloguje jako CRITICAL: deklarace, ktera se nezapsala, znamena
    posture udalost s `agent_id: null`, tedy tvrzeni "nikdo se nepriznal" o
    pozadavku, kde se nekdo priznal.
    """
    try:
        await db.execute(
            text(
                "insert into agent_declarations "
                "(id, request_id, client_id, agent_urn, attested) "
                "values (:id, :rid, :cid, :urn, :att) "
                "on conflict (request_id) do nothing"
            ),
            {
                "id": str(uuid.uuid4()),
                "rid": request_id,
                "cid": str(client_id) if client_id else None,
                "urn": agent_urn,
                "att": attested,
            },
        )
    except Exception:
        logger.critical(
            "DEKLARACE AGENTA SE NEZAPSALA — posture udalost bude tvrdit agent_id: null "
            "u pozadavku %s, kde volajici deklaroval %s",
            request_id, agent_urn, exc_info=True,
        )
