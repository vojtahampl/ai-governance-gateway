"""Deklarovane URN agenta: parsovani, attestace a cesta do posture udalosti.

Pravidlo z ADR-0004, ktere tyhle testy drzi: URN **deklaruje volajici** a gateway
ho NIKDY neodvozuje z `client_id` ani z `use_case`. Tri stavy musi zustat
rozlisitelne — chybejici hlavicka (`null`, legitimni), neplatna hlavicka (chyba
volajiciho) a platna deklarace (zaznamena se, attestovana je jen kdyz je dvojice
klient x agent registrovana).
"""
import pytest

from app.posture.agent_identity import (
    MAX_URN_LENGTH,
    InvalidAgentUrnError,
    parse_agent_urn,
)
from app.posture.events import project_event


class _Record:
    def __init__(self, request_id="r-1"):
        from datetime import datetime, timezone

        self.request_id = request_id
        self.timestamp = datetime(2026, 10, 27, 12, tzinfo=timezone.utc)
        self.status = "success"
        self.http_status = 200
        self.model_requested = "gpt-4o"
        self.mcp_tool_name = None
        self.mcp_server_id = None


# --- parsovani hlavicky -----------------------------------------------------


def test_chybejici_hlavicka_je_none_a_neni_to_chyba():
    """Kontrakt `agent_id: null` vyslovne povoluje — spotrebitel to cte jako signal."""
    assert parse_agent_urn(None) is None


def test_prazdna_hlavicka_je_jako_by_nebyla():
    assert parse_agent_urn("") is None
    assert parse_agent_urn("   ") is None


def test_platne_urn_projde_a_zbavi_se_mezer():
    assert (
        parse_agent_urn("  agentspm:agent:gateway:claims-triage  ")
        == "agentspm:agent:gateway:claims-triage"
    )


@pytest.mark.parametrize(
    "spatne",
    [
        "claims-triage",                              # bez schematu
        "agentspm:model:gateway:gpt-4o",              # jiny kind, ne jine URN
        "agentspm:agent:Gateway:claims",              # velke pismeno v namespace
        "agentspm:agent::claims",                     # prazdny namespace
        "agentspm:agent:gateway:",                    # prazdne jmeno
        "agentspm:agent:gateway:claims triage",       # mezera
        "agentspm:agent:gateway:claims;drop",         # strednik
    ],
)
def test_neplatne_urn_je_chyba_volajiciho(spatne):
    """Tiche zahozeni by znamenalo, ze volajici mysli, ze je oznaceny, a neni."""
    with pytest.raises(InvalidAgentUrnError):
        parse_agent_urn(spatne)


def test_prilis_dlouhe_urn_je_odmitnuto():
    with pytest.raises(InvalidAgentUrnError):
        parse_agent_urn("agentspm:agent:gateway:" + "a" * MAX_URN_LENGTH)


# --- cesta do posture udalosti ----------------------------------------------


def test_udalost_nese_deklarovane_urn():
    event = project_event(
        _Record(), namespace="gateway", agent_id="agentspm:agent:gateway:claims-triage"
    )
    assert event["agent_id"] == "agentspm:agent:gateway:claims-triage"


def test_bez_deklarace_zustava_agent_id_null():
    assert project_event(_Record(), namespace="gateway")["agent_id"] is None


def test_agent_id_se_neodvozuje_z_niceho_jineho():
    """Kdyby se odvozovalo z klienta nebo use_case, tohle by nebylo None."""
    record = _Record()
    record.client_id = "11111111-1111-1111-1111-111111111111"
    record.use_case = "claims-triage"
    assert project_event(record, namespace="gateway")["agent_id"] is None


def test_deklarace_meni_hash_udalosti():
    """Deklaraci kryje posture retezec: zmena URN musi zmenit `record_hash`.

    Tohle je ta vlastnost, kvuli ktere deklarace nemusi byt v auditnim kanonikalu:
    kdo radek pozdeji prepise, rozejde tim retezec a spotrebitel davku odmitne.
    """
    from app.posture.canonical import EVENT_CHAIN_GENESIS, compute_record_hash

    bez = project_event(_Record(), namespace="gateway")
    s_deklaraci = project_event(
        _Record(), namespace="gateway", agent_id="agentspm:agent:gateway:claims-triage"
    )
    assert compute_record_hash(EVENT_CHAIN_GENESIS, bez) != compute_record_hash(
        EVENT_CHAIN_GENESIS, s_deklaraci
    )
