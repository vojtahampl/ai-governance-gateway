"""Kontrakt adapteru proti SKUTECNE instalovanym SDK, ne proti mockum.

Proc samostatny soubor: zbytek sady nahrazuje `messages.create` a
`chat.completions.create` mockem, ktery prijima libovolne kwargs. Kdyz
poskytovatel v nove hlavni verzi parametr zrusi, mock to pohlti a sada zustane
zelena, zatimco provoz vraci 500. Presne to se stalo s `anthropic` 1.x, ktere
zrusilo `temperature`: nasli jsme to teprve smoke testem po nasazeni.

Tyhle testy proto nesmi nic mockovat — ctou podpis nainstalovane knihovny.
Sit neoteviraji a zadny klic nepotrebuji.
"""
import inspect

from anthropic.resources.messages import AsyncMessages
from openai.resources.chat.completions import AsyncCompletions

from app.adapters.anthropic_adapter import _drop_unsupported


def _allowed(fn) -> set[str]:
    return set(inspect.signature(fn).parameters)


def test_co_adapter_posila_do_anthropic_knihovna_prijima():
    """Vsechny parametry, ktere adapter sklada, musi v instalovanem SDK existovat.

    Bez `temperature`, ktere resi test nize — tohle hlida zbytek.
    """
    kwargs = {
        "model": "claude-haiku-4-5-20251001",
        "messages": [{"role": "user", "content": "x"}],
        "max_tokens": 8,
        "system": "y",
    }
    allowed = _allowed(AsyncMessages.create)
    chybi = sorted(k for k in kwargs if k not in allowed)
    assert not chybi, f"anthropic SDK uz neprijima: {chybi}"


def test_zahozeny_parametr_je_vzdy_vykazany():
    """Nosny invariant: co se zahodi, to se vykaze; co se posle, to knihovna prijme.

    Test je zamerne nezavisly na tom, jestli `temperature` v SDK je nebo neni —
    plati v obou svetech. Kdyz ho Anthropic vrati, filtr ho prestane zahazovat
    a tenhle test projde dal.
    """
    kwargs = {
        "model": "claude-haiku-4-5-20251001",
        "messages": [{"role": "user", "content": "x"}],
        "max_tokens": 8,
        "temperature": 0.0,
    }
    poslane, zahozene = _drop_unsupported(dict(kwargs), AsyncMessages.create)

    allowed = _allowed(AsyncMessages.create)
    assert all(k in allowed for k in poslane), "adapter by poslal parametr, ktery SDK neprijima"
    assert set(zahozene) == {k for k in kwargs if k not in allowed}
    assert "model" in poslane and "messages" in poslane and "max_tokens" in poslane

    # A to podstatne: pozadovany parametr bud odesel, nebo je vykazany jako zahozeny.
    for k in kwargs:
        assert k in poslane or k in zahozene


def test_filtr_nesmi_sahnout_na_podporovane_parametry():
    kwargs = {
        "model": "m",
        "messages": [{"role": "user", "content": "x"}],
        "max_tokens": 1,
        "system": "s",
    }
    poslane, zahozene = _drop_unsupported(dict(kwargs), AsyncMessages.create)
    assert poslane == kwargs
    assert zahozene == ()


def test_mock_bez_citelneho_podpisu_chovani_nemeni():
    """Kdyz podpis precist nejde (mock v ostatnich testech), nefiltruje se nic."""
    kwargs = {"cokoli": 1}
    poslane, zahozene = _drop_unsupported(dict(kwargs), object())
    assert poslane == kwargs
    assert zahozene == ()


def test_openai_knihovna_stale_prijima_temperature():
    """Hlidka pro druhou stranu: kdyz `temperature` zrusi i OpenAI, chceme to
    vedet z CI, ne z provozu. Adapter ho tam posila bez filtru."""
    assert "temperature" in _allowed(AsyncCompletions.create)
