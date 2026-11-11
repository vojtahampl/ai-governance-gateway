"""Hlidka navazani rout na handlery.

Proc existuje: `tests/test_chat_pipeline.py` vola `chat_completions()` PRIMO
jako funkci s podstrcenymi hranicemi — HTTP routovani tim vubec neprojde. Kdyz
se pri upravach odlepil dekorator `@router.post("/chat/completions")` od
`chat_completions` a prilepil se k nasledujici pomocne funkci
`_scan_stream_dlp`, cela sada zustala zelena, `/health` hlasil `ok` a hlavni
endpoint pritom vracel 422 s pozadavkem na query parametry `content`,
`provider_type` a `db`. Zadna autentizace, zadne DLP, zadny audit — skutecna
pipeline se nespustila vubec.

Testy nepotrebuji ani aplikaci nastartovat: ctou `router` z modulu.
"""
from app.api.v1.chat import chat_completions, router


def _api_routes():
    return [r for r in router.routes if hasattr(r, "endpoint") and hasattr(r, "path")]


def test_chat_completions_je_navazany_na_svuj_handler():
    routy = [r for r in _api_routes() if r.path == "/chat/completions"]
    assert routy, "routa /chat/completions neni zaregistrovana vubec"
    for r in routy:
        assert r.endpoint is chat_completions, (
            f"/chat/completions vede na {r.endpoint.__name__}, ne na chat_completions"
        )


def test_chat_completions_prijima_post():
    routy = [r for r in _api_routes() if r.path == "/chat/completions"]
    metody = set()
    for r in routy:
        metody |= set(getattr(r, "methods", []) or [])
    assert "POST" in metody


def test_zadna_routa_nevede_na_privatni_funkci():
    """Generalizace te vady: pomocna funkce zacinajici podtrzitkem neni endpoint.

    Dekorator se odlepi vzdy na nasledujici `def`, takze tahle podminka chyti
    i jiny vyskyt teze chyby, ne jen ten konkretni.
    """
    for r in _api_routes():
        jmeno = r.endpoint.__name__
        assert not jmeno.startswith("_"), f"routa {r.path} vede na privatni funkci {jmeno}()"


def test_kazda_routa_ma_jiny_handler():
    """Dva zapisy na tentyz handler jsou podezreni na zbyly nebo zduplikovany dekorator."""
    podle_handleru: dict[str, list[str]] = {}
    for r in _api_routes():
        podle_handleru.setdefault(r.endpoint.__name__, []).append(r.path)
    kolize = {h: p for h, p in podle_handleru.items() if len(p) > 1}
    assert not kolize, f"jeden handler obsluhuje vic cest: {kolize}"
