"""Mitigace M13 -> hrozba T18: fail-closed guard telemetricke cesty.

Hrozba T18: telemetricka cesta je publikovana mimo identitni proxi a jeji tokenova
kontrola byla VOLITELNA -- pri nenakonfigurovanem tokenu se autentizace nezapnula vubec
(defekt `app/observability/metrics.py:92` na baseline: `if metrics_token:`).
Mitigace M13: guard odmita i pri chybejicim, prazdnem a bilymi znaky tvorenem tokenu,
porovnava bajty a zije v samostatne importovatelnem modulu.

Testuje se SKUTECNA kontrola (guard a jeho obalka), ne jeji napodobenina. Jediny stub
v sade je zdroj telemetrie (`render`); posuzovanou kontrolou je guard, ne renderer.

14 testovacich pripadu = 13 zakazanych + 1 legitimni. Katalog sedmi aserci:
  A1 status · A2 telo odpovedi · A3 vnitrni kod duvodu / identita markeru ALLOW ·
  A4 pocet volani zdroje telemetrie · A5 polarita verdiktu (default-deny) ·
  A6 pouze TC-01: nerozpoznany verdikt guardu musi obalka brat jako odmitnuti ·
  A7 hodnota tokenu se neobjevi v tele odpovedi.
A1-A5 a A7 nese kazdy ze 14 pripadu, A6 navic TC-01.

Vsechny hodnoty jsou synteticke. Test neotevira sit, necte konfiguraci, nepotrebuje
zadne klice a neinstanciuje aplikaci. Prostredi: stdlib, synchronni.

Spusteni:
  python3 -m unittest -v tests.test_metrics_auth     (tato sada v repu)
  python3 -m unittest -v test_metrics_guard          (tataz sada ve vyrezu balicku)
"""

import unittest
from unittest.mock import patch

from app.observability import metrics_auth as guard

TOKEN = "SYNTHETIC-metrics-token-0123456789ab"
TOKEN_SAME_LENGTH = "SYNTHETIC-metrics-token-ffffffffffff"
TOKEN_PREFIX = "SYNTHETIC-metrics-token-01234567"
TOKEN_WITH_SUFFIX = "SYNTHETIC-metrics-token-0123456789ab-extra"
TOKEN_NON_ASCII = "SYNTHETIC-metrics-token-ěščřž0123456"
BASIC_HEADER = "Basic U1lOVEhFVElDOlNZTlRIRVRJQw=="
TELEMETRY = (
    "# HELP http_requests_total Total HTTP requests\n"
    '# TYPE http_requests_total counter\n'
    'http_requests_total{method="GET",path_template="/health",status="200"} 1.0\n'
)


class RenderSpy:
    """Jediny stub v sade: zdroj telemetrie. Pocita volani.

    Sveza instance na kazdy pripad -- jedna sdilena instance s kumulativnim pocitadlem by
    udelala z vysledku funkci abecedniho poradi metod v unittest.
    """

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self) -> str:
        self.calls += 1
        return TELEMETRY


class MetricsGuardTest(unittest.TestCase):
    """14 pripadu nad skutecnym guardem (M13 -> T18)."""

    def _assert_denied(self, *, token, header, reason):
        """A1-A5 + A7 pro zakazany pripad."""
        spy = RenderSpy()
        verdict = guard.metrics_auth_denial(header, token)
        status, body = guard.metrics_response(header, token, render=spy)

        self.assertEqual(status, 401, "A1: odmitnuti musi byt 401")
        self.assertEqual(body, "Unauthorized", "A2: telo je presne Unauthorized")
        self.assertEqual(verdict, reason, "A3: ocekavany vnitrni kod duvodu")
        self.assertEqual(spy.calls, 0, "A4: zdroj telemetrie se nesmi zavolat")
        self.assertIsInstance(verdict, str, "A5: odmitnuti je neprazdny str")
        self.assertNotEqual(verdict, "", "A5: odmitnuti neni prazdny str")
        self.assertIsNot(verdict, guard.ALLOW, "A5: odmitnuti neni marker ALLOW")
        self.assertNotIn(TOKEN, body, "A7: hodnota tokenu neni v tele")

    def _assert_allowed(self, *, token, header):
        """A1-A5 + A7 pro legitimni pripad."""
        spy = RenderSpy()
        verdict = guard.metrics_auth_denial(header, token)
        status, body = guard.metrics_response(header, token, render=spy)

        self.assertEqual(status, 200, "A1: legitimni pripad musi projit")
        self.assertIn("http_requests_total", body, "A2: telo nese telemetrii")
        self.assertIs(verdict, guard.ALLOW, "A3: povoleni je marker ALLOW")
        self.assertEqual(spy.calls, 1, "A4: zdroj telemetrie zavolan presne 1x")
        self.assertIsNot(verdict, None, "A5: povoleni nikdy neni None")
        self.assertNotIsInstance(verdict, str, "A5: povoleni neni kod duvodu")
        self.assertNotIn(TOKEN, body, "A7: hodnota tokenu neni v tele")

    def _assert_wrapper_defaults_to_deny(self, *, token, header):
        """A6: nerozpoznany / chybejici verdikt guardu = odmitnuti, ne pruchod.

        Netestuje guard, ale POLARITU OBALKY: implicitni `return` v Pythonu vraci None,
        takze kdyby None znamenalo "povoleno", zapomenuta navratova hodnota na jakekoli
        ceste by telemetrii vydala. Jedine misto v sade, kde je guard nahrazen stubem.
        """
        spy = RenderSpy()
        with patch.object(guard, "metrics_auth_denial", return_value=None):
            status, body = guard.metrics_response(header, token, render=spy)

        self.assertEqual(status, 401, "A6: None verdikt musi vest na 401")
        self.assertEqual(body, "Unauthorized", "A6: telo je presne Unauthorized")
        self.assertEqual(spy.calls, 0, "A6: zdroj telemetrie se nesmi zavolat")

    # --- K1: nenastaveny token -> odmitnuto -------------------------------------------

    def test_tc01_no_token_configured_and_header_missing_is_denied(self):
        """TC-01 (K1, K5): token neni nakonfigurovan, hlavicka chybi. Nese navic A6."""
        self._assert_denied(token=None, header=None, reason=guard.TOKEN_NOT_CONFIGURED)
        self._assert_wrapper_defaults_to_deny(token=None, header=None)

    def test_tc02_no_token_configured_and_valid_looking_bearer_is_denied(self):
        """TC-02 (K1, K5): token neni nakonfigurovan, hlavicka vypada platne.

        Primy protiklad chovani baseline: tam tento pripad vracel 200 s telem telemetrie.
        """
        self._assert_denied(
            token=None,
            header="Bearer " + TOKEN,
            reason=guard.TOKEN_NOT_CONFIGURED,
        )

    def test_tc03_empty_token_is_denied(self):
        """TC-03 (K1, K5): prazdny token je falsy stejne jako None -- fail-closed bez dveri."""
        self._assert_denied(
            token="",
            header="Bearer " + TOKEN,
            reason=guard.TOKEN_NOT_CONFIGURED,
        )

    def test_tc04_whitespace_only_token_is_denied(self):
        """TC-04 (K1, K5): token z bilych znaku. Na baseline je truthy, takze tenhle pripad
        rozlisi jen aserce kodu duvodu (A3), ne status ani telo."""
        self._assert_denied(
            token="   ",
            header="Bearer " + TOKEN,
            reason=guard.TOKEN_NOT_CONFIGURED,
        )

    # --- K3: chybejici Bearer prefix -> odmitnuto ---------------------------------------

    def test_tc05_token_set_and_header_missing_is_denied(self):
        """TC-05 (K3, K5): hlavicka chybi -- zabiji mutaci "chybejici hlavicka = povolit"."""
        self._assert_denied(token=TOKEN, header=None, reason=guard.MISSING_BEARER)

    def test_tc06_basic_scheme_is_denied(self):
        """TC-06 (K3, K5): jine schema -- zabiji "jakekoli schema projde"."""
        self._assert_denied(token=TOKEN, header=BASIC_HEADER, reason=guard.MISSING_BEARER)

    def test_tc07_lowercase_bearer_scheme_is_denied(self):
        """TC-07 (K3, K5): tyz token jako TC-14, jen schema malymi pismeny -- povinna
        dvojice protilehlych pripadu; zabiji case-insensitivni kontrolu schematu."""
        self._assert_denied(
            token=TOKEN,
            header="bearer " + TOKEN,
            reason=guard.MISSING_BEARER,
        )

    def test_tc08_token_without_scheme_is_denied(self):
        """TC-08 (K3, K5): samotny token bez schematu -- zabiji substring match."""
        self._assert_denied(token=TOKEN, header=TOKEN, reason=guard.MISSING_BEARER)

    # --- K2: spatny token -> odmitnuto --------------------------------------------------

    def test_tc09_same_length_token_is_denied(self):
        """TC-09 (K2, K5): shodna delka i prefix, jiny obsah -- zabiji porovnani delky."""
        self._assert_denied(
            token=TOKEN,
            header="Bearer " + TOKEN_SAME_LENGTH,
            reason=guard.TOKEN_MISMATCH,
        )

    def test_tc10_prefix_of_token_is_denied(self):
        """TC-10 (K2, K5): prefix spravneho tokenu -- zabiji startswith/prefixove porovnani."""
        self._assert_denied(
            token=TOKEN,
            header="Bearer " + TOKEN_PREFIX,
            reason=guard.TOKEN_MISMATCH,
        )

    def test_tc11_token_with_suffix_is_denied(self):
        """TC-11 (K2, K5): spravny token s priponou -- zabiji "telo obsahuje token"."""
        self._assert_denied(
            token=TOKEN,
            header="Bearer " + TOKEN_WITH_SUFFIX,
            reason=guard.TOKEN_MISMATCH,
        )

    def test_tc12_non_ascii_bearer_value_is_denied(self):
        """TC-12 (K2, K5): non-ASCII hodnota. Porovnani nad `str` tu vyhodi TypeError
        a neautentizovany pozadavek skonci na 500; porovnani nad bajty vraci 401."""
        self._assert_denied(
            token=TOKEN,
            header="Bearer " + TOKEN_NON_ASCII,
            reason=guard.TOKEN_MISMATCH,
        )

    def test_tc13_empty_bearer_value_is_denied(self):
        """TC-13 (K2, K5): "Bearer " s prazdnou hodnotou -- zabiji mutaci
        "prazdna predlozena hodnota = povolit", tedy klasickou formu fail-open."""
        self._assert_denied(token=TOKEN, header="Bearer ", reason=guard.TOKEN_MISMATCH)

    # --- K4: spravny token -> vydano ----------------------------------------------------

    def test_tc14_correct_token_is_allowed(self):
        """TC-14 (K4): spravny token -- guard neni "deny all" a spy zije.

        Bez tohoto pripadu by slo A4 v TC-01..TC-13 splnit mrtvym stubem.
        """
        self._assert_allowed(token=TOKEN, header="Bearer " + TOKEN)


if __name__ == "__main__":
    unittest.main(verbosity=2)
