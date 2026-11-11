"""Fail-closed chovani kontrol: T3 (konfigurace), T7 (sifrovani), G3 (health poller).

Spolecny jmenovatel vsech tri: puvodni kod pri CHYBE pokracoval tise a slabsi
variantou — prazdna konfigurace, plaintext misto sifry, `unreachable` po jednom
neuspesnem pokusu. Zadna z tech situaci se nikde neprojevila jako chyba, takze
vykaznictvi dal tvrdilo, ze kontrola funguje.
"""

import asyncio
import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.adapters.base import ProviderStatus
from app.admin_config.config_store import ConfigStore

# ---------------------------------------------------------------------------
# T3 — chyba nacteni konfigurace nesmi tise prepnout na slabsi nastaveni
# ---------------------------------------------------------------------------


class TestConfigStoreFailClosed:
    async def test_bez_posledni_dobre_hodnoty_vyjimka_propadne(self):
        """Prvni nacteni selze -> vyjimka. Zadne tiche `{}`."""
        store = ConfigStore(ttl_seconds=5)

        async def _broken():
            raise RuntimeError("DB je mimo")

        with pytest.raises(RuntimeError):
            await store.get("security_config", _broken, keep_stale_on_error=True)

    async def test_po_selhani_se_vrati_posledni_znama_hodnota(self):
        """Ulozeny `block` nesmi po chybe nacteni zmizet a stat se vychozim `warn`."""
        store = ConfigStore(ttl_seconds=0)  # TTL 0 => kazde `get` zkusi loader

        async def _ok():
            return {"output_validator_mode": "block"}

        async def _broken():
            raise RuntimeError("DB je mimo")

        assert (await store.get("c", _ok, keep_stale_on_error=True))["output_validator_mode"] == "block"
        stale = await store.get("c", _broken, keep_stale_on_error=True)
        assert stale["output_validator_mode"] == "block"

    async def test_bez_opt_inu_se_chovani_nemeni(self):
        """`keep_stale_on_error` je opt-in — ostatni volajici maji puvodni chovani."""
        store = ConfigStore(ttl_seconds=0)

        async def _ok():
            return {"a": 1}

        async def _broken():
            raise RuntimeError("DB je mimo")

        await store.get("c", _ok)
        with pytest.raises(RuntimeError):
            await store.get("c", _broken)


# ---------------------------------------------------------------------------
# T7 — sifrovani: zadny tichy plaintext, zadny sentinel poslany jako credential
# ---------------------------------------------------------------------------


class TestEncryptionFailClosed:
    def test_bez_klice_encrypt_value_vyhodi_vyjimku(self):
        from app.crypto import EncryptionUnavailableError, encrypt_value

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CONFIG_ENCRYPTION_KEY", None)
            with pytest.raises(EncryptionUnavailableError):
                encrypt_value("tajny-token")

    def test_opt_out_plaintext_je_stale_mozny_ale_vedomy(self):
        from app.crypto import encrypt_value

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CONFIG_ENCRYPTION_KEY", None)
            assert encrypt_value("x", allow_plaintext=True) == "x"

    def test_s_klicem_se_hodnota_zasifruje_a_desifruje(self):
        from cryptography.fernet import Fernet

        from app.crypto import decrypt_value, encrypt_value

        key = Fernet.generate_key().decode()
        with patch.dict(os.environ, {"CONFIG_ENCRYPTION_KEY": key}):
            stored = encrypt_value("tajny-token")
            assert stored.startswith("enc:")
            assert decrypt_value(stored) == "tajny-token"

    async def test_alert_se_neposle_kdyz_auth_hlavicku_nelze_desifrovat(self):
        """Sentinel `***DECRYPT_FAILED***` se nesmi odeslat jako Authorization."""
        import app.alerting.service as svc

        sent = []

        class _FakeClient:
            # POZOR: konstruktor MUSI brat argumenty (`httpx.AsyncClient(timeout=5)`).
            # Bez toho instanciace vyhodi TypeError, sluzba ho spolkne jako
            # "odeslani selhalo" a test projde, i kdyz kontrola neexistuje —
            # presne to se stalo pri prvnim psani tohohle testu.
            def __init__(self, *args, **kwargs):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def post(self, *args, **kwargs):
                sent.append(kwargs)
                return MagicMock(status_code=200)

        with patch.object(
            svc, "_get_alerting_config",
            AsyncMock(return_value={
                "webhook_url": "https://siem.example.com/hook",
                "enabled_events": ["dlp_block_any"],
                "auth_header": "enc:rozbite",
                "format": "json",
            }),
            create=True,
        ), patch("app.crypto.decrypt_value", MagicMock(return_value="***DECRYPT_FAILED***")), \
             patch("httpx.AsyncClient", _FakeClient):
            await svc._fire_alert_impl("dlp_block_any", {"request_id": "r-1"})

        assert sent == [], "alert se odeslal, prestoze credential nebyl k dispozici"


# ---------------------------------------------------------------------------
# G3 — health poller: jeden neuspesny pokus neni doklad nedosazitelnosti
# ---------------------------------------------------------------------------


class TestHealthPollerRetry:
    async def test_timeout_na_prvni_pokus_a_uspech_na_druhy_je_reachable(self):
        from app.observability.health_poller import _check_one_provider

        calls = {"n": 0}

        async def _flaky():
            calls["n"] += 1
            if calls["n"] == 1:
                await asyncio.sleep(10)  # vyvola timeout
            return ProviderStatus.REACHABLE

        adapter = MagicMock()
        adapter.health_check = _flaky

        with patch("app.observability.health_poller.RETRY_DELAY_SECONDS", 0):
            status, latency = await _check_one_provider("openai", adapter, 0.05)

        assert status == ProviderStatus.REACHABLE
        assert calls["n"] == 2
        assert latency is not None

    async def test_timeout_na_vsech_pokusech_je_unreachable(self):
        from app.observability.health_poller import _check_one_provider

        async def _dead():
            await asyncio.sleep(10)

        adapter = MagicMock()
        adapter.health_check = _dead

        with patch("app.observability.health_poller.RETRY_DELAY_SECONDS", 0):
            status, latency = await _check_one_provider("openai", adapter, 0.05)

        assert status == ProviderStatus.UNREACHABLE
        assert latency is None

    async def test_jednorazova_chyba_spojeni_se_take_opakuje(self):
        from app.observability.health_poller import _check_one_provider

        calls = {"n": 0}

        async def _flaky():
            calls["n"] += 1
            if calls["n"] == 1:
                raise ConnectionResetError("TLS handshake failed")
            return ProviderStatus.REACHABLE

        adapter = MagicMock()
        adapter.health_check = _flaky

        with patch("app.observability.health_poller.RETRY_DELAY_SECONDS", 0):
            status, _ = await _check_one_provider("anthropic", adapter, 1.0)

        assert status == ProviderStatus.REACHABLE
        assert calls["n"] == 2


# ---------------------------------------------------------------------------
# verify-restore: kontrola, ktera nemohla projit (nalez z 27. 10.)
# ---------------------------------------------------------------------------


class TestAnchorDisagreementSnapshotMode:
    """Nesouhlas s kotvou je nad zivou DB nalez, nad starsim snimkem nesrovnatelnost.

    Puvodne se neslo rozlisit, takze `verify-restore.sh` mohl projit jen u zalohy
    NOVEJSI nez posledni checkpoint — tedy prakticky nikdy.
    """

    def test_nad_zivou_databazi_je_nesouhlas_nalez(self):
        from app.audit.verification import anchor_disagreement_is_real

        external = {"agrees": False, "checkpoint_record_count": 4, "current_record_count": 3}
        assert anchor_disagreement_is_real(external, snapshot_mode=False) is True

    def test_nad_starsim_snimkem_neni_nesouhlas_nalez(self):
        from app.audit.verification import anchor_disagreement_is_real

        external = {"agrees": False, "checkpoint_record_count": 4, "current_record_count": 3}
        assert anchor_disagreement_is_real(external, snapshot_mode=True) is False

    def test_snimek_s_vic_zaznamy_nez_kotva_nesouhlas_neomlouva(self):
        """Stárím se da vysvetlit chybejici zaznam, ne rozpor na stejnem poctu."""
        from app.audit.verification import anchor_disagreement_is_real

        external = {"agrees": False, "checkpoint_record_count": 3, "current_record_count": 9}
        assert anchor_disagreement_is_real(external, snapshot_mode=True) is True

    def test_souhlasici_kotva_neni_nalez_nikdy(self):
        from app.audit.verification import anchor_disagreement_is_real

        assert anchor_disagreement_is_real({"agrees": True}, snapshot_mode=False) is False
        assert anchor_disagreement_is_real({"agrees": True}, snapshot_mode=True) is False


# ---------------------------------------------------------------------------
# B3 doplneni: alert, ktery nema kam jit, se nesmi zahodit TISE
# ---------------------------------------------------------------------------


class TestDroppedAlertIsVisible:
    """Detekce je naostrena jen tehdy, kdyz je videt, ze se neco nedorucilo."""

    async def test_bez_konfigurace_se_zahozeni_nahlasi(self, caplog):
        import app.alerting.service as svc

        svc._warned_no_channel.clear()
        svc._last_fired.clear()
        with patch.object(svc, "_get_alerting_config", AsyncMock(return_value=None)):
            with caplog.at_level("WARNING", logger="app.alerting.service"):
                await svc._fire_alert_impl("dlp_block_any", {"request_id": "r-1"})

        assert any("ALERT ZAHOZEN" in r.message for r in caplog.records)

    async def test_hlasi_se_jen_jednou_na_udalost(self, caplog):
        """Cesta je verejne dosazitelna — hlaseni pri kazdem pozadavku by zahltilo log."""
        import app.alerting.service as svc

        svc._warned_no_channel.clear()
        svc._last_fired.clear()
        with patch.object(svc, "_get_alerting_config", AsyncMock(return_value=None)):
            with caplog.at_level("WARNING", logger="app.alerting.service"):
                await svc._fire_alert_impl("dlp_block_any", {})
                svc._last_fired.clear()  # obejit rate limit, aby se testovalo tohle
                await svc._fire_alert_impl("dlp_block_any", {})

        dropped = [r for r in caplog.records if "ALERT ZAHOZEN" in r.message]
        assert len(dropped) == 1

    async def test_neznama_udalost_se_tez_nahlasi(self, caplog):
        import app.alerting.service as svc

        svc._warned_no_channel.clear()
        svc._last_fired.clear()
        config = {
            "webhook_url": "https://siem.example.com/hook",
            "enabled_events": ["dlp_block_any"],
            "format": "json",
        }
        with patch.object(svc, "_get_alerting_config", AsyncMock(return_value=config)):
            with caplog.at_level("WARNING", logger="app.alerting.service"):
                await svc._fire_alert_impl("security_block", {})

        assert any("enabled_events" in r.message for r in caplog.records)


class TestSelfTestEvidence:
    """Doklad „kanal overen" smi vzniknout jen z uspesneho odeslani.

    Zmereno 27. 10. 2026 na produkci: kanal nebyl nastaveny, alert se zahodil,
    a `seed_alert_rules.py --self-test` presto zapsal `alerting.last_verified_at`
    a skoncil nulou. Vykaznictvi ten klic cte.
    """

    def _load(self):
        import importlib.util
        from pathlib import Path

        path = Path(__file__).resolve().parents[1] / "scripts" / "seed_alert_rules.py"
        spec = importlib.util.spec_from_file_location("seed_alert_rules", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_uspech_doklad_povoluje(self):
        mod = self._load()
        assert mod.evidence_should_be_written({"success": True, "status_code": 200}) is True

    def test_selhani_doklad_nepovoluje(self):
        mod = self._load()
        assert mod.evidence_should_be_written({"success": False, "error": "No webhook"}) is False

    def test_zadny_vysledek_doklad_nepovoluje(self):
        """`_fire_alert_impl` nevraci nic — a prave to byla ta vada."""
        mod = self._load()
        assert mod.evidence_should_be_written(None) is False
