"""Vlna 3 — vykaznictvi nerika nic, co nemeri.

Statement of Applicability uvadel 23 z 24 kontrol jako `implemented` natvrdo ve
zdrojaku a nekolik z nich bylo v rozporu s merenim:

* tamper evidence auditu nefungovala (kanonikal nevazal `timestamp`),
* CI spoustelo skenery, ale nemohlo na nich selhat,
* alerting nemel ani kanal, ani prahova pravidla,
* o DR testu neexistoval doklad,
* a "forced transparency for high-risk use cases" zila jen v modulu `app/chat/`,
  ktery nemel zadneho importera.

Stdlib only.
"""

import unittest
from pathlib import Path
from unittest.mock import patch

from app.api.v1.chat import is_forced_transparency
from app.compliance import control_evidence as ce

ROOT = Path(__file__).resolve().parent.parent


# ------------------------------------------------- 3.3 transparentnost


class TestForcedTransparency(unittest.TestCase):
    def test_disabled_by_default(self):
        self.assertFalse(is_forced_transparency({}, "hiring"))

    def test_requires_a_use_case(self):
        self.assertFalse(
            is_forced_transparency({"force_high_risk": True, "high_risk_patterns": "*"}, None)
        )

    def test_matches_comma_separated_patterns(self):
        cfg = {"force_high_risk": True, "high_risk_patterns": "hiring,credit_*"}
        self.assertTrue(is_forced_transparency(cfg, "hiring"))
        self.assertTrue(is_forced_transparency(cfg, "credit_scoring"))
        self.assertFalse(is_forced_transparency(cfg, "marketing"))

    def test_matches_list_patterns(self):
        cfg = {"force_high_risk": True, "high_risk_patterns": ["hr_*"]}
        self.assertTrue(is_forced_transparency(cfg, "hr_screening"))
        self.assertFalse(is_forced_transparency(cfg, "support"))

    def test_empty_patterns_force_nothing(self):
        """Zapnuty `force` bez vzoru nesmi vynucovat na vsem."""
        self.assertFalse(
            is_forced_transparency({"force_high_risk": True, "high_risk_patterns": ""}, "hiring")
        )

    def test_live_path_reads_the_forcing_keys(self):
        """Loader cetl jen `enabled` a `mode`, takze vynuceni nebylo cim zapnout."""
        import inspect

        from app.api.v1 import chat

        source = inspect.getsource(chat._load_transparency_config)
        self.assertIn("transparency.force_high_risk", source)
        self.assertIn("transparency.high_risk_patterns", source)


# ------------------------------------------------- 3.2 mrtvy kod


class TestDeadCodeRemoved(unittest.TestCase):
    def test_dead_pipeline_module_is_gone(self):
        """`app/chat/` nemel importera, ale obsahoval vynuceni transparentnosti,
        ktere vykaznictvi uvadelo jako poskytovane."""
        self.assertFalse((ROOT / "app" / "chat").exists())


# ------------------------------------------------- 3.1 merene kontroly


class TestControlProbes(unittest.IsolatedAsyncioTestCase):
    async def test_alerting_without_channel_or_rules_is_not_implemented(self):
        async def _cfg(_db, _key):
            return None

        async def _count(_db, _table, *_w):
            return 0

        with patch.object(ce, "_config_value", _cfg), patch.object(ce, "_count", _count):
            state = await ce.probe_alerting(object())
        self.assertEqual(state.status, ce.STATUS_NOT_IMPLEMENTED)
        self.assertIsNotNone(state.contradiction)

    async def test_alerting_rules_without_channel_is_partial(self):
        async def _cfg(_db, _key):
            return None

        async def _count(_db, _table, *_w):
            return 5

        with patch.object(ce, "_config_value", _cfg), patch.object(ce, "_count", _count):
            state = await ce.probe_alerting(object())
        self.assertEqual(state.status, ce.STATUS_PARTIAL)
        self.assertIn("no delivery channel", state.evidence)

    async def test_alerting_fully_configured_is_implemented(self):
        async def _cfg(_db, key):
            return "https://siem.example.com/hook" if key.endswith("webhook_url") else None

        async def _count(_db, _table, *_w):
            return 3

        with patch.object(ce, "_config_value", _cfg), patch.object(ce, "_count", _count):
            state = await ce.probe_alerting(object())
        self.assertEqual(state.status, ce.STATUS_IMPLEMENTED)

    async def test_audit_chain_without_key_is_not_implemented(self):
        with patch.dict("os.environ", {}, clear=True):
            state = await ce.probe_audit_chain(object())
        self.assertEqual(state.status, ce.STATUS_NOT_IMPLEMENTED)
        self.assertIn("hash chain", state.contradiction)

    async def test_audit_chain_all_legacy_is_not_implemented(self):
        """Vsechny zaznamy hashovane v1 = nic oveiritelneho, ne "implemented"."""
        calls = []

        async def _count(_db, _table, *where):
            calls.append(len(where))
            # 1. volani: celkem, 2.: bez hashe, 3.: legacy v1
            return {0: 10, 1: 0, 2: 10}[len(where)]

        with patch.dict("os.environ", {"AUDIT_HMAC_KEY": "k"}), \
             patch.object(ce, "_count", _count):
            state = await ce.probe_audit_chain(object())
        self.assertEqual(state.status, ce.STATUS_NOT_IMPLEMENTED)

    async def test_audit_chain_mixed_is_partial(self):
        async def _count(_db, _table, *where):
            return {0: 10, 1: 1, 2: 2}[len(where)]

        with patch.dict("os.environ", {"AUDIT_HMAC_KEY": "k"}), \
             patch.object(ce, "_count", _count):
            state = await ce.probe_audit_chain(object())
        self.assertEqual(state.status, ce.STATUS_PARTIAL)

    async def test_bcp_without_any_evidence_is_not_implemented(self):
        """Bez dokladu o failoveru, obnove i zalohach to neni "partial"."""
        async def _cfg(_db, _key):
            return None

        with patch.object(ce, "_config_value", _cfg):
            state = await ce.probe_dr_test(object())
        self.assertEqual(state.status, ce.STATUS_NOT_IMPLEMENTED)
        self.assertIn("restore from backup has never been verified", state.evidence)
        self.assertIsNotNone(state.contradiction)

    async def test_bcp_counts_restore_separately_from_failover(self):
        """Failover test neni test obnovy — nikdy neprovedena obnova je zaloha,
        o ktere se jen predpoklada, ze funguje."""
        values = {
            "bcp.last_dr_test_at": "2026-10-01T00:00:00Z",
            "bcp.last_backup_at": "20261017_020000",
            "bcp.last_backup_encrypted": "yes",
            "bcp.last_offsite_copy_at": "2026-10-17T02:05:00Z",
        }

        async def _cfg(_db, key):
            return values.get(key)

        with patch.object(ce, "_config_value", _cfg):
            state = await ce.probe_dr_test(object())
        self.assertEqual(state.status, ce.STATUS_PARTIAL)
        self.assertIn("restore from backup has never been verified", state.evidence)

    async def test_bcp_flags_unencrypted_backups(self):
        values = {
            "bcp.last_dr_test_at": "2026-10-01T00:00:00Z",
            "bcp.last_restore_test_at": "2026-10-17T03:00:00Z",
            "bcp.last_restore_test_result": "verified",
            "bcp.last_backup_at": "20261017_020000",
            "bcp.last_backup_encrypted": "no",
            "bcp.last_offsite_copy_at": "2026-10-17T02:05:00Z",
        }

        async def _cfg(_db, key):
            return values.get(key)

        with patch.object(ce, "_config_value", _cfg):
            state = await ce.probe_dr_test(object())
        self.assertEqual(state.status, ce.STATUS_PARTIAL)
        self.assertIn("not encrypted", state.evidence)

    async def test_bcp_fully_evidenced_is_implemented(self):
        values = {
            "bcp.last_dr_test_at": "2026-10-01T00:00:00Z",
            "bcp.last_restore_test_at": "2026-10-17T03:00:00Z",
            "bcp.last_restore_test_result": "verified",
            "bcp.last_backup_at": "20261017_020000",
            "bcp.last_backup_encrypted": "yes",
            "bcp.last_offsite_copy_at": "2026-10-17T02:05:00Z",
        }

        async def _cfg(_db, key):
            return values.get(key)

        with patch.object(ce, "_config_value", _cfg):
            state = await ce.probe_dr_test(object())
        self.assertEqual(state.status, ce.STATUS_IMPLEMENTED)

    async def test_probe_failure_is_undetermined_not_implemented(self):
        """Kdyz mereni nejde provest, vysledek je "nevime" — nikdy "implemented"."""
        async def _boom(*_a, **_kw):
            raise RuntimeError("db down")

        with patch.object(ce, "_count", _boom):
            state = await ce.probe_dlp_rules(object())
        self.assertEqual(state.status, ce.STATUS_UNDETERMINED)

    async def test_unmeasured_control_returns_none(self):
        """Kontrola, kterou nemerime, se nesmi tvarit jako merena."""
        self.assertIsNone(await ce.measure_control("A.5.1", object()))


class TestCiEnforcementProbe(unittest.TestCase):
    """Sonda meri STRUKTURU workflow.

    Prvni verze hledala retezce grepem a po oprave hlasila slabiny dal, protoze
    je nasla ve vysvetlujicich komentarich. Je to tatáz past, na kterou dnes
    narazily i hook testy a `check-lock.sh`.
    """

    def _probe_with(self, yaml_text: str):
        import shutil
        import tempfile
        from pathlib import Path

        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        workflow = ROOT / ".github" / "workflows" / "ci.yml"
        backup = tmp / "ci.yml"
        shutil.copy(workflow, backup)
        self.addCleanup(shutil.copy, backup, workflow)
        workflow.write_text(yaml_text, encoding="utf-8")
        return ce.probe_ci_enforcement()

    def test_current_workflow_is_enforcing(self):
        state = ce.probe_ci_enforcement()
        self.assertEqual(
            state.status, ce.STATUS_IMPLEMENTED,
            f"CI neni enforcing: {state.details.get('weaknesses')}",
        )

    def test_continue_on_error_is_detected(self):
        state = self._probe_with(
            "jobs:\n  t:\n    steps:\n"
            "      - name: SBOM\n        run: echo x\n        continue-on-error: true\n"
        )
        self.assertEqual(state.status, ce.STATUS_PARTIAL)
        self.assertIn("continue-on-error", state.evidence)

    def test_exit_code_zero_is_detected(self):
        state = self._probe_with(
            "jobs:\n  t:\n    steps:\n"
            "      - name: Scan\n        uses: trivy\n        with:\n          exit-code: '0'\n"
        )
        self.assertEqual(state.status, ce.STATUS_PARTIAL)
        self.assertIn("cannot fail", state.evidence)

    def test_excluded_tests_are_detected(self):
        state = self._probe_with(
            "jobs:\n  t:\n    steps:\n"
            "      - name: Tests\n        run: pytest tests/ --ignore=tests/test_metrics_auth.py\n"
        )
        self.assertEqual(state.status, ce.STATUS_PARTIAL)
        self.assertIn("excluded", state.evidence)

    def test_e2e_exclusion_alone_is_acceptable(self):
        """Vyrazeny e2e soubor je legitimni — potrebuje bezici sluzbu."""
        state = self._probe_with(
            "jobs:\n  t:\n    steps:\n"
            "      - name: Tests\n        run: pytest tests/ --ignore=tests/test_e2e_live.py\n"
        )
        self.assertEqual(state.status, ce.STATUS_IMPLEMENTED)

    def test_bandit_skip_is_detected(self):
        state = self._probe_with(
            "jobs:\n  t:\n    steps:\n"
            "      - name: SAST\n        run: bandit -r app/ -ll --skip B608\n"
        )
        self.assertEqual(state.status, ce.STATUS_PARTIAL)

    def test_comments_do_not_count_as_weaknesses(self):
        """Jadro opravy sondy: komentar o `exit-code: '0'` neni `exit-code: '0'`."""
        state = self._probe_with(
            "jobs:\n  t:\n    steps:\n"
            "      # drive tu bylo exit-code: '0' a continue-on-error: true\n"
            "      - name: Scan\n        run: trivy image x\n"
        )
        self.assertEqual(state.status, ce.STATUS_IMPLEMENTED)

    def test_unparseable_workflow_is_undetermined(self):
        state = self._probe_with("jobs: [this is not: valid: yaml")
        self.assertEqual(state.status, ce.STATUS_UNDETERMINED)


class TestEvidenceBasisIsExplicit(unittest.TestCase):
    def test_both_bases_exist(self):
        """Rozdil mezi "zmereno" a "je to napsane v kodu" se drive slucoval."""
        self.assertEqual(ce.BASIS_MEASURED, "measured")
        self.assertEqual(ce.BASIS_CODE_ASSERTED, "code_asserted")

    def test_undetermined_is_a_permitted_status(self):
        self.assertEqual(ce.STATUS_UNDETERMINED, "undetermined")

    def test_export_reports_contradictions(self):
        import inspect

        from app.api.v1.compliance import exports

        source = inspect.getsource(exports)
        self.assertIn('"contradictions": contradictions', source)
        self.assertIn("measure_control", source)
