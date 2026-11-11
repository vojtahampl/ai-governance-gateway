"""4.2 — kontrola, ktera umi selhat.

Pre-push gate mel sest dolozitelnych defektu a vsechny mely stejnou polaritu:
pri jakekoli nejistote PUSTIL. Kontrola, ktera nedokaze selhat, nic nehlida, a
navic devalvuje i sve pravdive nalezy, protoze si vynucuje obchazeni.

Testy jsou na rozhodovaci logice (`audit_verdict.py`, `bandit_verdict.py`), ne na
shellu — prave proto byla ta logika ze shellu vytazena.
"""

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

LIB = Path(__file__).resolve().parent.parent / ".githooks" / "lib"


def _run(script: str, payload: str) -> tuple[int, str]:
    proc = subprocess.run(
        [sys.executable, str(LIB / script)],
        input=payload, capture_output=True, text=True,
    )
    return proc.returncode, proc.stdout


def _audit(deps) -> tuple[int, str]:
    return _run("audit_verdict.py", json.dumps({"dependencies": deps}))


class TestAuditVerdict(unittest.TestCase):
    def test_clean_project_passes(self):
        rc, out = _audit([{"name": "fastapi", "version": "0.143.3", "vulns": []}])
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("PASS"), out)

    def test_vulnerability_with_fix_blocks(self):
        rc, out = _audit([
            {"name": "urllib3", "version": "1.26.4",
             "vulns": [{"id": "GHSA-xxxx", "fix_versions": ["1.26.5"], "description": "..."}]}
        ])
        self.assertEqual(rc, 1)
        self.assertTrue(out.startswith("BLOCK"), out)
        self.assertIn("1.26.5", out)

    def test_vulnerability_without_fix_warns_but_passes(self):
        """Blokovat to, s cim nejde nic udelat, by vedlo jen k trvalemu bypassu."""
        rc, out = _audit([
            {"name": "somelib", "version": "1.0", "vulns": [{"id": "PYSEC-1", "fix_versions": []}]}
        ])
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("WARN"), out)

    def test_severity_is_not_taken_from_description(self):
        """Puvodni gate grepoval slovo 'critical' v popisu CVE. Popis plny slova
        'critical' u zranitelnosti BEZ opravy nesmi blokovat, a naopak."""
        rc, out = _audit([
            {"name": "somelib", "version": "1.0",
             "vulns": [{"id": "PYSEC-2", "fix_versions": [],
                        "description": "critical critical critical high high"}]}
        ])
        self.assertEqual(rc, 0, out)
        rc, out = _audit([
            {"name": "otherlib", "version": "2.0",
             "vulns": [{"id": "PYSEC-3", "fix_versions": ["2.1"],
                        "description": "minor cosmetic issue"}]}
        ])
        self.assertEqual(rc, 1, out)

    def test_missing_output_is_failure_not_pass(self):
        """Jadro cele opravy: chybejici mereni neni cisty vysledek."""
        rc, out = _run("audit_verdict.py", "")
        self.assertEqual(rc, 2)
        self.assertTrue(out.startswith("ERROR"), out)

    def test_invalid_json_is_failure_not_pass(self):
        rc, out = _run("audit_verdict.py", "pip-audit: command not found")
        self.assertEqual(rc, 2)
        self.assertTrue(out.startswith("ERROR"), out)

    def test_zero_packages_audited_is_failure(self):
        """Prazdny seznam drive vypadal jako 'zadne CVE'."""
        rc, out = _audit([])
        self.assertEqual(rc, 2)
        self.assertTrue(out.startswith("ERROR"), out)


class TestBanditVerdict(unittest.TestCase):
    def _bandit(self, results) -> tuple[int, str]:
        return _run("bandit_verdict.py", json.dumps({"results": results}))

    def test_clean_passes(self):
        rc, out = self._bandit([])
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("PASS"), out)

    def test_high_blocks(self):
        rc, out = self._bandit([
            {"issue_severity": "HIGH", "filename": "app/x.py", "line_number": 3,
             "test_id": "B602", "issue_text": "subprocess with shell=True"}
        ])
        self.assertEqual(rc, 1)
        self.assertIn("app/x.py:3", out)

    def test_medium_warns(self):
        rc, out = self._bandit([
            {"issue_severity": "MEDIUM", "filename": "app/y.py", "line_number": 9,
             "test_id": "B608", "issue_text": "possible sql injection"}
        ])
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("WARN"), out)

    def test_missing_output_is_failure(self):
        rc, out = _run("bandit_verdict.py", "")
        self.assertEqual(rc, 2)

    def test_output_without_results_is_failure(self):
        rc, out = _run("bandit_verdict.py", json.dumps({"errors": []}))
        self.assertEqual(rc, 2)
        self.assertTrue(out.startswith("ERROR"), out)


class TestHookPatterns(unittest.TestCase):
    """Vzory v hooku, ktere mely falesne nalezy."""

    HOOKS = Path(__file__).resolve().parent.parent / ".githooks"

    def _code(self, name: str) -> str:
        """Hook bez komentaru.

        Puvodni verze testu hledaly zakazane retezce v celem souboru a selhaly na
        komentarich, ktere ten defekt POPISUJI. Kontroluje se tedy jen kod.
        """
        return "\n".join(
            line for line in (self.HOOKS / name).read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        )

    def test_sql_alternation_is_grouped(self):
        """Bez zavorek se vzor rozpadne na ctyri a spusti se na slove DELETE."""
        text = self._code("pre-commit")
        self.assertIn(".*(SELECT|INSERT|UPDATE|DELETE)", text)
        self.assertNotIn(".*SELECT|INSERT|UPDATE|DELETE'", text)

    def test_env_example_is_excluded(self):
        """`.gitignore` ma `!.env.example`, takze ten soubor ma byt verzovany."""
        text = self._code("pre-commit")
        self.assertIn("(example|template|sample|dist)", text)

    def test_pre_push_fails_when_tool_env_missing(self):
        """Chybejici prostredi kontrol musi nastavit FAILED, ne pokracovat."""
        text = self._code("pre-push")
        self.assertNotIn('SKIP (pip-audit not installed)', text)
        self.assertNotIn('SKIP (bandit not installed)', text)
        self.assertIn("prostredi kontrol nelze postavit", text)

    def test_pip_audit_is_not_run_against_ambient_env(self):
        """`pip-audit --desc` bez -r auditoval systemovy Python, ne projekt."""
        text = self._code("pre-push")
        self.assertNotIn("pip-audit --desc", text)
        self.assertIn("--format json", text)

    def test_hook_does_not_exit_early_without_python_files(self):
        """Hook se driv ukoncil, kdyz ve stagi nebyl zadny `.py`, takze commit
        obsahujici JEN `.env`, `credentials.json` nebo privatni klic obesel celou
        kontrolu — vcetne te jedine, ktera na typu souboru nezavisi."""
        code = self._code("pre-commit")
        self.assertNotIn('if [ -z "$PYTHON_FILES" ]; then\n    exit 0', code)
        self.assertIn('if [ -z "$STAGED_FILES" ]; then', code)

    def test_unperformed_checks_do_not_report_ok(self):
        """Kontrola, ktera nebezela, nema hlasit uspech."""
        code = self._code("pre-commit")
        self.assertIn("NEPROVEDENO", code)

    def test_sensitive_file_pattern_targets_stores_not_source(self):
        """Holy substring `credentials` blokoval `app/adapters/credentials.py`
        i dokumentaci — tatáz patologie jako `.env.example` (4.2e)."""
        code = self._code("pre-commit")
        self.assertNotIn("|credentials|", code)
        self.assertIn("credentials(\\.(json|ya?ml", code)

    def test_secret_scan_scope_is_documented_as_limited(self):
        """Sken vsech textovych souboru hlasil falesne nalezy na vlastnim repu
        (hook obsahuje definice vzoru, testy vzorovy AWS klic z dokumentace).
        Omezeni musi byt priznane, ne skryte."""
        text = (self.HOOKS / "pre-commit").read_text(encoding="utf-8")
        self.assertIn("PRIZNANE OMEZENI", text)

    def test_lint_and_types_are_checked_before_push(self):
        """CI padalo na mypy, ktery hook vubec nespoustel. Brana, ktera nehlida
        to, na cem CI pada, posila cervene buildy na server."""
        text = self._code("pre-push")
        self.assertIn("ruff", text)
        self.assertIn("mypy", text)

    def test_no_grep_based_severity_counting(self):
        """`$(... | grep -c ... || echo 0)` vracelo '0\\n0' a test na nem spadl
        do vetve 'zadne criticaly'."""
        text = self._code("pre-push")
        self.assertNotIn('grep -ic "critical"', text)
        self.assertNotIn("grep -c ", text)


class TestLockCheck(unittest.TestCase):
    """`scripts/check_lock.py` — lock musi implementovat deklaraci.

    Puvodni verze porovnavala lock s CERSTVOU resoluci z PyPI, takze zcervenala,
    kdykoli nekdo vydal novou verzi — bez zmeny u nas. 17. 10. to v CI nastalo.
    Kontrola, ktera cervena sama od sebe, uci lidi ji ignorovat. Ted je offline
    a deterministicka, takze se da testovat bez site i bez podstrceneho `uv`.
    """

    ROOT = Path(__file__).resolve().parent.parent

    def _sandbox(self):
        import shutil
        import tempfile

        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        for name in ("pyproject.toml", "requirements.lock", "requirements-dev.lock"):
            shutil.copy(self.ROOT / name, tmp / name)
        return tmp

    def _check(self, root, lock="requirements.lock", extra=None):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "check_lock_mod", self.ROOT / "scripts" / "check_lock.py"
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.ROOT = root
        return module.check(lock, extra)

    def test_current_locks_implement_the_declaration(self):
        self.assertEqual(self._check(self.ROOT), [])
        self.assertEqual(self._check(self.ROOT, "requirements-dev.lock", "dev"), [])

    def test_version_outside_declared_bounds_is_caught(self):
        tmp = self._sandbox()
        lock = tmp / "requirements.lock"
        lock.write_text(
            re.sub(r"^fastapi==[^ ]+", "fastapi==0.99.0", lock.read_text(encoding="utf-8"), flags=re.M),
            encoding="utf-8",
        )
        problems = self._check(tmp)
        self.assertTrue(any("NESPLNUJE deklaraci" in p for p in problems), problems)

    def test_missing_declared_dependency_is_caught(self):
        tmp = self._sandbox()
        lock = tmp / "requirements.lock"
        kept = [
            line for line in lock.read_text(encoding="utf-8").splitlines()
            if not line.startswith("fastapi==")
        ]
        lock.write_text("\n".join(kept), encoding="utf-8")
        problems = self._check(tmp)
        self.assertTrue(any("chybi" in p for p in problems), problems)

    def test_entry_without_hash_is_caught(self):
        """Bez hashu `--require-hashes` neznamena nic."""
        tmp = self._sandbox()
        lock = tmp / "requirements.lock"
        lock.write_text(
            lock.read_text(encoding="utf-8").replace("    --hash=sha256:", "    #x=sha256:"),
            encoding="utf-8",
        )
        problems = self._check(tmp)
        self.assertTrue(any("hash" in p for p in problems), problems)

    def test_empty_lock_is_a_failure_not_agreement(self):
        tmp = self._sandbox()
        (tmp / "requirements.lock").write_text("# jen komentar\n", encoding="utf-8")
        problems = self._check(tmp)
        self.assertTrue(any("neobsahuje zadne zamcene verze" in p for p in problems), problems)

    def test_missing_lock_file_is_a_failure(self):
        tmp = self._sandbox()
        (tmp / "requirements.lock").unlink()
        self.assertTrue(self._check(tmp))

    def test_check_does_not_depend_on_the_network(self):
        """Casova zavislost byla vlastni defekt teto kontroly.

        Netestuje se absence RETEZCE "uv pip compile" — ten je legitimne
        v dokumentaci a v napovede k regeneraci. Testuje se, ze modul nic
        NESPOUSTI a nikam nesaha.
        """
        source = (self.ROOT / "scripts" / "check_lock.py").read_text(encoding="utf-8")
        for forbidden in ("subprocess", "urllib", "socket", "os.system", "httpx", "requests"):
            self.assertNotIn(forbidden, source, f"kontrola pouziva {forbidden}")


class TestEntropyScan(unittest.TestCase):
    """Heuristika na tajemstvi, ktera NIKDY neblokuje.

    Vzory najdou jen to, co nekdo pojmenoval. Nahodny token v shellskriptu nebo
    v souboru bez pripony projde — a vzory nelze rozsirit na vsechno, protoze sam
    hook obsahuje jejich definice. Entropie to pokryva, ale je to heuristika,
    takze blokovat na ni by si vynutilo SKIP_VULN_SCAN=1 — a ten plati na vsechno.
    """

    def _module(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "entropy_scan_mod",
            Path(__file__).resolve().parent.parent / ".githooks" / "lib" / "entropy_scan.py",
        )
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_random_token_is_flagged(self):
        self.assertTrue(self._module().is_interesting("k7Qz9mXpL2vR8nT4wY6bC1dF3gH5jK0a"))  # entropy-ok

    def test_aws_style_secret_is_flagged(self):
        self.assertTrue(
            # entropy-ok (vzorovy klic z dokumentace AWS)
            self._module().is_interesting("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")  # entropy-ok
        )

    def test_base64_blob_is_flagged(self):
        self.assertTrue(self._module().is_interesting("SGVsbG8gdGhpcyBpcyBhIHRlc3Qga2V5IQ=="))  # entropy-ok

    def test_sha256_is_not_flagged(self):
        """Hashe maji entropii taky; cisty hex se proto vylucuje."""
        self.assertFalse(self._module().is_interesting(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ))

    def test_uuid_is_not_flagged(self):
        self.assertFalse(
            self._module().is_interesting("550e8400-e29b-41d4-a716-446655440000")
        )

    def test_identifier_is_not_flagged(self):
        self.assertFalse(
            self._module().is_interesting("provider_credentials_require_per_client")
        )

    def test_paths_are_not_flagged(self):
        """Zmereno na vlastnim hooku a na cestach k dokumentum — oboje byly
        falesne nalezy prvni verze heuristiky."""
        module = self._module()
        for path in ("githooks/lib/entropy_scan", "workspace/audit/2026-10-17-b4-credentials"):
            with self.subTest(path=path):
                self.assertFalse(module.is_interesting(path))

    def test_short_tokens_are_ignored(self):
        self.assertFalse(self._module().is_interesting("aGVsbG8="))

    def test_scan_never_fails_the_commit(self):
        """Exit kod musi byt 0 i pri nalezech — heuristika neblokuje."""
        module = self._module()
        source = Path(
            module.__file__ or
            (Path(__file__).resolve().parent.parent / ".githooks" / "lib" / "entropy_scan.py")
        )
        text = source.read_text(encoding="utf-8")
        self.assertIn("# Vzdy 0", text)
        self.assertNotIn("return 1", text.split("def main")[1])

    def test_preview_does_not_repeat_the_secret(self):
        """Upozorneni nema tajemstvi zopakovat do logu nebo do vystupu CI."""
        module = self._module()
        source = Path(
            Path(__file__).resolve().parent.parent / ".githooks" / "lib" / "entropy_scan.py"
        ).read_text(encoding="utf-8")
        self.assertIn("token[:8]", source)
        self.assertTrue(hasattr(module, "scan"))

    def test_allow_marker_silences_a_line(self):
        """Skener nasel svoje vlastni testovaci vektory. Marker je vyslovny na
        RADKU — ne automaticka vyjimka pro cely soubor nebo adresar, ktera by
        zakryla i skutecny nalez."""
        module = self._module()
        self.assertEqual(module.ALLOW_MARKER, "entropy-ok")
        source = Path(
            Path(__file__).resolve().parent.parent / ".githooks" / "lib" / "entropy_scan.py"
        ).read_text(encoding="utf-8")
        self.assertIn("if ALLOW_MARKER in line:", source)
