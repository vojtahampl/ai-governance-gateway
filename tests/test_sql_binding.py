"""Hodnoty do SQL jdou vzdy vazanym parametrem, nikdy interpolaci.

CI melo `bandit -r app/ -ll -q --skip B608`, takze detekci SQL injection
**vypnulo v celem projektu** — vcetne mist, kde by nalez pravdivy byl. Nalezy nad
`app/api/v1/dashboard.py` falesne jsou, protoze `_where()` sklada klauzuli
z pevnych fragmentu a hodnoty vraci zvlast. Je to ale vlastnost, kterou je treba
MERIT, ne tvrdit — jinak staci jedna zmena a vyjimka kryje skutecnou diru.

Stdlib only.
"""

import ast
import re
import unittest
from datetime import datetime, timezone
from pathlib import Path

from app.api.v1.dashboard import _where
from app.retention.purge import _PURGEABLE_TABLES

ROOT = Path(__file__).resolve().parent.parent

HOSTILE = "'; DROP TABLE audit_records; --"


class TestWhereClauseBinding(unittest.TestCase):
    def _build(self, **kw):
        base = dict(
            from_date=datetime(2026, 1, 1, tzinfo=timezone.utc),
            to_date=datetime(2026, 2, 1, tzinfo=timezone.utc),
            provider=None, model=None, status=None,
        )
        base.update(kw)
        return _where(**base)

    def test_hostile_values_never_reach_the_clause(self):
        for field in ("provider", "model", "status", "client_id", "user_email"):
            with self.subTest(field=field):
                clause, params = self._build(**{field: HOSTILE})
                self.assertNotIn("DROP TABLE", clause)
                self.assertNotIn(HOSTILE, clause)
                self.assertEqual(params.get(field), HOSTILE)

    def test_clause_contains_only_placeholders_and_literals(self):
        """Promenne casti klauzule musi byt vyhradne `:jmeno`."""
        clause, params = self._build(
            provider="openai", model="gpt-4o", status="success",
            client_id="c-1", user_email="a@example.com",
        )
        for name, value in params.items():
            self.assertIn(f":{name}", clause, f"parametr {name} neni v klauzuli vazany")
            self.assertNotIn(str(value), clause, f"hodnota {name} se dostala do SQL")

    def test_no_quote_characters_in_generated_clause(self):
        """Jediny apostrof v klauzuli patri pevnemu seznamu provideru."""
        clause, _ = self._build(provider=HOSTILE, model=HOSTILE)
        quoted = re.findall(r"'[^']*'", clause)
        self.assertEqual(quoted, ["'ollama-local'"], f"neocekavane literaly: {quoted}")

    def test_excluded_provider_is_not_bindable(self):
        """Vylouceny provider se nesmi dat vratit do dotazu parametrem."""
        clause, params = self._build(provider="ollama-local")
        self.assertNotIn("provider", params)


class TestPurgeTableNames(unittest.TestCase):
    def test_table_names_are_plain_identifiers(self):
        """Prorez interpoluje jmeno tabulky, takze ten seznam musi byt pevny."""
        for table, column in _PURGEABLE_TABLES.items():
            with self.subTest(table=table):
                self.assertRegex(table, r"^[a-z_][a-z0-9_]*$")
                self.assertRegex(column, r"^[a-z_][a-z0-9_]*$")

    def test_purge_binds_the_cutoff(self):
        import inspect

        from app.retention import purge

        source = inspect.getsource(purge._run_purge_cycle)
        # Komentare se musi odfiltrovat: vysvetluji prave to stare chovani, takze
        # by test selhal na vlastni dokumentaci.
        code = "\n".join(
            line for line in source.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertIn(":cutoff", code)
        self.assertNotIn("CURRENT_TIMESTAMP", code)


class TestNosecIsAlwaysJustified(unittest.TestCase):
    """Vyjimka bez duvodu je totez jako vypnuta kontrola."""

    def test_every_nosec_carries_a_reason(self):
        bare = []
        for path in ROOT.joinpath("app").rglob("*.py"):
            for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), start=1
            ):
                if "# nosec" not in line:
                    continue
                reason = line.split("# nosec", 1)[1].strip()
                # Po id testu musi nasledovat text, ne konec radku.
                without_id = re.sub(r"^[A-Z]\d+\s*", "", reason)
                if len(without_id) < 15:
                    bare.append(f"{path.relative_to(ROOT)}:{number}")
        self.assertEqual(bare, [], f"nosec bez oduvodneni: {bare}")

    def test_no_sql_string_starts_with_a_comment(self):
        """Pojistka proti chybe, kterou jsem pri teto oprave udelal: `# nosec`
        vlozeny ZA `f\"\"\"` skonci uvnitr SQL dotazu."""
        offenders = []
        for path in ROOT.joinpath("app").rglob("*.py"):
            try:
                tree = ast.parse(path.read_text(encoding="utf-8"))
            except SyntaxError:  # pragma: no cover
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.JoinedStr):
                    continue
                parts = [v.value for v in node.values if isinstance(v, ast.Constant)]
                head = (parts[0] if parts else "").lstrip()
                if not head.startswith("#"):
                    continue
                # `#` na zacatku f-stringu je obvykle markdownovy nadpis
                # v generovanem reportu. Hledaji se jen SQL dotazy.
                body = " ".join(parts).upper()
                if any(kw in body for kw in ("SELECT ", "DELETE FROM", "INSERT INTO", "UPDATE ")):
                    offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
        self.assertEqual(offenders, [], f"komentar uvnitr f-stringu: {offenders}")
