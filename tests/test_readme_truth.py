"""README numbers are measured claims (revalidation K-02/TQ-06/BIZ-07).

The README's own promise is "every number is one command away from
verification" — and it still drifted twice (132→802→819→827 as tests grew).
This guard runs those commands in CI: a drifted README is now a failed
build, not a reviewer's luck.
"""

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")


def _claimed(pattern: str) -> int:
    match = re.search(pattern, README)
    assert match, f"README no longer contains a line matching {pattern!r}"
    return int(match.group(1))


def test_readme_test_count_matches_reality():
    out = subprocess.run(
        ["grep", "-rE", r"^\s*(async )?def test_", "tests/", "--include=*.py"],
        capture_output=True, text=True, cwd=ROOT,
    )
    real = len(out.stdout.splitlines())
    assert _claimed(r"Tests:\s+(\d+) test functions") == real, (
        f"README claims a different test count than measured ({real}) — "
        "update the Project stats block"
    )


def test_readme_test_file_count_matches_reality():
    real = len(list((ROOT / "tests").rglob("test_*.py")))
    assert _claimed(r"test functions in (\d+) files") == real


def test_readme_migration_count_matches_reality():
    real = len(list((ROOT / "migrations" / "versions").glob("*.py")))
    assert _claimed(r"Migrations:\s+(\d+) Alembic") == real


def test_readme_dlp_pattern_count_matches_reality():
    source = (ROOT / "app" / "dlp" / "patterns.py").read_text(encoding="utf-8")
    real = source.count("DlpPattern(")  # class def is "class DlpPattern:" — no paren
    assert _claimed(r"DLP patterns:\s+(\d+) in") == real


def test_readme_injection_pattern_count_matches_reality():
    source = (ROOT / "app" / "security" / "patterns.py").read_text(encoding="utf-8")
    real = source.count("InjectionPattern(")
    assert _claimed(r"Injection:\s+(\d+) pattern") == real
