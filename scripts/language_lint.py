#!/usr/bin/env python3
"""Language lint for the gateway — stdlib only; adapted from agentspm (AK-10).

The gateway gives a deployer EVIDENCE MATERIAL (audit chain, DSAR/ROPA/DPIA
exports, breach register); it never certifies, proves or guarantees
regulatory outcomes, and the audit chain is tamper-EVIDENT, never
tamper-proof. Marketing drift toward those words is a trust bug, so the
words are machine-blocked.

Modes: default = whole worktree, ``--staged`` = staged content only.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

# (pattern, label) — case-insensitive.
PATTERNS: tuple[tuple[str, str], ...] = (
    (r"ensur\w*\s+compliance", "EN overclaim"),
    (r"guarantee\w*\s+compliance", "EN overclaim"),
    (r"proves?\s+compliance|proving\s+compliance|proof\s+of\s+compliance", "EN overclaim"),
    (r"certif\w*\s+compliance", "EN overclaim"),
    (r"(?:ai\s+act|gdpr|nis\s*2|dora)[\s-]+compliant\b", "EN overclaim (tooling supports compliance; it is not 'compliant')"),
    (r"tamper[\s_-]?proof", "EN overclaim (use tamper-evident)"),
    (r"fully\s+secure|zero\s+risk", "EN overclaim"),
    (r"zaji[s\u0161][t\u0165]uje\s+soulad|zajist[i\u00ed]\s+soulad|zaru[c\u010d]uje\s+soulad", "CS overclaim"),
    (r"prokazuje\s+soulad|certifikuje\s+soulad|garantuje\s+soulad", "CS overclaim"),
)
COMPILED = tuple((re.compile(pattern, re.IGNORECASE), label) for pattern, label in PATTERNS)

EXCLUDED_PREFIXES = ("docs/decisions/",)
EXCLUDED_PATHS = ("scripts/language_lint.py",)

SKIP_DIR_PARTS = {
    ".git",
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    "node_modules",
}
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".woff", ".woff2", ".zip"}


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.message}"


def is_excluded(relpath: str) -> bool:
    normalized = relpath.replace("\\", "/")
    if normalized in EXCLUDED_PATHS:
        return True
    return any(normalized.startswith(prefix) for prefix in EXCLUDED_PREFIXES)


def scan_text(text: str, path: str) -> list[Violation]:
    if is_excluded(path):
        return []
    violations: list[Violation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for regex, label in COMPILED:
            match = regex.search(line)
            if match:
                violations.append(
                    Violation(path, lineno, f"{label}: forbidden phrase {match.group(0)!r}")
                )
    return violations


def _is_scannable(path: Path) -> bool:
    if path.suffix.lower() in SKIP_SUFFIXES:
        return False
    return not any(part in SKIP_DIR_PARTS for part in path.parts)


def _decode(data: bytes) -> str | None:
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def _run_git(args: list[str]) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def scan_worktree() -> list[Violation]:
    try:
        names = [n for n in _run_git(["ls-files", "-z"]).split("\0") if n]
        files = [Path(n) for n in names]
    except (subprocess.CalledProcessError, FileNotFoundError):
        files = [p.relative_to(Path.cwd()) for p in Path.cwd().rglob("*") if p.is_file()]
    violations: list[Violation] = []
    for path in files:
        if not _is_scannable(path) or not path.is_file():
            continue
        text = _decode(path.read_bytes())
        if text is not None:
            violations.extend(scan_text(text, str(path)))
    return violations


def scan_staged() -> list[Violation]:
    violations: list[Violation] = []
    output = _run_git(["diff", "--cached", "--name-only", "--diff-filter=ACM", "-z"])
    for name in output.split("\0"):
        if not name or not _is_scannable(Path(name)):
            continue
        try:
            data = subprocess.run(
                ["git", "show", f":{name}"], check=True, capture_output=True
            ).stdout
        except subprocess.CalledProcessError:
            continue
        text = _decode(data)
        if text is not None:
            violations.extend(scan_text(text, name))
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--staged", action="store_true", help="scan staged content only")
    args = parser.parse_args(argv)

    violations = scan_staged() if args.staged else scan_worktree()
    if violations:
        print(f"language-lint: {len(violations)} finding(s):", file=sys.stderr)
        for violation in violations:
            print(f"  {violation}", file=sys.stderr)
        return 1
    print("language-lint: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
