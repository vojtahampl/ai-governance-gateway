#!/usr/bin/env python3
"""Real-identifier scan (G4) — stdlib only, BLOCK on any finding.

Nothing that identifies a real tenant, person, or organization may ever enter
this repository. This gate exists because the 2026-11-28 audit found a real
Entra tenant UPN hard-coded in tests/test_e2e_live.py and the contact e-mails of
three real VC funds in the demo MCP server — both e-mail/UPN shaped.

The scan therefore BLOCKS on any e-mail / UPN whose domain is not on the
reviewed synthetic allowlist below. The policy is DEFAULT-DENY: a new legitimate
synthetic domain must be added to ALLOWED_EMAIL_DOMAINS in a reviewed commit,
with a reason. A real address (e.g. anything@<realcompany>.com or a
*.onmicrosoft.com tenant UPN) is not on the list and fails the build.

Scope note: this gate deliberately checks e-mail / UPN addresses only, not bare
domain names. The gateway tree legitimately references many real infrastructure
and standards hosts (ghcr.io, login.microsoftonline.com, www.w3.org, ...) and
code tokens that look like domains (FastAPI's ``request.app``); a default-deny
bare-domain gate would need careful per-host curation and is tracked as a
follow-up. E-mail/UPN scanning covers exactly the class the audit flagged.

Modes:
  (default)   scan the git worktree (tracked files; falls back to a directory
              walk when git is unavailable)
  --staged    scan staged content (suitable for a pre-commit hook)
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

# DEFAULT-DENY e-mail/UPN domain allowlist. Every entry is a domain used only as
# a synthetic placeholder in this repository; extend only via a reviewed commit.
ALLOWED_EMAIL_DOMAINS: tuple[str, ...] = (
    # RFC 2606 reserved documentation domains.
    "example.com",
    "example.org",
    "example.net",
    # Conventional placeholder domains used across fixtures, docs and CI env.
    "test.com",
    "company.com",
    "company.cz",
    # Canonical fictional company ("ACME Corp") used by the demo MCP server and
    # the DLP/compliance fixtures.
    "acme.cz",
    # Synthetic adversary placeholder in the SSO tests (attacker@evil.com).
    "evil.com",
    # The git SSH clone host (git@github.com:...) in the demo onboarding doc.
    "github.com",
)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")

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
SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf",
    ".woff", ".woff2", ".zip", ".lock",
}


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.message}"


def _domain_allowed(domain: str) -> bool:
    domain = domain.lower().rstrip(".")
    return any(
        domain == entry or domain.endswith("." + entry)
        for entry in ALLOWED_EMAIL_DOMAINS
    )


def scan_text(text: str, path: str) -> list[Violation]:
    """Scan one text for real e-mail/UPN identifiers; return the violations found."""
    violations: list[Violation] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for match in EMAIL_RE.finditer(line):
            if not _domain_allowed(match.group(1)):
                message = f"e-mail/UPN outside synthetic domains: {match.group(0)}"
                violations.append(Violation(path, lineno, message))
    return violations


def _run_git(args: list[str]) -> str:
    return subprocess.run(
        ["git", *args], check=True, capture_output=True, text=True
    ).stdout


def _run_git_bytes(args: list[str]) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def _is_scannable(path: Path) -> bool:
    if path.suffix.lower() in SKIP_SUFFIXES:
        return False
    return not any(part in SKIP_DIR_PARTS for part in path.parts)


def _decode(data: bytes) -> str | None:
    if b"\0" in data[:8192]:
        return None  # binary
    return data.decode("utf-8", errors="replace")


def _worktree_files() -> list[Path]:
    try:
        output = _run_git(["ls-files", "-z"])
        files = [Path(p) for p in output.split("\0") if p]
    except (subprocess.CalledProcessError, FileNotFoundError):
        files = [p.relative_to(Path.cwd()) for p in Path.cwd().rglob("*") if p.is_file()]
    return [p for p in files if _is_scannable(p)]


def scan_worktree() -> list[Violation]:
    violations: list[Violation] = []
    for path in _worktree_files():
        if not path.is_file():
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
            data = _run_git_bytes(["show", f":{name}"])
        except subprocess.CalledProcessError:
            continue
        text = _decode(data)
        if text is not None:
            violations.extend(scan_text(text, name))
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--staged", action="store_true", help="scan staged content (pre-commit)"
    )
    args = parser.parse_args(argv)

    if args.staged:
        violations, label = scan_staged(), "staged content"
    else:
        violations, label = scan_worktree(), "worktree"

    if violations:
        print(f"identifier-scan: {len(violations)} finding(s) in {label}:", file=sys.stderr)
        for violation in violations:
            print(f"  {violation}", file=sys.stderr)
        print(
            "\nReplace with a synthetic value (e.g. @example.com), or — if this "
            "domain is genuinely a synthetic placeholder — add it to "
            "ALLOWED_EMAIL_DOMAINS in scripts/identifier_scan.py with a reason.",
            file=sys.stderr,
        )
        return 1
    print(f"identifier-scan: OK ({label})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
