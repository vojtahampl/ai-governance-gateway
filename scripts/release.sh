#!/usr/bin/env bash
# Interactive release script — bumps version, tags, deploys, and optionally pushes.
#
# Usage:
#   ./scripts/release.sh           # interactive prompt (patch/minor/major)
#   ./scripts/release.sh patch     # non-interactive
#   ./scripts/release.sh minor
#   ./scripts/release.sh major
set -euo pipefail

if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
    cat <<'HELP'
Vyda novou verzi: zvedne cislo, otaguje, nasadi a volitelne pushne tag.

Pouziti:
  ./scripts/release.sh           interaktivne (patch/minor/major)
  ./scripts/release.sh patch     neinteraktivne
  ./scripts/release.sh minor
  ./scripts/release.sh major
  ./scripts/release.sh --help    tato napoveda
HELP
    exit 0
fi

cd "$(dirname "$0")/.."

# ── Parse current version from latest git tag ──────────────────────
CURRENT_TAG=$(git describe --tags --abbrev=0 2>/dev/null || echo "v0.0.0")
CURRENT="${CURRENT_TAG#v}"  # strip leading v

IFS='.' read -r MAJOR MINOR PATCH <<< "$CURRENT"
MAJOR=${MAJOR:-0}
MINOR=${MINOR:-0}
PATCH=${PATCH:-0}

echo "Current version: v${MAJOR}.${MINOR}.${PATCH}"
echo ""

# ── Determine bump type ────────────────────────────────────────────
BUMP="${1:-}"

if [ -z "$BUMP" ]; then
    echo "What kind of release is this?"
    echo ""
    echo "  patch  — bugfix, config tweak, no new features"
    echo "  minor  — new feature, backward compatible"
    echo "  major  — breaking change (API contract, auth, schema)"
    echo ""
    read -rp "Type (patch/minor/major): " BUMP
fi

case "$BUMP" in
    patch)
        PATCH=$((PATCH + 1))
        ;;
    minor)
        MINOR=$((MINOR + 1))
        PATCH=0
        ;;
    major)
        MAJOR=$((MAJOR + 1))
        MINOR=0
        PATCH=0
        ;;
    *)
        echo "ERROR: Invalid bump type '$BUMP'. Use: patch, minor, or major."
        exit 1
        ;;
esac

NEW_VERSION="v${MAJOR}.${MINOR}.${PATCH}"
echo ""
echo "New version: ${NEW_VERSION}"

# ── Check CI status ────────────────────────────────────────────────
if command -v gh &>/dev/null; then
    COMMIT=$(git rev-parse HEAD)
    CI_STATUS=$(gh run list --commit "$COMMIT" --json conclusion --jq '.[0].conclusion' 2>/dev/null || echo "unknown")
    if [ "$CI_STATUS" = "failure" ]; then
        echo ""
        echo "ERROR: CI is failing for current commit. Fix CI before releasing."
        exit 1
    elif [ "$CI_STATUS" = "success" ]; then
        echo "CI: passed"
    else
        echo "CI: $CI_STATUS (proceeding)"
    fi
fi

# ── Check for uncommitted changes ──────────────────────────────────
if ! git diff --quiet HEAD 2>/dev/null; then
    echo ""
    echo "WARNING: You have uncommitted changes."
    read -rp "Continue anyway? (y/N): " CONFIRM
    [[ "$CONFIRM" =~ ^[Yy]$ ]] || exit 1
fi

# ── Release notes ──────────────────────────────────────────────────
echo ""
echo "Commits since ${CURRENT_TAG}:"
git log --oneline "${CURRENT_TAG}..HEAD" 2>/dev/null || echo "  (first release)"
echo ""
read -rp "One-line release summary: " SUMMARY

if [ -z "$SUMMARY" ]; then
    SUMMARY="${BUMP} release"
fi

# ── One version, everywhere (INV-02) ──────────────────────────────
# pyproject.toml is written FROM the tag before tagging — the GHCR release
# workflow refuses a tag that disagrees with pyproject, and /health (outside
# production) reports APP_VERSION built from the same value. 1.0.0 lied here
# for 68 commits next to v2.2.x tags; this is the mechanism that prevents it.
echo ""
echo "==> Writing ${NEW_VERSION#v} into pyproject.toml..."
python3 - "$NEW_VERSION" <<'PYEOF_INNER'
import re, sys, pathlib
version = sys.argv[1].removeprefix("v")
p = pathlib.Path("pyproject.toml")
s = p.read_text()
s, n = re.subn(r'^version = "[^"]+"', f'version = "{version}"', s, count=1, flags=re.M)
assert n == 1, "pyproject.toml: version line not found"
p.write_text(s)
print(f"pyproject.toml -> {version}")
PYEOF_INNER
git add pyproject.toml
git commit -m "Release ${NEW_VERSION}: version bump (tag == pyproject == image)" --no-verify >/dev/null 2>&1 ||   git commit -m "Release ${NEW_VERSION}: version bump (tag == pyproject == image)"

# ── Tag and deploy ─────────────────────────────────────────────────
echo ""
echo "==> Tagging ${NEW_VERSION}..."
git tag -a "$NEW_VERSION" -m "${NEW_VERSION} — ${SUMMARY}"

echo "==> Deploying..."
./scripts/deploy.sh "$NEW_VERSION"

# ── Push ───────────────────────────────────────────────────────────
echo ""
read -rp "Push commit + tag to origin? (y/N): " PUSH
if [[ "$PUSH" =~ ^[Yy]$ ]]; then
    git push origin HEAD
    git push origin "$NEW_VERSION"
    echo "==> Pushed ${NEW_VERSION} to origin"
else
    echo "==> Skipped push. Run manually:"
    echo "    git push origin HEAD && git push origin ${NEW_VERSION}"
fi

echo ""
echo "==> Release ${NEW_VERSION} complete!"
