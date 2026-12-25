#!/usr/bin/env bash
# Publish ATREI to GitHub (speed4andy/atrei) with release vX.Y.Z and built artifacts.
# Prerequisites: `gh auth login` completed (repo + workflow scope), clean git tree, `./scripts/release.sh` run.
set -euo pipefail
cd "$(dirname "$0")/.."

REPO="speed4andy/atrei"
VERSION="$(uv run python -c 'import atrei; print(atrei.__version__)')"
TAG="v${VERSION}"

if ! gh auth status >/dev/null 2>&1; then
  echo "GitHub CLI is not authenticated. Run: gh auth login" >&2
  exit 1
fi
if [ -n "$(git status --porcelain)" ]; then
  echo "Working tree is not clean; commit your changes first." >&2
  exit 1
fi
for asset in "dist/atrei-${VERSION}-py3-none-any.whl" "dist/atrei-${VERSION}.tar.gz" "dist/atrei-web-${VERSION}.tar.gz" "dist/SHA256SUMS"; do
  if [ ! -f "$asset" ]; then
    echo "Missing ${asset}; run ./scripts/release.sh first." >&2
    exit 1
  fi
done

if git remote get-url origin >/dev/null 2>&1; then
  git remote set-url origin "https://github.com/${REPO}.git"
else
  git remote add origin "https://github.com/${REPO}.git"
fi

if [ "$(gh repo view "${REPO}" --json name -q .name 2>/dev/null || true)" != "atrei" ]; then
  gh repo create "${REPO}" --public \
    --description "ATREI — safe-by-default autonomous security assessment platform"
fi
git push -u origin main
git push --force origin refs/tags/"${TAG}"

if gh release view "${TAG}" --repo "${REPO}" >/dev/null 2>&1; then
  gh release upload "${TAG}" "dist/atrei-${VERSION}-py3-none-any.whl" "dist/atrei-${VERSION}.tar.gz" \
    "dist/atrei-web-${VERSION}.tar.gz" "dist/SHA256SUMS" --repo "${REPO}" --clobber
else
  gh release create "${TAG}" "dist/atrei-${VERSION}-py3-none-any.whl" "dist/atrei-${VERSION}.tar.gz" \
    "dist/atrei-web-${VERSION}.tar.gz" "dist/SHA256SUMS" --repo "${REPO}" \
    --title "ATREI ${VERSION}" --notes-file "docs/RELEASE_NOTES_${VERSION}.md"
fi
# Keep the release title and notes in sync with docs/RELEASE_NOTES_<version>.md on every publish.
gh release edit "${TAG}" --repo "${REPO}" --title "ATREI ${VERSION}" \
  --notes-file "docs/RELEASE_NOTES_${VERSION}.md"
echo "Published: https://github.com/${REPO} (release ${TAG})"
