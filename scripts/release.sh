#!/usr/bin/env bash
# Build release artifacts (Python wheel/sdist, web console bundle) and SHA-256 checksums in dist/.
# Usage: ./scripts/release.sh
set -euo pipefail
cd "$(dirname "$0")/.."

cleanup_assets() { rm -rf src/atrei/webui src/atrei/runtime_assets; }
trap cleanup_assets EXIT

echo "[1/6] Version"
VERSION="$(uv run python -c 'import atrei; print(atrei.__version__)')"
echo "      ATREI ${VERSION}"

echo "[2/6] Backend gates"
uv run ruff format --check src tests
uv run ruff check src tests
uv run mypy
uv run pytest -o addopts="" -q

echo "[3/6] Security self-test"
uv run pytest tests/test_security_selftest.py -o addopts="" -q

echo "[4/6] Web console (tests + production build)"
(cd web && npm test && npm run build)

echo "[5/6] Package assets (console + runtime Dockerfiles bundled into the Python package)"
./scripts/prepare-package.sh

echo "[6/6] Artifacts + SHA256SUMS"
rm -rf dist
mkdir -p dist
uv build --out-dir dist
tar -czf "dist/atrei-web-${VERSION}.tar.gz" -C web/dist .
(cd dist && shasum -a 256 ./* > SHA256SUMS)
ls -la dist
echo "Release artifacts for ATREI ${VERSION} are in dist/ (checksums in dist/SHA256SUMS)."
