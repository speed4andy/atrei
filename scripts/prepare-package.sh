#!/usr/bin/env bash
# Copy generated assets into the Python package so wheels and sdists are self-contained:
#   src/atrei/webui/          built React console (served by `atrei serve` without extra setup)
#   src/atrei/runtime_assets/ Dockerfiles + worker files + project metadata for `atrei runtime build`
# Run after `(cd web && npm run build)`. Both directories are gitignored and generated fresh.
set -euo pipefail
cd "$(dirname "$0")/.."

if [ ! -f web/dist/index.html ]; then
  echo "web/dist/index.html is missing; run (cd web && npm ci && npm run build) first." >&2
  exit 1
fi

rm -rf src/atrei/webui src/atrei/runtime_assets
mkdir -p src/atrei/webui src/atrei/runtime_assets/docker
cp -R web/dist/. src/atrei/webui/
cp -R docker/. src/atrei/runtime_assets/docker/
cp pyproject.toml README.md LICENSE src/atrei/runtime_assets/
echo "Prepared package assets: $(find src/atrei/webui -type f | wc -l | tr -d ' ') console files," \
     "$(find src/atrei/runtime_assets -type f | wc -l | tr -d ' ') runtime asset files"
