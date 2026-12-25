#!/usr/bin/env bash
# Build the ATREI runtime images (worker sandbox and egress gateway).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

WORKER_TAG="${ATREI_WORKER_IMAGE:-atrei-worker:local}"
GATEWAY_TAG="${ATREI_GATEWAY_IMAGE:-atrei-gateway:local}"

echo "Building worker image  -> $WORKER_TAG"
docker build -f docker/worker/Dockerfile -t "$WORKER_TAG" .

echo "Building gateway image -> $GATEWAY_TAG"
docker build -f docker/gateway/Dockerfile -t "$GATEWAY_TAG" .

echo "Done. Check with: atrei runtime status"
