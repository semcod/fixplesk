#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v docker >/dev/null || { echo "Wymagany Docker i plugin Compose." >&2; exit 2; }
docker compose -f docker/compose.guard.yml build
docker compose -f docker/compose.guard.yml run --rm tests
