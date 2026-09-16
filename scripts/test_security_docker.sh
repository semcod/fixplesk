#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v docker >/dev/null || { echo "Brak Docker; testy kontenerowe NIE wykonane." >&2; exit 2; }
mkdir -p test-results
compose=(docker compose -f docker/compose.security.yml)
trap '"${compose[@]}" down --remove-orphans >/dev/null 2>&1 || true' EXIT
"${compose[@]}" build
"${compose[@]}" up --abort-on-container-exit --exit-code-from tests 2>&1 | tee test-results/security-docker.txt
