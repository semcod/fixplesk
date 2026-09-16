#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p test-results
chmod 0777 test-results
compose=(docker compose -f docker/compose.twin.yml)
cleanup() { "${compose[@]}" down --volumes --remove-orphans; }
trap cleanup EXIT
"${compose[@]}" config --quiet
"${compose[@]}" up --build --abort-on-container-exit --exit-code-from tests
