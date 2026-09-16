#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p test-results
compose=(docker compose -f docker/compose.twin.yml)
cleanup() { "${compose[@]}" down --volumes --remove-orphans; }
trap cleanup EXIT
"${compose[@]}" config --quiet
status=0
"${compose[@]}" up --build --abort-on-container-exit --exit-code-from tests || status=$?
"${compose[@]}" cp tests:/reports/twin-suite.xml test-results/twin-suite.xml 2>/dev/null || true
"${compose[@]}" cp tests:/reports/twin-coverage.json test-results/twin-coverage.json 2>/dev/null || true
exit "$status"
