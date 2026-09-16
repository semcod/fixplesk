#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p test-results
compose=(docker compose -f docker/compose.wordpress.yml)
# Destroys ONLY the named laboratory volumes on exit, never a production mount.
cleanup() { "${compose[@]}" down --volumes --remove-orphans; }
trap cleanup EXIT
"${compose[@]}" config --quiet
"${compose[@]}" build wordpress
"${compose[@]}" up -d --wait --wait-timeout 180 database wordpress
"${compose[@]}" exec -T wordpress bash /app/lab/wordpress/bootstrap.sh
status=0
"${compose[@]}" exec -T -e FIXPLESK_REAL_WORDPRESS=1 wordpress \
  /opt/fixplesk-venv/bin/python -m pytest /app/tests/e2e/test_real_wordpress.py -q \
  --junitxml=/tmp/wordpress-results.xml || status=$?
"${compose[@]}" cp wordpress:/tmp/wordpress-results.xml test-results/wordpress-results.xml
"${compose[@]}" images > test-results/wordpress-images.txt
exit "$status"
