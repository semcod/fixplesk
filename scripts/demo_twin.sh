#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v docker >/dev/null || { echo "Wymagany Docker i plugin Compose." >&2; exit 2; }
compose=(docker compose -f docker/compose.demo.yml)
cleanup() { "${compose[@]}" down --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT
"${compose[@]}" build
"${compose[@]}" run --rm demo
