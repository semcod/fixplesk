#!/usr/bin/env bash
# Independent optional upstream compatibility check; requires network, git and Node >=22.
set -euo pipefail
cd "$(dirname "$0")/.."
ref="${1:-}"
[[ "$ref" =~ ^[0-9a-f]{40}$ ]] || { echo 'Pass a reviewed 40-character upstream commit SHA.' >&2; exit 2; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# Never execute arbitrary code from the main branch without the operator-supplied pin.
git clone --no-checkout https://github.com/uri-twin/uri-twin-plesk.git "$work/upstream"
git -C "$work/upstream" checkout --detach "$ref"
[[ "$(git -C "$work/upstream" rev-parse HEAD)" == "$ref" ]]
(cd "$work/upstream" && npm ci --ignore-scripts && npm test)
mkdir -p test-results
URI_TWIN_PATH="$work/upstream" node scripts/verify_uri_twin.mjs > test-results/uri-twin-contract.json
printf '%s\n' "$ref" > test-results/uri-twin-commit.txt
