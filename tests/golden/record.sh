#!/usr/bin/env bash
# Re-record tests/golden/differential.json from the reference (Node.js) server.
#
# Needs git, node and npm. The reference is pinned to a commit of the upstream repository, so the
# golden file always says which server it describes.
#
#   tests/golden/record.sh
set -euo pipefail

UPSTREAM_SHA="${UPSTREAM_SHA:-1be20e1905f6ed2b2136f29f0c5aa66f2f8de04e}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

# bench/prepare.sh already knows how to fetch and build the pinned reference.
"$ROOT/bench/prepare.sh" upstream

SLP_REFERENCE_MAIN="$ROOT/bench/.work/upstream/server/dist/main.js" \
SLP_GOLDEN_OUT="$ROOT/tests/golden/differential.json" \
SLP_REFERENCE_SOURCE="https://github.com/spacemeowx2/switch-lan-play @ $UPSTREAM_SHA (node $(node -v))" \
  cargo test --manifest-path "$ROOT/Cargo.toml" --test differential record_reference -- --ignored --nocapture

echo "wrote tests/golden/differential.json"
