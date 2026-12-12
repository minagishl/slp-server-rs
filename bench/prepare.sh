#!/usr/bin/env bash
# Build every benchmark target into bench/.work (gitignored). Reproducible: all inputs are pinned.
#
#   upstream      spacemeowx2/switch-lan-play @ UPSTREAM_SHA (Node.js server, built with tsc)
#   baseline      this repository @ BASELINE_SHA (the Rust server before the optimization work)
#   baseline-alloc  baseline + the `alloc-stats` commit (heap allocation counter only)
#   optimized     the current checkout (HEAD + working tree)
#   optimized-alloc same, built with `--features alloc-stats`
#   loadgen       bench/loadgen
set -euo pipefail

UPSTREAM_SHA="${UPSTREAM_SHA:-1be20e1905f6ed2b2136f29f0c5aa66f2f8de04e}"
BASELINE_SHA="${BASELINE_SHA:-c10cf8b}"
ALLOC_COMMIT="${ALLOC_COMMIT:-$(git log --format=%h --grep='add alloc counting feature' -n1)}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$ROOT/bench/.work"
mkdir -p "$WORK"
cd "$ROOT"

what="${1:-all}"

build_upstream() {
  if [ ! -d "$WORK/upstream/.git" ]; then
    git clone -q https://github.com/spacemeowx2/switch-lan-play.git "$WORK/upstream"
  fi
  git -C "$WORK/upstream" checkout -q "$UPSTREAM_SHA"
  (cd "$WORK/upstream/server" && npm install --no-audit --no-fund >/dev/null 2>&1
   # tsc reports type errors from the 2018-era @types packages but still emits JS.
   npm run build >/dev/null 2>&1 || true
   test -f dist/main.js)
  echo "upstream: $(git -C "$WORK/upstream" rev-parse --short HEAD) node $(node -v)"
}

build_baseline() {
  if [ ! -d "$WORK/baseline" ]; then
    git worktree add --detach "$WORK/baseline" "$BASELINE_SHA" >/dev/null
  fi
  git -C "$WORK/baseline" checkout -q --detach "$BASELINE_SHA"
  git -C "$WORK/baseline" reset -q --hard "$BASELINE_SHA"
  (cd "$WORK/baseline" && cargo build --release --target-dir "$WORK/target-baseline" 2>&1 | tail -1)
  # Instrumented copy: baseline + only the allocation counter.
  if [ ! -d "$WORK/baseline-alloc" ]; then
    git worktree add --detach "$WORK/baseline-alloc" "$BASELINE_SHA" >/dev/null
  fi
  git -C "$WORK/baseline-alloc" checkout -q --detach "$BASELINE_SHA"
  git -C "$WORK/baseline-alloc" reset -q --hard "$BASELINE_SHA"
  git -C "$WORK/baseline-alloc" cherry-pick "$ALLOC_COMMIT" >/dev/null
  (cd "$WORK/baseline-alloc" && cargo build --release --features alloc-stats \
     --target-dir "$WORK/target-baseline-alloc" 2>&1 | tail -1)
}

build_optimized() {
  cargo build --release --target-dir "$WORK/target-optimized" 2>&1 | tail -1
  cargo build --release --features alloc-stats --target-dir "$WORK/target-optimized-alloc" 2>&1 | tail -1
}

build_loadgen() {
  (cd bench/loadgen && cargo build --release --target-dir "$WORK/target-loadgen" 2>&1 | tail -1)
}

case "$what" in
  upstream) build_upstream ;;
  baseline) build_baseline ;;
  optimized) build_optimized ;;
  loadgen) build_loadgen ;;
  all) build_upstream; build_baseline; build_optimized; build_loadgen ;;
  *) echo "usage: $0 [all|upstream|baseline|optimized|loadgen]"; exit 2 ;;
esac
