#!/usr/bin/env bash
# Linux measurements inside Docker (works from macOS too):
#
#   1. syscalls per datagram (`strace -c -f`) for rust-baseline and rust-optimized
#   2. latency/loss of both on Linux, and the effect of the socket buffer size
#
# Docker Desktop runs a Linux VM: absolute latencies are VM numbers and not comparable with the
# native macOS results. Syscall counts do not depend on the host.
#
#   bench/prepare.sh baseline       # creates the baseline worktree this script builds
#   bench/linux.sh                  # results in bench/results/linux/
#
# Env: IMAGE (rust:1-slim), SCENARIOS (unicast-small,broadcast-small,burst), REPS (3),
#      MODE (all | syscalls | perf | optlevel; `all` = syscalls + perf)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BASELINE="$ROOT/bench/.work/baseline"
IMAGE="${IMAGE:-rust:1-slim}"
SCENARIOS="${SCENARIOS:-unicast-small,broadcast-small,burst}"
REPS="${REPS:-3}"
MODE="${MODE:-all}"
OUT="$ROOT/bench/results/linux"
mkdir -p "$OUT"
case "$MODE" in all|syscalls) rm -f "$OUT"/strace-* "$OUT"/syscalls* ;; esac
[ -d "$BASELINE" ] || { echo "run bench/prepare.sh baseline first"; exit 1; }

docker run --rm --cap-add SYS_PTRACE \
  -v "$ROOT":/src:ro -v "$BASELINE":/baseline:ro -v "$OUT":/out \
  -v slp-cargo-registry:/usr/local/cargo/registry -v slp-target-linux-bench:/t \
  -e SCENARIOS="$SCENARIOS" -e REPS="$REPS" -e MODE="$MODE" \
  "$IMAGE" bash /src/bench/linux-inner.sh

[ "$MODE" = perf ] || [ "$MODE" = optlevel ] && exit 0

# ---- summary: syscalls per forwarded datagram --------------------------------------------------
# Denominator = datagrams the server really processed = deliveries seen by the receivers / fan-out
# (under strace the server is slow and the kernel may drop datagrams it never got to read).
{
  echo "| scenario | target | datagrams processed | total syscalls | recv (recvfrom/recvmmsg) | send (sendto/sendmmsg) | epoll_wait | futex | total / datagram |"
  echo "|---|---|---:|---:|---:|---:|---:|---:|---:|"
  for sc in ${SCENARIOS//,/ }; do
    awk '
      /"fanout"/             { gsub(/[^0-9]/, "", $2); fan = $2 }
      /"hello_packets"/      { gsub(/[^0-9]/, "", $2); hello = $2 }
      /"received_deliveries"/ { gsub(/[^0-9]/, "", $2); recv = $2 }
      /"target"/             { gsub(/[",]/, "", $2); printf "%s %d\n", $2, recv / fan + hello }
    ' "$OUT/syscalls-$sc.json" | while read -r target n; do
      kind=$([ "$target" = rust-baseline ] && echo base || echo opt)
      awk -v sc="$sc" -v tgt="$target" -v n="$n" '
        $NF == "total"        { total = $4 }
        $NF ~ /^(recvfrom|recvmmsg|recvmsg)$/ { recv += $4 }
        $NF ~ /^(sendto|sendmmsg|sendmsg)$/   { send += $4 }
        $NF ~ /^epoll_p?wait$/ { ep += $4 }
        $NF == "futex"        { fx += $4 }
        END { printf "| %s | %s | %d | %d | %d | %d | %d | %d | %.2f |\n", sc, tgt, n, total, recv, send, ep, fx, total / n }
      ' "$OUT/strace-$kind-$sc.txt"
    done
  done
} > "$OUT/syscalls.md"
cat "$OUT/syscalls.md"
