#!/usr/bin/env bash
# Runs inside the container started by bench/linux.sh. Not meant to be run directly.
set -euo pipefail

SCENARIOS="${SCENARIOS:-unicast-small,broadcast-small,burst}"
REPS="${REPS:-3}"
MODE="${MODE:-all}" # all | syscalls | perf | optlevel

apt-get update -qq >/dev/null
apt-get install -y -qq strace >/dev/null
echo "kernel: $(uname -sr)  cpus: $(nproc)  rustc: $(rustc --version)  strace: $(strace -V | head -1)" | tee /out/environment.txt

build() { (cd "$1" && CARGO_TARGET_DIR="$2" cargo build --release --quiet); }
build /baseline /t/base
build /src /t/opt
build /src/bench/loadgen /t/lg

# A fake repository root so slp-bench finds the binaries where it expects them.
F=/fake/bench/.work
mkdir -p $F/target-loadgen/release $F/target-baseline/release $F/target-optimized/release /fake/bench/results
ln -sf /t/lg/release/slp-loadgen $F/target-loadgen/release/slp-loadgen
BENCH=/t/lg/release/slp-bench

install_servers() { # $1 = strace | plain
  for kind in base opt; do
    local dir real
    dir=$([ $kind = base ] && echo target-baseline || echo target-optimized)
    real=/t/$kind/release/slpserver
    rm -f $F/$dir/release/slpserver
    if [ "$1" = strace ]; then
      # strace does not react to a SIGTERM aimed at itself, so the wrapper forwards the signal
      # to the traced server (which exits cleanly); strace then prints its summary and exits.
      cat > $F/$dir/release/slpserver <<WRAP
#!/bin/sh
strace -f -c -S calls -o "/out/strace-$kind-\$SLP_TAG.txt" $real "\$@" &
S=\$!
trap 'kill -TERM \$(cat /proc/\$S/task/\$S/children) 2>/dev/null' TERM
wait \$S
wait \$S
WRAP
      chmod +x $F/$dir/release/slpserver
    else
      ln -s $real $F/$dir/release/slpserver
    fi
  done
}

if [ "$MODE" = all ] || [ "$MODE" = syscalls ]; then
echo "== syscalls (strace -c) =="
install_servers strace
for sc in ${SCENARIOS//,/ }; do
  SLP_TAG=$sc $BENCH run --root /fake --label "syscalls-$sc" --targets rust-baseline,rust-optimized \
    --scenarios "$sc" --reps 1 --warmup 0 --duration 6 >/dev/null
  cp "/fake/bench/results/syscalls-$sc.json" /out/
done
fi

if [ "$MODE" = all ] || [ "$MODE" = perf ]; then
echo "== latency / loss / buffer sizes (no strace) =="
install_servers plain
$BENCH run --root /fake --label perf --targets rust-baseline,rust-optimized \
  --variant "opt-buf-os=rust-optimized:--recv-buffer-kib 0 --send-buffer-kib 0" \
  --variant "opt-buf-4m=rust-optimized:--recv-buffer-kib 4096 --send-buffer-kib 4096" \
  --scenarios unicast-small,unicast-large,broadcast-large,burst,saturate --reps "$REPS" >/dev/null
cp /fake/bench/results/perf.json /out/
fi
if [ "$MODE" = optlevel ]; then
  echo "== opt-level z (shipped) vs 2 vs 3 =="
  for lvl in 2 3; do
    (cd /src && CARGO_PROFILE_RELEASE_OPT_LEVEL=$lvl CARGO_TARGET_DIR=/t/opt$lvl cargo build --release --quiet)
    mkdir -p $F/target-opt$lvl/release
    ln -sf /t/opt$lvl/release/slpserver $F/target-opt$lvl/release/slpserver
  done
  install_servers plain
  $BENCH run --root /fake --label opt-level --targets rust-optimized,rust-opt2,rust-opt3 \
    --scenarios unicast-large,broadcast-large,burst,saturate --reps "$REPS" >/dev/null
  cp /fake/bench/results/opt-level.json /out/
  ls -l /t/opt/release/slpserver /t/opt2/release/slpserver /t/opt3/release/slpserver | awk '{print $5, $9}' | tee /out/opt-level-sizes.txt
fi
echo done
