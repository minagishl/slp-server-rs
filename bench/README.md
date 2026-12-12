# Benchmarks

Reproducible comparison of three relay servers under identical load:

| label            | what                                                                                                          |
| ---------------- | ------------------------------------------------------------------------------------------------------------- |
| `node`           | the original [spacemeowx2/switch-lan-play](https://github.com/spacemeowx2/switch-lan-play) server, pinned SHA |
| `rust-baseline`  | this repository before the optimization work (commit `c10cf8b`)                                               |
| `rust-optimized` | the current checkout                                                                                          |
| `floor`          | `slp-loadgen --reflector`: a minimal blocking single-thread relay, the best a plain relay can do on this host |

`floor` is not a competitor. It shows the loopback/OS floor and proves the generator itself is not
the bottleneck.

## Run

```bash
bench/prepare.sh                     # clone + build everything into bench/.work (needs git, node/npm, cargo)
B=bench/.work/target-loadgen/release/slp-bench
$B run --label baseline  --targets node,rust-baseline,floor --reps 3
$B run --label optimized --targets rust-optimized --reps 3
$B report bench/results/baseline.json bench/results/optimized.json
$B run --alloc --label alloc --targets rust-baseline,rust-optimized --scenarios unicast-small,broadcast-small --reps 1
```

Every repetition starts a **fresh server process**. `slp-bench` reads the server's resource usage from
`wait4(2)` after stopping it: user/system CPU, peak RSS and voluntary/involuntary context switches.

## Method

- **Load generator** (`bench/loadgen`): paced open-loop senders on dedicated threads (sleep for long gaps,
  spin for the last 3 ms: OS timers oversleep by milliseconds). Every datagram carries its send time; the
  receiver computes one-way latency on arrival from the same monotonic clock.
- **Timeline**: connect, (login), register LAN addresses, then `--warmup` seconds of traffic that is _not_
  measured, then `--duration` seconds that is, then a 1 s drain. Packets are classified by their send time.
- **Metrics**: delivered pps / Mbit/s, loss (`1 - received / (sent * fan-out)`), latency p50/p95/p99/p99.9/max,
  jitter (mean of `|latency[i] - latency[i-1]|` per sender→receiver flow, RFC 3550 style), server CPU,
  peak RSS, context switches, heap allocations (`--alloc`, see below).
- **Generator health**: `sender_lag` is the actual minus scheduled send time. If its p99 exceeds 1 ms the run is
  flagged `†` in the report: its tails reflect the generator, not the server. The generator's own CPU use is
  recorded too, and the `floor` target bounds what the host can do at all.
- **Heap allocations**: the server is built with `--features alloc-stats` (a counting global allocator);
  `slp-bench` sends `SIGUSR1` before and after the load and diffs the counters. The count covers connection setup
  and warm-up as well, so it is reported _per packet received by the server_.
- **Syscalls**: not measurable on macOS without disabling SIP (`dtruss`). `bench/linux-syscalls.sh` counts them
  on Linux with `strace -c` inside Docker.
- **Binary / image size**: `ls -l` of the stripped release binaries and `docker image ls`.

## Scenarios

`unicast-small`, `unicast-large`, `broadcast-small`, `broadcast-large`, `burst`, `saturate`,
`auth-inflight` (HTTP auth backend with 100 ms latency while new players log in), `monitor-flood`.
See `SCENARIOS` in `bench/loadgen/src/bin/slp-bench.rs` for exact parameters.

## Caveats

- Server and generator share one machine and talk over loopback; absolute numbers are not what you will see
  over a real network. Compare targets with each other, not with a production deployment.
- macOS has no CPU pinning, and Apple silicon schedules threads on performance or efficiency cores freely.
  Medians over repetitions and the min–max range are reported for that reason.
- Environment (hardware, OS, compiler, commit SHAs, arguments) is stored in each result file.
