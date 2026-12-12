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

## Experiments behind the defaults

All numbers: median of 3 runs. Raw data is in `bench/results/`. macOS = Apple silicon, loopback;
Linux = Docker Desktop VM (`bench/linux.sh`), so only ratios, not absolute values, are comparable.

| Question                                                               | Result                                                                                                                                                                                                                                                                                                        | Decision                                                                                                                                               |
| ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Socket buffer size (`results/buffers.json`, `results/linux/perf.json`) | No loss difference between the OS default and 1-4 MiB below saturation on macOS. Saturated, queueing delay grows with the buffer: p50 27 ms (OS) / 37 ms (1 MiB) / 81 ms (2 MiB) / 150 ms (4 MiB). On Linux (default ~208 KiB) the burst scenario lost 0.57 % with the OS default and 0 % with 1 MiB or more. | 1 MiB                                                                                                                                                  |
| Worker threads (`results/runtime.json`)                                | 0, 1 and 2 threads are indistinguishable in latency; 8 threads is worse (p99 and CPU, up to +50 % CPU under the monitor flood).                                                                                                                                                                               | 2 (isolates TLS handshakes and monitor work from the receive task; this reason is **not measured**, the HTTP backend in `auth-inflight` is plain HTTP) |
| opt-level (`results/opt-level.json`, `results/linux/opt-level.json`)   | `z` -> `2`: 3-7 % less CPU per packet (macOS and Linux), +3-4 % saturation throughput on Linux, binary +0.5 MB. `3` is equal to `2`. LTO off: binary +25 %.                                                                                                                                                   | `2`, LTO, 1 codegen unit                                                                                                                               |
| Hasher (`bench/hashbench`)                                             | ahash lookups are ~7 ns faster than SipHash (peer 11.6 vs 4.0 ns, IP cache 6.7 vs 2.6 ns), i.e. ~0.2 % of the 6 µs spent per packet.                                                                                                                                                                          | keep std SipHash (HashDoS resistance, no extra dependency)                                                                                             |
| HTTP auth as a feature                                                 | reqwest + hyper + rustls are 1.56 MB of a 2.81 MB binary.                                                                                                                                                                                                                                                     | optional feature `http-auth`, on by default                                                                                                            |
| Docker image                                                           | alpine + CA bundle 19.2 MB; `scratch` 4.9 MB (the binary is static and carries webpki roots). The original image was 18.5 MB.                                                                                                                                                                                 | `scratch`                                                                                                                                              |

## Burst / broadcast p50 on macOS: not a regression

The first full run showed a higher p50 for the optimized server in `burst` (391 vs 335 us) and
`broadcast-large` (2403 vs 2017 us). Re-measured with 5-7 repetitions in the same session
(`results/p50-investigation.json`, `results/p50-rounds.json`):

| Scenario        | rust-baseline | rust-optimized |
| --------------- | ------------: | -------------: |
| broadcast-large |       2246 us |        2198 us |
| burst           |        353 us |         396 us |
| burst (again)   |        387 us |         386 us |

- The _baseline's_ burst p50 itself moved between 335 and 387 us across runs, so a 40 us difference
  is within the machine's drift (no CPU pinning on macOS), not a code effect.
- Worker threads (0 / 2 / 8) and removing the `MAX_ROUNDS` yield (`results/p50-rounds.json`) change nothing.
- In the final comparison both servers measure the same p50; the p99 improvement is unaffected.

## Not measured

- Windows: type-checks (`cargo check --target x86_64-pc-windows-gnu --no-default-features`) and
  runs in CI, but no benchmark was run there.
- Linux numbers come from a VM and from the commit before the `opt-level = 2` change; macOS numbers
  are from the final commit.
- Syscall counts on macOS (`dtruss` needs SIP disabled).
- The benefit of 2 worker threads under TLS load (see above).
