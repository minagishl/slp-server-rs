//! Benchmark orchestrator: runs relay servers against `slp-loadgen` and records results.
//!
//! Every run starts a *fresh* server process, drives one scenario, stops the server and reads its
//! resource usage from `wait4(2)` (user/sys CPU, peak RSS, context switches).
//!
//! ```text
//! slp-bench run --label baseline --targets node,rust-baseline,floor --reps 3
//! slp-bench run --label optimized --targets rust-optimized
//! slp-bench run --alloc --label alloc --targets rust-baseline,rust-optimized   # heap allocation counts
//! slp-bench report bench/results/baseline.json bench/results/optimized.json
//! ```
//!
//! Run it from the repository root after `bench/prepare.sh`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

#[derive(Parser)]
#[command(about = "SLP relay benchmark orchestrator")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Run(RunArgs),
    /// Render result files as Markdown tables (median of repetitions).
    Report {
        files: Vec<PathBuf>,
    },
}

#[derive(Parser, Clone)]
struct RunArgs {
    #[arg(long, default_value = "run")]
    label: String,
    #[arg(long, default_value = "node,rust-baseline,floor")]
    targets: String,
    #[arg(long)]
    scenarios: Option<String>,
    #[arg(long, default_value_t = 3)]
    reps: usize,
    #[arg(long, default_value_t = 2.0)]
    warmup: f64,
    #[arg(long, default_value_t = 8.0)]
    duration: f64,
    /// Keep finished runs already stored under the label.
    #[arg(long)]
    resume: bool,
    /// Use the `*-alloc` binaries and report heap allocation counts.
    #[arg(long)]
    alloc: bool,
    /// Extra server arguments: `label=--flag value` (repeatable).
    #[arg(long = "server-args")]
    server_args: Vec<String>,
    /// Named variant: `name=target:extra args`, e.g. `current-thread=rust-optimized:--worker-threads 0`.
    #[arg(long)]
    variant: Vec<String>,
    /// Repository root (contains `bench/.work`).
    #[arg(long, default_value = ".")]
    root: PathBuf,
}

struct Scenario {
    name: &'static str,
    note: &'static str,
    args: &'static [&'static str],
    needs_auth: bool,
    needs_http: bool,
}

const SCENARIOS: &[Scenario] = &[
    Scenario { name: "unicast-small", note: "8 clients, 4 pairs, 1000 pps each", needs_auth: false, needs_http: false,
        args: &["--scenario", "unicast", "--clients", "8", "--pps", "1000"] },
    Scenario { name: "unicast-large", note: "1000 clients, 500 pairs, 20 pps each", needs_auth: false, needs_http: false,
        args: &["--scenario", "unicast", "--clients", "1000", "--pps", "20"] },
    Scenario { name: "broadcast-small", note: "8 clients, 2 senders x 500 pps -> 7 receivers each", needs_auth: false, needs_http: false,
        args: &["--scenario", "broadcast", "--clients", "8", "--senders", "2", "--pps", "500"] },
    Scenario { name: "broadcast-large", note: "500 clients, 2 senders x 50 pps -> 499 receivers each", needs_auth: false, needs_http: false,
        args: &["--scenario", "broadcast", "--clients", "500", "--senders", "2", "--pps", "50"] },
    Scenario { name: "burst", note: "64 clients, 32-packet bursts every 100 ms (staggered)", needs_auth: false, needs_http: false,
        args: &["--scenario", "burst", "--clients", "64", "--burst", "32", "--burst-interval-ms", "100"] },
    Scenario { name: "saturate", note: "8 clients, unpaced senders (maximum forwarding rate)", needs_auth: false, needs_http: false,
        args: &["--scenario", "saturate", "--clients", "8"] },
    Scenario { name: "auth-inflight", note: "16 players at 200 pps while 20 new players/s log in via an HTTP backend with 100 ms latency",
        needs_auth: true, needs_http: false,
        args: &["--scenario", "auth", "--clients", "16", "--pps", "200", "--auth-delay-ms", "100", "--joins-per-sec", "20"] },
    Scenario { name: "monitor-flood", note: "unicast-small + 32 concurrent HTTP /info clients", needs_auth: false, needs_http: true,
        args: &["--scenario", "unicast", "--clients", "8", "--pps", "1000", "--http-flood", "32"] },
];

const ORDER: &[&str] = &["node", "rust-baseline", "rust-optimized", "floor"];
const AUTH_PORT: u16 = 28080;

/// Server command line for a target label (`{port}` substituted).
fn target_argv(root: &Path, target: &str, port: u16) -> Option<Vec<String>> {
    let work = root.join("bench/.work");
    let rust = |dir: &str| {
        vec![
            work.join(dir)
                .join("release/slpserver")
                .display()
                .to_string(),
            "--port".into(),
            port.to_string(),
        ]
    };
    Some(match target {
        "node" => vec![
            "node".into(),
            work.join("upstream/server/dist/main.js")
                .display()
                .to_string(),
            "--port".into(),
            port.to_string(),
        ],
        "rust-baseline" => rust("target-baseline"),
        "rust-baseline-alloc" => rust("target-baseline-alloc"),
        "rust-optimized" => rust("target-optimized"),
        "rust-optimized-alloc" => rust("target-optimized-alloc"),
        // Any other `rust-<name>` runs `bench/.work/target-<name>/release/slpserver`, so build
        // variants (e.g. other opt-levels) can be compared without touching this table.
        t if t.starts_with("rust-") && t.len() > 5 => rust(&format!("target-{}", &t[5..])),
        "floor" => vec![
            loadgen_path(root).display().to_string(),
            "--reflector".into(),
            "--port".into(),
            port.to_string(),
        ],
        _ => return None,
    })
}

fn loadgen_path(root: &Path) -> PathBuf {
    root.join("bench/.work/target-loadgen/release/slp-loadgen")
}

fn sh(cmd: &str) -> Option<String> {
    let out = Command::new("sh")
        .arg("-c")
        .arg(cmd)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
}

fn environment(args: &RunArgs) -> Value {
    let r = args.root.display();
    let mut env = json!({
        "date": sh("date +%Y-%m-%dT%H:%M:%S%z"),
        "uname": sh("uname -a"),
        "machine": sh("uname -m"),
        "cpu_count": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        "rustc": sh("rustc -V"),
        "node": sh("node -v"),
        "git_head": sh(&format!("git -C {r} rev-parse HEAD")),
        "git_dirty": sh(&format!("git -C {r} status --porcelain -- src Cargo.toml Cargo.lock")).is_some(),
        "baseline_sha": sh(&format!("git -C {r}/bench/.work/baseline rev-parse HEAD")),
        "upstream_sha": sh(&format!("git -C {r}/bench/.work/upstream rev-parse HEAD")),
        "args": { "targets": args.targets, "reps": args.reps, "warmup": args.warmup, "duration": args.duration },
    });
    if cfg!(target_os = "macos") {
        env["cpu"] = json!(sh("sysctl -n machdep.cpu.brand_string"));
        env["memory_bytes"] = json!(sh("sysctl -n hw.memsize").and_then(|s| s.parse::<u64>().ok()));
        env["os"] = json!(sh(
            "echo $(sw_vers -productName) $(sw_vers -productVersion)"
        ));
    } else {
        env["cpu"] = json!(sh("grep -m1 'model name' /proc/cpuinfo | cut -d: -f2"));
        env["memory_bytes"] = json!(sh("grep MemTotal /proc/meminfo | awk '{print $2*1024}'")
            .and_then(|s| s.parse::<u64>().ok()));
        env["os"] = json!(sh("uname -sr"));
    }
    env
}

fn rss_kib(pid: u32) -> u64 {
    sh(&format!("ps -o rss= -p {pid}"))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn tv(t: libc::timeval) -> f64 {
    t.tv_sec as f64 + t.tv_usec as f64 / 1e6
}

fn parse_alloc(line: &str) -> Option<(u64, u64)> {
    let mut allocs = None;
    let mut bytes = None;
    for kv in line.split_whitespace().skip(1) {
        let (k, v) = kv.split_once('=')?;
        match k {
            "allocs" => allocs = v.parse().ok(),
            "bytes" => bytes = v.parse().ok(),
            _ => {}
        }
    }
    Some((allocs?, bytes?))
}

fn wait_ready(port: u16, child: &mut std::process::Child, no_http: bool) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok(Some(st)) = child.try_wait() {
            return Err(format!("server exited early: {st}"));
        }
        if no_http {
            std::thread::sleep(Duration::from_millis(400));
            return Ok(());
        }
        if let Ok(mut s) = std::net::TcpStream::connect_timeout(
            &format!("127.0.0.1:{port}").parse().unwrap(),
            Duration::from_millis(300),
        ) {
            use std::io::Write;
            let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = s.write_all(b"GET /info HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            let mut buf = [0u8; 64];
            if s.read(&mut buf)
                .map(|n| buf[..n].starts_with(b"HTTP/1.1 200"))
                .unwrap_or(false)
            {
                return Ok(());
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("server did not become ready".into())
}

fn run_one(args: &RunArgs, target: &str, sc: &Scenario, port: u16, extra: &[String]) -> Value {
    let Some(mut argv) = target_argv(&args.root, target, port) else {
        return json!({"error": format!("unknown target {target}")});
    };
    argv.extend(extra.iter().cloned());
    let is_floor = target == "floor";
    if sc.needs_auth {
        argv.push("--httpAuth".into());
        argv.push(format!("http://127.0.0.1:{AUTH_PORT}/auth"));
    }
    let log_path =
        std::env::temp_dir().join(format!("slp-bench-{}-{port}.log", std::process::id()));
    let log = fs::File::create(&log_path).expect("log file");
    let spawned = Instant::now();
    let mut child = match Command::new(&argv[0])
        .args(&argv[1..])
        .env("RUST_LOG", "warn")
        .stdout(Stdio::null())
        .stderr(log)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return json!({"error": format!("spawn {}: {e}", argv[0]), "argv": argv}),
    };
    let pid = child.id();
    if let Err(e) = wait_ready(port, &mut child, is_floor) {
        let _ = child.kill();
        let _ = child.wait();
        return json!({"error": e, "argv": argv});
    }

    // RSS sampler.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut v = Vec::new();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                v.push(rss_kib(pid));
                std::thread::sleep(Duration::from_millis(250));
            }
            v
        })
    };

    let is_alloc = target.ends_with("-alloc");
    let signal = |sig: libc::c_int| unsafe {
        libc::kill(pid as libc::pid_t, sig);
    };
    if is_alloc {
        signal(libc::SIGUSR1);
        std::thread::sleep(Duration::from_millis(300));
    }

    let mut lg = Command::new(loadgen_path(&args.root));
    lg.args([
        "--target",
        &format!("127.0.0.1:{port}"),
        "--warmup",
        &args.warmup.to_string(),
        "--duration",
        &args.duration.to_string(),
    ])
    .args(sc.args);
    if sc.needs_auth {
        lg.args(["--auth-listen", &format!("127.0.0.1:{AUTH_PORT}")]);
    }
    let output = lg.output();

    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let rss_samples = sampler.join().unwrap_or_default();
    if is_alloc {
        signal(libc::SIGUSR1);
        std::thread::sleep(Duration::from_millis(300));
    }
    signal(libc::SIGTERM);
    // Reap with wait4 to obtain the child's rusage.
    let mut status: libc::c_int = 0;
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    let reaped = unsafe { libc::wait4(pid as libc::pid_t, &mut status, 0, &mut ru) };
    std::mem::forget(child);
    let wall = spawned.elapsed().as_secs_f64();
    let stderr_text = fs::read_to_string(&log_path).unwrap_or_default();
    let _ = fs::remove_file(&log_path);

    let output = match output {
        Ok(o) if o.status.success() => o,
        Ok(o) => {
            return json!({"error": "loadgen failed", "stderr": String::from_utf8_lossy(&o.stderr)})
        }
        Err(e) => return json!({"error": format!("loadgen: {e}")}),
    };
    let mut out: Value = match serde_json::from_slice(&output.stdout) {
        Ok(v) => v,
        Err(e) => return json!({"error": format!("loadgen output: {e}")}),
    };

    if reaped == pid as libc::pid_t {
        // ru_maxrss: bytes on macOS, KiB elsewhere.
        let rss_scale = if cfg!(target_os = "macos") {
            1.0
        } else {
            1024.0
        };
        let cpu = tv(ru.ru_utime) + tv(ru.ru_stime);
        let mut samples = rss_samples.clone();
        samples.sort_unstable();
        let deliveries = out["received_deliveries"].as_u64().unwrap_or(0)
            + out["sent_total"].as_u64().unwrap_or(0);
        out["server"] = json!({
            "cpu_user_s": tv(ru.ru_utime), "cpu_sys_s": tv(ru.ru_stime), "cpu_s": cpu,
            "wall_s": wall, "cpu_pct_of_one_core": 100.0 * cpu / wall,
            "peak_rss_mib": ru.ru_maxrss as f64 * rss_scale / 1048576.0,
            "rss_sampled_median_mib": samples.get(samples.len() / 2).map(|k| *k as f64 / 1024.0),
            "voluntary_ctx_switches": ru.ru_nvcsw, "involuntary_ctx_switches": ru.ru_nivcsw,
            "cpu_us_per_delivery": 1e6 * cpu / deliveries.max(1) as f64,
        });
    }
    let lines: Vec<&str> = stderr_text
        .lines()
        // The baseline server prints its in-place stats line without a newline, so the marker
        // may follow other text on the same line.
        .filter_map(|l| l.find("ALLOC_STATS").map(|i| &l[i..]))
        .collect();
    if lines.len() >= 2 {
        if let (Some(a), Some(b)) = (parse_alloc(lines[0]), parse_alloc(lines[lines.len() - 1])) {
            let pk = out["sent_total"].as_u64().unwrap_or(0)
                + out["hello_packets"].as_u64().unwrap_or(0);
            out["alloc"] = json!({
                "allocs": b.0 - a.0, "bytes": b.1 - a.1, "packets_received_by_server": pk,
                "allocs_per_packet": (b.0 - a.0) as f64 / pk.max(1) as f64,
            });
        }
    }
    out["argv"] = json!(argv);
    out
}

fn run(args: RunArgs) {
    let results_dir = args.root.join("bench/results");
    fs::create_dir_all(&results_dir).unwrap();
    let out_path = results_dir.join(format!("{}.json", args.label));

    let mut extras: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for s in &args.server_args {
        if let Some((k, v)) = s.split_once('=') {
            extras.insert(k.into(), v.split_whitespace().map(String::from).collect());
        }
    }
    // (display name, real target, extra args)
    let mut runs: Vec<(String, String, Vec<String>)> = args
        .targets
        .split(',')
        .filter(|t| !t.is_empty())
        .map(|t| {
            (
                t.to_string(),
                t.to_string(),
                extras.get(t).cloned().unwrap_or_default(),
            )
        })
        .collect();
    for v in &args.variant {
        if let Some((name, rest)) = v.split_once('=') {
            let (tgt, ex) = rest.split_once(':').unwrap_or((rest, ""));
            runs.push((
                name.into(),
                tgt.into(),
                ex.split_whitespace().map(String::from).collect(),
            ));
        }
    }
    if args.alloc {
        runs = runs
            .into_iter()
            .filter(|(_, t, _)| !t.starts_with("node") && !t.starts_with("floor"))
            .map(|(n, t, e)| {
                let sfx = |s: String| {
                    if s.ends_with("-alloc") {
                        s
                    } else {
                        format!("{s}-alloc")
                    }
                };
                (sfx(n), sfx(t), e)
            })
            .collect();
    }

    let wanted: Option<HashSet<String>> = args
        .scenarios
        .as_ref()
        .map(|s| s.split(',').map(String::from).collect());

    let mut results = json!({"environment": environment(&args), "runs": []});
    let mut done: HashSet<(String, String, u64)> = HashSet::new();
    if args.resume {
        if let Ok(text) = fs::read_to_string(&out_path) {
            if let Ok(prev) = serde_json::from_str::<Value>(&text) {
                for r in prev["runs"].as_array().into_iter().flatten() {
                    if r.get("error").is_none() {
                        done.insert((
                            r["target"].as_str().unwrap_or("").into(),
                            r["scenario"].as_str().unwrap_or("").into(),
                            r["rep"].as_u64().unwrap_or(0),
                        ));
                    }
                }
                results = prev;
            }
        }
    }

    let mut port = 21000u16;
    for (name, tgt, extra) in &runs {
        for sc in SCENARIOS {
            if wanted.as_ref().is_some_and(|w| !w.contains(sc.name)) {
                continue;
            }
            if tgt == "floor" && (sc.needs_auth || sc.needs_http) {
                continue;
            }
            for rep in 0..args.reps {
                port += 1;
                if done.contains(&(name.clone(), sc.name.to_string(), rep as u64)) {
                    continue;
                }
                let mut r = run_one(&args, tgt, sc, port, extra);
                r["target"] = json!(name);
                r["scenario"] = json!(sc.name);
                r["rep"] = json!(rep);
                if let Some(e) = r.get("error") {
                    println!("{name:22} {:16} rep{rep} ERROR {e}", sc.name);
                } else {
                    let g = |p: &str| r["latency"][p].as_f64().unwrap_or(0.0);
                    println!(
                        "{name:22} {:16} rep{rep} pps={:9.0} loss={:6.2}% p50={:8.1} p99={:9.1} p99.9={:9.1}us cpu={:5.1}% rss={:6.1}MiB genlag99={:.0}us",
                        sc.name,
                        r["delivered_pps"].as_f64().unwrap_or(0.0),
                        r["loss_pct"].as_f64().unwrap_or(0.0),
                        g("p50_us"), g("p99_us"), g("p99_9_us"),
                        r["server"]["cpu_pct_of_one_core"].as_f64().unwrap_or(0.0),
                        r["server"]["peak_rss_mib"].as_f64().unwrap_or(0.0),
                        r["sender_lag"]["p99_us"].as_f64().unwrap_or(0.0),
                    );
                }
                results["runs"].as_array_mut().unwrap().push(r);
                fs::write(
                    &out_path,
                    serde_json::to_string_pretty(&results).unwrap() + "\n",
                )
                .unwrap();
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
    println!("saved {}", out_path.display());
}

// ---------------------------------------------------------------------------------------------
// report
// ---------------------------------------------------------------------------------------------

fn median(v: &mut [f64]) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    Some(if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    })
}

fn fmt(v: Option<f64>, nd: usize) -> String {
    match v {
        None => "-".into(),
        Some(x) if x.abs() >= 1000.0 => {
            let s = format!("{:.0}", x);
            let mut out = String::new();
            for (i, c) in s.chars().rev().enumerate() {
                if i > 0 && i % 3 == 0 && c != '-' {
                    out.push(',');
                }
                out.push(c);
            }
            out.chars().rev().collect()
        }
        Some(x) => format!("{x:.nd$}"),
    }
}

fn report(files: &[PathBuf]) {
    let mut runs: Vec<Value> = Vec::new();
    for f in files {
        let v: Value =
            serde_json::from_str(&fs::read_to_string(f).expect("read result file")).expect("parse");
        runs.extend(
            v["runs"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|r| r.get("error").is_none()),
        );
    }
    let mut groups: BTreeMap<(String, String), Vec<&Value>> = BTreeMap::new();
    for r in &runs {
        groups
            .entry((
                r["scenario"].as_str().unwrap_or("").into(),
                r["target"].as_str().unwrap_or("").into(),
            ))
            .or_default()
            .push(r);
    }
    let mut targets: Vec<String> = groups
        .keys()
        .map(|k| k.1.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    targets.sort_by_key(|t| (ORDER.iter().position(|o| o == t).unwrap_or(99), t.clone()));

    for sc in SCENARIOS {
        if !groups.keys().any(|k| k.0 == sc.name) {
            continue;
        }
        println!("#### {}\n\n{}\n", sc.name, sc.note);
        println!("| target | delivered pps | loss % | p50 µs | p95 µs | p99 µs (min–max) | p99.9 µs | jitter µs (mean) | CPU % | CPU µs/pkt | peak RSS MiB | ctx sw (vol/invol) | gen lag p99 µs |");
        println!("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
        for t in &targets {
            let Some(rs) = groups.get(&(sc.name.to_string(), t.clone())) else {
                continue;
            };
            let med = |f: &dyn Fn(&Value) -> Option<f64>| {
                median(&mut rs.iter().filter_map(|r| f(r)).collect::<Vec<f64>>())
            };
            let lat = |k: &'static str| move |r: &Value| r["latency"][k].as_f64();
            let srv = |k: &'static str| move |r: &Value| r["server"][k].as_f64();
            let p99: Vec<f64> = rs
                .iter()
                .filter_map(|r| r["latency"]["p99_us"].as_f64())
                .collect();
            let (lo, hi) = (
                p99.iter().cloned().fold(f64::MAX, f64::min),
                p99.iter().cloned().fold(0.0, f64::max),
            );
            let flag = if sc.name != "saturate"
                && rs
                    .iter()
                    .any(|r| r["sender_lag"]["p99_us"].as_f64().unwrap_or(0.0) > 1000.0)
            {
                " †"
            } else {
                ""
            };
            println!(
                "| {t}{flag} (n={}) | {} | {} | {} | {} | {} ({:.0}–{:.0}) | {} | {} | {} | {} | {} | {} / {} | {} |",
                rs.len(),
                fmt(med(&|r| r["delivered_pps"].as_f64()), 0),
                fmt(med(&|r| r["loss_pct"].as_f64()), 2),
                fmt(med(&lat("p50_us")), 1),
                fmt(med(&lat("p95_us")), 1),
                fmt(median(&mut p99.clone()), 1), lo, hi,
                fmt(med(&lat("p99_9_us")), 1),
                fmt(med(&|r| r["jitter"]["mean_us"].as_f64()), 1),
                fmt(med(&srv("cpu_pct_of_one_core")), 1),
                fmt(med(&srv("cpu_us_per_delivery")), 2),
                fmt(med(&srv("peak_rss_mib")), 1),
                fmt(med(&srv("voluntary_ctx_switches")), 0),
                fmt(med(&srv("involuntary_ctx_switches")), 0),
                fmt(med(&|r| r["sender_lag"]["p99_us"].as_f64()), 1),
            );
        }
        println!();
    }
    println!("† at least one repetition had generator send lag p99 > 1 ms; its tail latencies are not trustworthy (generator-limited, not server-limited).");

    // Heap allocations, if present.
    let alloc: Vec<&Value> = runs.iter().filter(|r| r.get("alloc").is_some()).collect();
    if !alloc.is_empty() {
        println!("\n#### heap allocations\n\n| target | scenario | allocations | per packet received |\n|---|---|---:|---:|");
        for r in alloc {
            println!(
                "| {} | {} | {} | {:.3} |",
                r["target"].as_str().unwrap_or(""),
                r["scenario"].as_str().unwrap_or(""),
                r["alloc"]["allocs"],
                r["alloc"]["allocs_per_packet"].as_f64().unwrap_or(0.0)
            );
        }
    }
}

fn main() {
    match Cli::parse().cmd {
        Cmd::Run(a) => run(a),
        Cmd::Report { files } => report(&files),
    }
}
