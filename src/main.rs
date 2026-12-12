use std::net::IpAddr;
use std::sync::Arc;

use clap::Parser;
#[cfg(feature = "http-auth")]
use slp_server_rs::auth::HttpAuthProvider;
use slp_server_rs::auth::{AuthProvider, JsonAuthProvider, SimpleAuthProvider};
use slp_server_rs::monitor::{self, MonitorState};
use slp_server_rs::peer::{DEFAULT_MAX_IP_CACHE, DEFAULT_MAX_PEERS, DEFAULT_MAX_PENDING};
use slp_server_rs::udp::{BufferSizes, Listen, DEFAULT_BUFFER_BYTES};
use slp_server_rs::{ServerConfig, SlpServer};
use tracing_subscriber::EnvFilter;

#[cfg(feature = "alloc-stats")]
#[global_allocator]
static ALLOCATOR: slp_server_rs::alloc_stats::CountingAlloc =
    slp_server_rs::alloc_stats::CountingAlloc;

/// Worker threads of the async runtime (see bench/README.md for how this was chosen).
const DEFAULT_WORKER_THREADS: usize = 2;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Parser)]
#[command(
    name = "slpserver",
    version,
    about = "SLP Server (Rust) — lightweight rewrite of switch-lan-play server (protocol-compatible)"
)]
struct Args {
    /// UDP/TCP listen port (default: 11451)
    #[arg(long, default_value_t = 11451, env = "SLP_PORT")]
    port: u16,

    /// Simple auth as username:password
    #[arg(long = "simpleAuth", visible_alias = "simple-auth")]
    simple_auth: Option<String>,

    /// JSON user database path
    #[arg(long = "jsonAuth", visible_alias = "json-auth")]
    json_auth: Option<String>,

    /// HTTP auth provider URL
    #[arg(
        long = "httpAuth",
        visible_alias = "http-auth",
        env = "USE_HTTP_PROVIDER"
    )]
    http_auth: Option<String>,

    /// Address to listen on (default: 0.0.0.0, falling back to dual-stack `::`).
    /// `::` accepts IPv4 and IPv6 clients.
    #[arg(long, env = "SLP_LISTEN")]
    listen: Option<IpAddr>,

    /// UDP receive buffer to request, in KiB; 0 keeps the OS default. The OS may clamp it
    /// (Linux: net.core.rmem_max); the applied size is logged at startup.
    #[arg(long, default_value_t = DEFAULT_BUFFER_BYTES / 1024, env = "SLP_RECV_BUFFER_KIB")]
    recv_buffer_kib: usize,

    /// UDP send buffer to request, in KiB; 0 keeps the OS default.
    #[arg(long, default_value_t = DEFAULT_BUFFER_BYTES / 1024, env = "SLP_SEND_BUFFER_KIB")]
    send_buffer_kib: usize,

    /// Async runtime worker threads; 0 runs everything on one thread.
    #[arg(long, default_value_t = DEFAULT_WORKER_THREADS, env = "SLP_WORKER_THREADS")]
    worker_threads: usize,

    /// Maximum number of tracked peers
    #[arg(long, default_value_t = DEFAULT_MAX_PEERS, env = "SLP_MAX_PEERS")]
    max_peers: usize,

    /// Maximum number of peers waiting for authentication
    #[arg(long, default_value_t = DEFAULT_MAX_PENDING, env = "SLP_MAX_PENDING")]
    max_pending: usize,

    /// Maximum number of remembered LAN addresses
    #[arg(long, default_value_t = DEFAULT_MAX_IP_CACHE, env = "SLP_MAX_IP_CACHE")]
    max_ip_cache: usize,

    /// Also broadcast to peers that have not authenticated (reference server behaviour).
    /// Off by default: with auth enabled it exposes LAN traffic to anyone who can reach the port.
    #[arg(long, env = "SLP_LEGACY_UNAUTH_BROADCAST")]
    legacy_unauthenticated_broadcast: bool,
}

fn main() {
    let args = Args::parse();
    let mut builder = if args.worker_threads == 0 {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut b = tokio::runtime::Builder::new_multi_thread();
        b.worker_threads(args.worker_threads);
        b
    };
    let runtime = builder
        .enable_all()
        .build()
        .expect("failed to build the async runtime");
    runtime.block_on(run(args));
}

async fn run(args: Args) {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    #[cfg(feature = "alloc-stats")]
    slp_server_rs::alloc_stats::spawn_signal_reporter();

    let auth: Option<Arc<dyn AuthProvider>> = match build_auth(&args).await {
        Ok(a) => a,
        Err(e) => {
            eprintln!("auth setup failed: {e}");
            std::process::exit(1);
        }
    };

    let monitor_state = MonitorState::new(VERSION);
    let server = match SlpServer::bind_with(
        ServerConfig {
            port: args.port,
            listen: args.listen.map_or(Listen::Auto, Listen::Addr),
            buffers: BufferSizes {
                recv: kib(args.recv_buffer_kib),
                send: kib(args.send_buffer_kib),
            },
            max_peers: args.max_peers,
            max_pending: args.max_pending,
            max_ip_cache: args.max_ip_cache,
            legacy_unauthenticated_broadcast: args.legacy_unauthenticated_broadcast,
            ..ServerConfig::default()
        },
        auth,
        Arc::clone(&monitor_state),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to bind UDP :{}: {e}", args.port);
            std::process::exit(1);
        }
    };

    let mon_port = args.port;
    tokio::spawn(async move {
        if let Err(e) = monitor::serve(mon_port, monitor_state).await {
            eprintln!("monitor server error: {e}");
        }
    });

    eprintln!(
        "SLP Server (Rust) v{VERSION} listening on UDP :{}",
        args.port
    );
    let applied = server.applied_buffers();
    eprintln!(
        "socket buffers: recv={} KiB, send={} KiB (as reported by the OS)",
        applied.recv / 1024,
        applied.send / 1024
    );

    let running = Arc::clone(&server);
    tokio::spawn(async move {
        running.run().await;
    });

    shutdown_signal().await;
    eprintln!("\nshutting down");
}

fn kib(n: usize) -> Option<usize> {
    (n > 0).then(|| n.saturating_mul(1024))
}

async fn build_auth(args: &Args) -> Result<Option<Arc<dyn AuthProvider>>, String> {
    if let Some(url) = &args.http_auth {
        #[cfg(feature = "http-auth")]
        {
            // The query string may carry an API key: log the endpoint only.
            let shown = url.split('?').next().unwrap_or(url);
            eprintln!("using HttpAuthProvider url: {shown}");
            return Ok(Some(Arc::new(HttpAuthProvider::new(url.clone()))));
        }
        #[cfg(not(feature = "http-auth"))]
        return Err(format!(
            "--httpAuth {url:?}: this build has no HTTP auth support (rebuild with the `http-auth` feature)"
        ));
    }
    if let Some(path) = &args.json_auth {
        eprintln!("using JsonAuthProvider file: {path}");
        let p = JsonAuthProvider::open(path).await?;
        return Ok(Some(Arc::new(p)));
    }
    if let Some(pair) = &args.simple_auth {
        let p = SimpleAuthProvider::from_pair(pair)?;
        let username = pair.split_once(':').map(|(u, _)| u).unwrap_or("");
        eprintln!("using simple auth with username={username}");
        return Ok(Some(Arc::new(p)));
    }
    Ok(None)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
