# SLP Server (Rust)

Lightweight rewrite of the [switch-lan-play](https://github.com/spacemeowx2/switch-lan-play) **server**, fully compatible with official `lan-play` clients.

```mermaid
flowchart LR
  Switch["Nintendo Switch"]
  PC["PC<br/>lan-play"]
  Net["Internet"]
  Srv["SLP Server (Rust)<br/>UDP :11451"]

  Switch -->|"ARP / IPv4"| PC
  PC -->|"LAN packets"| Srv
  PC --- Net
  Srv --- Net
```

## Features

- Protocol-compatible with spacemeowx2/switch-lan-play (`KEEPALIVE` / `IPV4` / `PING` / `IPV4_FRAG` / `AUTH_ME` / `INFO`)
- IPv4 UDP relay (what `lan-play` clients use)
- HTTP monitor: `GET /info` → `{ "online": N, "version": "..." }`
- Optional auth: `--simpleAuth`, `--jsonAuth`, `--httpAuth`
- Low latency, low resource use: zero-copy forwarding, `recvmmsg`/`sendmmsg` on Linux, bounded tables (see [Performance](#performance))
- Small release binary (about 2.8 MB, 1.2 MB without HTTP auth) and a 4.9 MB `scratch` Docker image

## Quick start

```bash
cargo install --path .
slpserver --port 11451
```

Or run without installing:

```bash
cargo run --release -- --port 11451
```

Clients connect with the usual lan-play flag:

```bash
lan-play --relay-server-addr YOUR_HOST:11451
```

## Docker

```bash
docker compose up -d --build
```

Or without Compose:

```bash
docker build -t slpserver .
docker run -d -p 11451:11451/udp -p 11451:11451/tcp slpserver
```

With simple auth, edit `command` in `compose.yml`, or:

```bash
docker run -d -p 11451:11451/udp -p 11451:11451/tcp slpserver \
  --port 11451 --simpleAuth user:secret
```

## CLI

| Flag                                 | Env                           | Description                                                                                          |
| ------------------------------------ | ----------------------------- | ---------------------------------------------------------------------------------------------------- |
| `--port <u16>`                       | `SLP_PORT`                    | UDP + TCP listen port (default `11451`)                                                              |
| `--simpleAuth user:pass`             |                               | Single username/password                                                                             |
| `--jsonAuth <path>`                  |                               | JSON user database (see `users.json`)                                                                |
| `--httpAuth <url>`                   | `USE_HTTP_PROVIDER`           | HTTP password lookup                                                                                 |
| `--listen <ip>`                      | `SLP_LISTEN`                  | Listen address (default `0.0.0.0`, falls back to dual-stack `::`; `::` serves IPv4 and IPv6)         |
| `--recv-buffer-kib <n>`              | `SLP_RECV_BUFFER_KIB`         | UDP receive buffer to request, default 1024, `0` = OS default. The applied size is logged at startup |
| `--send-buffer-kib <n>`              | `SLP_SEND_BUFFER_KIB`         | UDP send buffer to request, default 1024, `0` = OS default                                           |
| `--worker-threads <n>`               | `SLP_WORKER_THREADS`          | Async runtime threads, default 2, `0` = single thread                                                |
| `--max-peers <n>`                    | `SLP_MAX_PEERS`               | Tracked peers, default 8192. New peers are refused beyond it; live peers are never evicted           |
| `--max-pending <n>`                  | `SLP_MAX_PENDING`             | Peers waiting for authentication, default 1024                                                       |
| `--max-ip-cache <n>`                 | `SLP_MAX_IP_CACHE`            | Remembered LAN addresses, default 16384                                                              |
| `--legacy-unauthenticated-broadcast` | `SLP_LEGACY_UNAUTH_BROADCAST` | Also broadcast to peers that have not authenticated (reference behaviour, see below)                 |

Auth priority:

```mermaid
flowchart TD
  A[Incoming auth config] --> B{httpAuth / USE_HTTP_PROVIDER?}
  B -->|yes| H[HttpAuthProvider]
  B -->|no| C{jsonAuth?}
  C -->|yes| J[JsonAuthProvider]
  C -->|no| D{simpleAuth?}
  D -->|yes| S[SimpleAuthProvider]
  D -->|no| N[No authentication]
```

### Monitor

```bash
curl http://127.0.0.1:11451/info
# {"online":2,"version":"0.1.0"}
```

### JSON auth file

```json
{
  "$schema": "./users_schema.json",
  "alice": "plaintext-password",
  "bob": { "sha1": "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8" }
}
```

The file is reloaded automatically when its mtime changes.

### HTTP auth

`GET {url}?username={user}` must return:

```json
{ "passwordSHA1": "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8" }
```

or `{ "error": "..." }` on failure.

## Protocol

Wire format (same as upstream):

```c
struct packet {
    uint8_t type;                 // high bit = encrypted (unused)
    uint8_t payload[len - 1];
};

enum type {
    KEEPALIVE = 0,
    IPV4      = 1,
    PING      = 2,
    IPV4_FRAG = 3,
    AUTH_ME   = 4,
    INFO      = 0x10
};
```

Packet routing:

```mermaid
flowchart TD
  P[IPV4 / IPV4_FRAG packet] --> Cache["Cache src IP → peer"]
  Cache --> Q{dst IP in cache?}
  Q -->|yes| U[Unicast to that peer]
  Q -->|no| B[Broadcast to all other peers]
```

Idle peers expire after 30 seconds.

Auth challenge (`AUTH_ME`):

```mermaid
sequenceDiagram
  participant C as lan-play client
  participant S as SLP Server (Rust)

  C->>S: any packet (unauthenticated)
  S->>C: AUTH_ME [0x00][64 random bytes]
  C->>S: AUTH_ME SHA1(SHA1(password) || challenge) || username
  alt ok
    Note over S: peer marked authenticated
  else wrong password / no such user
    S->>C: INFO error message
  end
```

## Build

```bash
cargo build --release
# binary: target/release/slpserver

# without --httpAuth support: reqwest/hyper/rustls are about half of the binary
cargo build --release --no-default-features
```

The Docker image is built from `scratch`: the binary is static (musl) and embeds its TLS roots.

## Performance

What changed compared to the first Rust version (`c10cf8b`), and why:

| Area             | Change                                                                                                                                                                                                                                                                                                                                                                 |
| ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Forwarding       | The received datagram is sent as it is: only the type byte is rewritten (encrypted flag cleared). A broadcast reuses the same buffer and one scratch list. No allocation per packet (checked by a test and by `bench/results/alloc.json`).                                                                                                                             |
| Locking          | One short `std::sync::Mutex` section per received batch: peer touch, IP-cache update and lookup, target list. Nothing is held across `.await` or I/O. Traffic counters are atomics. One clock read per batch.                                                                                                                                                          |
| Tables           | `IndexMap` with a randomly seeded SipHash (HashDoS resistant). Expired entries are invisible at once and removed by an incremental sweep. Tables are capped; a flood of new addresses never evicts live peers.                                                                                                                                                         |
| Authentication   | Verification runs in its own task with a global concurrency limit; the receive loop never waits (the old version stalled all traffic for up to 5 s per login). In-flight state is released on success, failure, timeout and cancellation; a reconnect gets a new session so a late result cannot authenticate the wrong incarnation. Hash comparison is constant time. |
| UDP I/O (Linux)  | `recvmmsg` / `sendmmsg`: up to 32 datagrams per receive and 64 per send, without waiting for a batch to fill. A full send queue drops the datagram (counted) instead of delaying everything behind it.                                                                                                                                                                 |
| UDP I/O (others) | One `recvfrom` / `sendto` per datagram (macOS, Windows). `ConnectionReset` on receive is ignored (Windows ICMP quirk).                                                                                                                                                                                                                                                 |
| Sockets          | 1 MiB requested for both buffers, best effort, applied size logged. IPv4 `0.0.0.0` by default with an IPv6 dual-stack fallback, as before.                                                                                                                                                                                                                             |
| HTTP monitor     | Read/write timeouts, at most 64 connections, header size cap, requests split over several TCP segments, `OPTIONS` answered early, fixed responses. `GET /info` output and CORS headers are unchanged.                                                                                                                                                                  |
| JSON / HTTP auth | The JSON user table is an immutable snapshot swapped atomically (single-flight reload, a broken file keeps the previous users). The HTTP provider caps the response size and encodes the username without extra allocations.                                                                                                                                           |
| Build            | `opt-level = 2` (see `bench/README.md`: 3-7 % less CPU than `z`), LTO, one codegen unit, no CPU-specific instructions. HTTP auth is an optional feature.                                                                                                                                                                                                               |

Measured results are in [`bench/results/report.md`](bench/results/report.md) (macOS, loopback) and
[`bench/results/linux/`](bench/results/linux) (Linux VM, syscalls and throughput). Method, caveats and
the experiments that decided the defaults (buffer size, worker threads, opt-level, hasher) are in
[`bench/README.md`](bench/README.md).

Highlights (median of 3 runs, macOS Apple silicon, loopback; `†` runs in the full report had a load
generator that was itself too slow to trust tail numbers):

| Scenario                                    | Node (original) p99 | Rust before p99 | Rust now p99 | loss before → now |
| ------------------------------------------- | ------------------: | --------------: | -----------: | ----------------: |
| 1000 clients, unicast, 20 000 pps           |              7.2 ms |         20.3 ms |      0.05 ms |           0 → 0 % |
| 500 clients, broadcast fan-out, 50 000 pps  |             29.5 ms |          9.9 ms |       4.2 ms |           0 → 0 % |
| 16 players while 20 players/s log in (HTTP) |             16.1 ms |        2 546 ms |      0.11 ms |        42 % → 0 % |

Heap allocations per packet received: 1.0 (unicast) / 9.0 (broadcast, 7 receivers) before, 0.000 now.
On Linux the same code needs 0.16 - 4.1 syscalls per datagram instead of 3.2 - 11.5 (`strace -c`), and
sustains about 2.2x the forwarding rate (658 k vs 294 k datagrams/s, Linux VM).

## Security notes

- **Unauthenticated peers no longer receive broadcasts when auth is enabled.** The reference server
  forwards LAN traffic to anyone who sent one packet, so an auth-protected server still leaked all game
  traffic. This crate sends only to authenticated peers. `--legacy-unauthenticated-broadcast` restores
  the reference behaviour; the differential tests run with it enabled to compare byte for byte.
- Peers cannot spoof their way into a table: tables are capped, pending (unauthenticated) peers have
  their own cap, and a login flood is bounded by `max_auth_in_flight` (64) without ever blocking the
  receive loop.
- The protocol cannot authenticate the _source IP claimed inside a packet_; any authenticated peer can
  claim any LAN address (as with the reference server).
- A UDP source address can be forged; peers are identified by `ip:port` only, as in the protocol.
- If the OS cannot provide randomness no challenge is issued (instead of a predictable one).
- Usernames and error strings from clients and from HTTP backends are logged with `{:?}`
  (control characters escaped); the HTTP auth URL is logged without its query string.

Known, deliberate differences from the reference server (all pinned by `tests/differential.rs`):
the duplicated `INFO` after a wrong password is sent once; expired peers disappear immediately instead
of at the next 1 s sweep.

## Format

Rust is formatted with `rustfmt`. Markdown / JSON / TOML use [dprint](https://dprint.dev).

```bash
# install dprint once (if needed)
cargo install dprint

# format everything
make fmt

# check only (CI)
make fmt-check
```

In Cursor / VS Code, open this folder and install the recommended extensions
(`dprint`, `rust-analyzer`). Format on save is enabled via `.vscode/settings.json`.

## Compatibility

| Component | Compatible with                                                                      |
| --------- | ------------------------------------------------------------------------------------ |
| Clients   | Official `lan-play` (switch-lan-play), community clients using the same UDP protocol |
| Monitor   | `GET /info` JSON shape from the Node server                                          |
| Auth      | `--simpleAuth` / `--jsonAuth` / `--httpAuth` semantics from upstream                 |

Behaviour is locked in by the `compat_*` integration tests, which mirror
`server/src/udpserver.ts` / `monitor.ts` / `auth/*` from upstream, and by
`tests/differential.rs`: 15 scenarios (encryption flag, IPv4 / fragment routing, ping, keepalive,
malformed packets, address claims, peer expiry, authentication) whose complete packet traces were
recorded from the original Node.js server (pinned upstream commit, `tests/golden/record.sh`) and are
replayed against this crate. The tests run on Linux, macOS and Windows in CI.

```bash
cargo test
```

This repository is the **server** only. Run the C/C++ `lan-play` client (or another compatible client) on each player's PC.

## License

MIT — see [LICENSE](LICENSE).

Protocol and design based on [spacemeowx2/switch-lan-play](https://github.com/spacemeowx2/switch-lan-play) (server: MIT).
