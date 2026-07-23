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
- Small release binary (`lto` + `strip` + `opt-level = "z"`)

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

| Flag                     | Env                 | Description                             |
| ------------------------ | ------------------- | --------------------------------------- |
| `--port <u16>`           | `SLP_PORT`          | UDP + TCP listen port (default `11451`) |
| `--simpleAuth user:pass` |                     | Single username/password                |
| `--jsonAuth <path>`      |                     | JSON user database (see `users.json`)   |
| `--httpAuth <url>`       | `USE_HTTP_PROVIDER` | HTTP password lookup                    |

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
```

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
`server/src/udpserver.ts` / `monitor.ts` / `auth/*` from upstream.

```bash
cargo test
```

This repository is the **server** only. Run the C/C++ `lan-play` client (or another compatible client) on each player's PC.

## License

MIT — see [LICENSE](LICENSE).

Protocol and design based on [spacemeowx2/switch-lan-play](https://github.com/spacemeowx2/switch-lan-play) (server: MIT).
