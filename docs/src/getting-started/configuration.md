# Configuration

SPINE uses layered configuration. From highest priority to lowest: environment variables, `spine.toml`, built-in defaults.

## Configuration File

Create `spine.toml` in your project root:

```toml
[server]
host = "127.0.0.1"
port = 8080
ws_port_offset = 1          # WebSocket on port+1
quic_port_offset = 2        # QUIC on port+2
metrics_port = 9090
max_sessions = 1000
max_connections_per_ip = 50
idle_timeout_secs = 300
hello_timeout_secs = 10
session_watchdog_secs = 600
persistence_interval_secs = 60
shutdown_timeout_secs = 30
allow_unauthenticated_remote = false

[tls]
enabled = false
cert_path = "certs/cert.pem"
key_path = "certs/key.pem"
ca_path = "certs/ca.pem"
mutual_tls = false

[cluster]            # used only when built with the `research` feature
port_offset = 1000
region = "us-west"
skills = ["research", "synthesis", "scraping"]

[logging]
format = "pretty"   # "json" or "pretty"
level = "info"      # trace, debug, info, warn, error

[namespace]          # off by default
enabled = false
port = 9440
seeds = []           # "host:port" or "spine://host:HOST:PORT/"
dns_seeds = []
advertise = []
key_path = "spine-node.key"
records_path = "spine-names.sqlite"

[authority]          # see "Authority" below; "off" is the default
mode = "off"
```

## Environment Variables

Common settings can be overridden with environment variables:

```bash
# 0.0.0.0 is not loopback: the daemon refuses it unless mutual TLS is on
# (SPINE_TLS_MTLS=true with TLS and a client CA) or
# server.allow_unauthenticated_remote is set. Use 127.0.0.1 for a local node.
export SPINE_HOST=0.0.0.0
export SPINE_PORT=9000
export SPINE_TLS=true
export SPINE_TLS_MTLS=true
export SPINE_LOG_LEVEL=debug
```

Others include `SPINE_METRICS_PORT`, `SPINE_MAX_SESSIONS`, `SPINE_TLS_CERT`, `SPINE_TLS_KEY`, `SPINE_TLS_CA`, `SPINE_TLS_CRL`, `SPINE_TLS_AUTO_GENERATE`, `SPINE_LOG_FORMAT`, `SPINE_REGION`, `SPINE_HELLO_TIMEOUT`, `SPINE_IDLE_TIMEOUT`, `SPINE_SHUTDOWN_TIMEOUT`, `SPINE_SEEDS` and `SPINE_ADVERTISE` (comma- or whitespace-separated lists; setting `SPINE_SEEDS` to a non-empty list also enables the namespace) and `SPINE_CONFIG_PATH` (an alternative config file path; it must exist and parse). `PORT` is read before `SPINE_PORT`. See `src/spine-core/src/config.rs` for the full list.

## Exposing the Daemon

With the default `[authority] mode = "off"` the native server has no
per-client authorization: any connected client can publish names and
resources and call tools. A non-loopback `server.host` is refused at startup
unless `tls.mutual_tls` is on or `server.allow_unauthenticated_remote` is set,
which states that the network itself is trusted. In a build with the
`research` feature the cluster listener binds the same host with no
authentication, and mutual TLS does not cover it, so there a non-loopback host
is refused unless `server.allow_unauthenticated_remote = true`. TLS is the
only source of confidentiality and authentication on the native wire. The
metrics listener (`metrics_port`) binds `server.metrics_host`, which is
loopback unless set, and has no authentication of its own: a `metrics_host`
that is not loopback is refused unless `server.allow_unauthenticated_remote`
is set.

## Authority

`[authority] mode` is `off` (the default), `audit` or `required`.

- `off`: no grant is asked for; an `AUTH_REQUEST` is answered
  `authority_not_enabled`.
- `audit`: an `AUTH_REQUEST` is checked by the authority gate and the verdict
  is logged and counted, but the command runs whatever the verdict. It
  enforces nothing.
- `required`: a plain request is answered `authority_required`, and an
  `AUTH_REQUEST` runs only if the gate authorises it. The node refuses to start
  in this mode in a `research` build, with `namespace.tasks_enabled = true`,
  with an empty `namespace.key_path` or `namespace.records_path`, or with an
  empty `authority.revocations_path`. It also needs the node key file to exist
  (create it with `spine authority keygen`) and the revocation source to be
  readable at start.

`required` should not yet be relied on; the reasons are in
`docs/NATIVE_OPERATIONS.md`, "Authority mode required". An unknown key in
`[authority]` is refused. The gateway can hold credentials of its own, opt-in,
through `SPINE_GATEWAY_AUTH_CHAIN`, `SPINE_GATEWAY_AUTH_KEY` and
`SPINE_GATEWAY_AUTH_NODE_KEY` (all three or none); see
[REST Endpoints](../gateway/rest.md).

## Loading Config in Code

```rust
use spine_core::SpineConfig;

let config = SpineConfig::load();
println!("Listening on {}:{}", config.server.host, config.server.port);
```

## Default Values

| Setting                    | Default     |
| -------------------------- | ----------- |
| `server.host`              | `127.0.0.1` |
| `server.port`              | `8080`      |
| `server.max_sessions`      | `1000`      |
| `server.idle_timeout_secs` | `300`       |
| `server.hello_timeout_secs` | `10`      |
| `server.allow_unauthenticated_remote` | `false` |
| `server.max_connections` | `256` |
| `server.metrics_port` | `9090` |
| `server.metrics_host` | unset (loopback) |
| `namespace.enabled` | `false` |
| `namespace.port` | `9440` |
| `authority.mode` | `off` |
| `tls.enabled`              | `false`     |
| `logging.format`           | `pretty`    |
| `logging.level`            | `info`      |
