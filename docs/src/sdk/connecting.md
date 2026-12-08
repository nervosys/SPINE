# Connecting

## Transport Options

Every constructor runs the spine-wire v1 handshake (`HELLO` / `HELLO_ACK`)
before it returns, with a ten-second deadline. TLS is the only thing that
protects the connection; plain TCP and `ws://` are plaintext.

### TCP (plaintext)

```rust
let mut client = AgentClient::connect("127.0.0.1:8080").await?;
```

### TLS

```rust
let mut client = AgentClient::connect_tls(
    "127.0.0.1:8080",
    "spine.example.com",
    Some(Path::new("certs/ca.crt")),
    None, // No client certificate
).await?;
```

### Mutual TLS

```rust
let mut client = AgentClient::connect_tls(
    "127.0.0.1:8080",
    "spine.example.com",
    Some(Path::new("certs/ca.crt")),
    Some((Path::new("certs/client.crt"), Path::new("certs/client.key"))),
).await?;
```

### WebSocket

```rust
let mut client = AgentClient::connect_ws("ws://127.0.0.1:8081").await?;
```

Use a `wss://` URL for a TLS WebSocket.

### Auto-Reconnect

```rust
use std::time::Duration;

let mut client = AgentClient::connect_with_retry(
    "127.0.0.1:8080",
    5,                          // max retries
    Duration::from_secs(1),     // base delay (exponential backoff)
).await?;
```

`connect_tls_with_retry(addr, domain, ca_path, client_cert, max_retries)` does
the same over TLS. `AgentClient::over(stream)` runs the handshake on a stream you
already hold.

A node in `[authority] mode = "required"` refuses every command that carries no grant chain. `AgentClient::with_credentials(credentials)` (`spine_agent::authority::Credentials`) sends each command as an `AUTH_REQUEST`; without credentials the methods fail with the code `authority_required`.

A client is anonymous unless you ask otherwise.
`AgentClient::connect_with_identity(addr, &signing_key)` (and `over_with_identity`
for a stream) also sends an `IDENTIFY` with an Ed25519 key right after the
handshake. The daemon records the key and logs it; it grants nothing, so the
answers do not change. Its one use: an `AUTH_REQUEST` on an identified
connection must be signed by that key. `authority()`, `binding()` and `server_time()` report what
`HELLO_ACK` said.

## Connection Lifecycle

1. **Connect** — Establish the TCP/TLS/WS connection and complete `HELLO` / `HELLO_ACK`
2. **Use** — Send commands, receive responses; the daemon runs one request at a time, in order, and accepts up to eight (`max_inflight = 8`)
3. **Drop** — Connection closes when `AgentClient` is dropped

The connection is stateful — the server maintains session state (the loaded page, cached UR, knowledge) per connection.

## Methods

All methods are async and return `anyhow::Result`.

| Method | Returns | Wire command |
| --- | --- | --- |
| `navigate(url)` | `()` | `navigate` |
| `get_ur()` | `UnifiedRepresentation` | `get_ur` |
| `get_raw_html()` | `String` | `get_raw_html` |
| `execute_binary(SpineBinary)` | `Value` | `execute_binary` |
| `execute_hls(script)` | `WasmExecutionResult` | `execute_binary` (compiles locally) |
| `store_knowledge(key, value, tags)` | `()` | `store_knowledge` |
| `query_knowledge(query, tags, limit)` | `Vec<Value>` | `query_knowledge` |
| `delete_knowledge(key)` | `u64` (entries removed) | `delete_knowledge` |
| `get_binary_capabilities()` | `Vec<String>` | `get_binary_capabilities` |
| `capabilities()` | `CapabilityAdvertisement` | `capability_query` |
| `call_tool(name, args)` | `ToolOutcome` | `tool_call` |
| `namespace_status()` | `Value` | `namespace_status` |
| `mesh_call(peer_id, peer_key, payload)` | `Value` | `mesh_call` |
| `resolve_name(name, if_none_match)` | `NameResolution` | `resolve_name` |
| `resolve_names(&[String])` | `Vec<NameResolution>` | `resolve_names` |
| `find_providers(capability, limit)` | `Value` | `find_providers` |
| `publish_name(record)` | `Value` | `publish_name` |
| `fetch_name(name, if_none_match)` | `Value` | `fetch_name` |
| `crawl_names(seed, max_depth, max_visits)` | `Value` | `crawl_names` |
| `ping()` | `u64` (round trip, ms) | `PING` frame |

`spine_agent::resources` adds `publish_resource(record, content_type, data)`,
`delete_resource(...)`, `read_resource(record)` and `fetch_resource(name)`, which verify signed records and
content hashes end to end (`publish_resource` and `read_resource` are the
`publish_resource` and `read_resource` wire commands). The public `conn` field is
the underlying `Connection<S>` for direct frame access.

## Publishing to a node that asks for an admission stamp

A node can require a proof of work in every record that advertises a capability
(`namespace.capability_admission_bits`). The stamp is bound to your key and the
day, not to the record, so mine it once and sign every record of the day with it.
It is part of the signed `meta`, so attach it before you sign:

```rust
use spine_agent::admission::{mine_admission_stamp, with_admission_stamp};

// Blocking: about 2^16 Argon2id evaluations of 19 MiB each on average.
let record = with_admission_stamp(record, now_secs, 16)?;
// or, from async code, on a blocking thread:
// let record = mine_admission_stamp(record, now_secs, 16).await?;
let mut record = record;
record.sign(&key)?;
client.publish_name(serde_json::to_value(&record)?).await?;
```

A stamp the record already carries is kept while it is current and strong
enough. A record with no capability, and a difficulty of 0, are returned as they
are; more than 32 is an error. A node that refuses answers `record_rejected`
with a message beginning `capability admission:`; the node's own price is not in
its answer to you, so mine for the largest price among the nodes you publish to.
`spine name create --admission-bits N` and `spine name renew --admission-bits N`
do the same from the command line. The time of one evaluation was not measured.

## Ranking providers by your own trust policy

`find_providers` returns the node's answer, which the node orders by the number
of endpoints each provider declares about itself, and cuts to `limit` in that
order. `find_providers_ranked` orders by your policy instead:

```rust
use spine_agent::TrustPolicy;

let policy = TrustPolicy::new()
    .trust(friend_key, 10)
    .distrust(bad_key)
    .require_trusted(false)
    .with_seed(my_random_seed); // spreads unknown providers per caller
let providers = client.find_providers_ranked("web.search", &policy, Some(5)).await?;
```

Distrusted providers are removed, trusted ones come first by weight, and the
rest are ordered by a hash of your seed and their key, never by anything the
provider declares. It asks the node for the full set, checks each record's
signature, and applies `limit` after ranking. The policy cannot tell you whom to
trust, and without attestations or an admission cost many fresh keys still make
many unknown providers: set `require_trusted(true)` where that matters. See
`docs/spec/02-names.md`, "Caller trust policy".

## Errors

When the daemon answers `{err: {code, message}}` the returned `anyhow::Error`
holds `spine_protocol::native::NativeError::Remote { code, message, details }`.
Branch on the code, never on the message:

```rust
use spine_protocol::native::remote_code;

if let Err(err) = client.get_ur().await {
    match remote_code(&err) {
        Some("no_page_loaded") => { /* call navigate first */ }
        Some(code) => eprintln!("daemon refused: {code}"),
        None => eprintln!("connection problem: {err}"),
    }
}
```

`call_tool` is different: a tool failure comes back as
`Ok(ToolOutcome::Err { code, message, details })`; only protocol-level failures
are `Err(..)`. The error codes are listed in [Protocol](../architecture/protocol.md).
