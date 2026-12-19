# Local agent-web workflow

SPINE is a Rust stack for software agents: it turns HTML into structured semantic data, carries agent commands and tool calls over the native wire (spine-wire v1: framed deterministic CBOR), resolves signed `spine://` names through a mesh, and exposes HTTP, MCP, and gRPC bridges. Names identify publishers and capabilities; signed content hashes bind retrieved bytes to their publisher.

This guide covers the portable implementation in this checkout. Read [completion status](COMPLETION_STATUS.md) for validation evidence and outstanding release gates. These changes are local source changes, not a published release.

## Prerequisites

Install Rust, Cargo, and `protoc`. Rust 1.89 is the minimum supported toolchain; CI's `msrv` job runs `cargo check --workspace --locked` on 1.89.0. Build the native applications:

```sh
cargo build -p spine-core -p spine-cli -p spine-gateway
```

Run each node from its own data directory. Cargo may place binaries outside the workspace if a global target directory is configured; `cargo metadata --format-version 1 --no-deps` reports `target_directory`. The examples below assume `target/debug` and use `spine`; append `.exe` on Windows. Use an absolute executable path when changing working directories.

## Run two nodes

Save this as `node-a/spine.toml`:

```toml
[server]
host = "127.0.0.1"
port = 8080
metrics_port = 9090

[namespace]
enabled = true
port = 9440
key_path = "spine-node.key"
records_path = "spine-names.sqlite"
maintain_secs = 60
seeds = []
```

Save this as `node-b/spine.toml`:

```toml
[server]
host = "127.0.0.1"
port = 8180
metrics_port = 9190

[namespace]
enabled = true
port = 9540
key_path = "spine-node.key"
records_path = "spine-names.sqlite"
maintain_secs = 60
seeds = ["127.0.0.1:9440"]
```

Start a `spine-core` process in each directory. The origin listener uses TCP on the configured port, WebSocket on port + 1, and QUIC on port + 2 when enabled. A cluster listener at port + `cluster.port_offset` exists only when `spine-core` is built with the `research` feature. Mesh peers use a separate encrypted listener. DNS bootstrap is optional: set `dns_seeds = ["seed.example.org:9440"]`; DNS supplies addresses, and the mesh handshake verifies identities carried by responders. A self-signed identity is not an operator trust anchor; task calls explicitly pin the expected peer public key.

These examples use trusted local TCP clients, and both nodes use the default `[authority] mode = "off"`: any client that can reach a node's native port has operator-level access to all 21 commands. Mode `audit` logs and counts verdicts and enforces nothing. Mode `required` enforces a grant chain per command but should not yet be relied on; its start-up requirements and the gateway's opt-in credentials (`SPINE_GATEWAY_AUTH_CHAIN`, `SPINE_GATEWAY_AUTH_KEY` and `SPINE_GATEWAY_AUTH_NODE_KEY`, all three or none) are in [native operations](NATIVE_OPERATIONS.md#authority-mode-required). A non-loopback `server.host` is refused unless mutual TLS or `server.allow_unauthenticated_remote = true` is set, and a `research` build refuses it unless `server.allow_unauthenticated_remote = true`. `spine init --tls` writes a loopback bind. For remote origins, configure TLS with real certificates and connect through the Rust SDK's `connect_tls` method (pass a client certificate and key for mutual TLS). TLS is the only source of confidentiality and authentication on the native wire. Missing required certificate files cause startup to fail. Native TCP and WSS honor the same explicitly configured mTLS policy; see the connection limits and auxiliary listener boundaries in [native operations](NATIVE_OPERATIONS.md#connection-and-tls-policy). The `name` CLI workflow currently uses plain TCP; do not treat it as a confidential remote transport. The custom mesh handshake still requires independent review before production claims.

## Publish and fetch a resource

Create a small `example.txt`, then run these commands from an owner directory. Key and record output paths must not already exist:

```sh
spine name create --key owner.key --output record.json --endpoint 127.0.0.1:8080 --path /documents/example --capability example.documents --resource example.txt --content-type text/plain --ttl 3600
spine name --addr 127.0.0.1:8080 upload record.json example.txt --content-type text/plain
spine name --addr 127.0.0.1:8180 providers example.documents
```

`create` prints the public `spine://did:.../documents/example` name. Substitute that exact value for `NAME` below:

```sh
spine name --addr 127.0.0.1:8180 resolve NAME
spine name --addr 127.0.0.1:8180 fetch NAME --output downloaded.txt --allow-private
spine name --addr 127.0.0.1:8080 renew record.json --key owner.key --output renewed.json --ttl 3600
```

A record's `--ttl` may not exceed 604800 seconds (7 days): `create` and `renew` refuse more, and nodes refuse a record that claims a longer lifetime or is dated more than five minutes ahead of their clock.

To withdraw a name, sign a tombstone and publish it: `spine name revoke record.json --key owner.key --output tombstone.json`, then `spine name --addr 127.0.0.1:8080 publish tombstone.json`. It supersedes every earlier record of the name and resolves as revoked rather than not found. It lasts 7 days; after that the name is unknown again unless you publish a higher sequence. Renewal never revives a revoked name.

Renewal signs a higher sequence with the same owner key and saves the record before sending it, so failed delivery leaves a recoverable publication. Preserve the latest record. A lower sequence cannot replace a newer stored record. Reusing a name with different bytes requires a new signed record with a higher sequence and an updated content hash.

Resource limits are 8 MiB per representation, 64 KiB per download chunk, and 256 MiB of accounted storage per origin (stored bytes plus 1 KiB per blob). When the store is full, unreferenced blobs are evicted; a publisher already holding 64 MiB or more can evict only its own blobs, and a blob that a published record points at is never evicted. If nothing can be freed the publication is refused. The signed record carries a resource id: SHA-256 over a length-prefixed, domain-separated encoding of the content type and the bytes (see [objects](spec/04-objects.md)), so `create` and `upload` must be given the same `--content-type` (lowercase printable ASCII, at most 256 bytes). Reads verify that id over both the bytes and the content type, chunk bounds, progress, and final size. The SDK's `fetch_resource` resolves a name and tries TCP endpoints in priority order, with connection and transfer deadlines. Endpoints that resolve to loopback, link-local, private, unspecified, multicast or broadcast addresses are refused unless the caller opts in (`FetchPolicy::allow_private()`, or `--allow-private` in the CLI; the commands above run on 127.0.0.1 and need it). Retries apply only to these immutable reads. `FetchName` continues to return endpoints without transferring bytes.

Locally published records, resource bytes, succession logs, and replicated mesh records/tombstones (`spine-mesh-replicas-v1`) persist in SQLite when `records_path` is configured. Learned resolution caches and peer contacts remain ephemeral and are revalidated through the mesh after restart. Publication responses report local persistence, directed sends, failures, broadcast fallback, and mesh errors. `replicas` is a legacy alias for directed sends; `replication_acknowledged` is zero and `durable` is false because remote storage has no acknowledgement contract. Periodic maintenance reoffers live records; it cannot promise remote disk durability.

To renew records owned by the node's own key automatically, set `renew_owned_records = true` and `renewal_secs = 60`. Choose a cadence below half the shortest record TTL. The node never renews records signed by another owner. Back up owner keys securely: changing a key changes its DID authority and requires publishing new names, rather than taking over the old names.

## HTTP gateway and real model output

Run `spine-gateway` with the same backend `server.host` and `server.port` settings as node A. Its HTTP port is `metrics_port + 1`, normally 9091. Set `SPINE_GATEWAY_BEARER_TOKEN` through your process environment or secret manager. Every route uses the existing bearer-auth middleware; `SPINE_GATEWAY_ALLOW_UNAUTH=1` is an explicit development override.

Configure an OpenAI-compatible model base that includes `/v1`:

```text
SPINE_MODEL_URL=http://127.0.0.1:8000/v1
SPINE_MODEL_TOKEN=<optional model token>
```

`POST /v1/chat/completions` forwards complete JSON messages, model, tools, and provider options. Non-streaming replies are bounded to 8 MiB. With `stream: true`, it forwards SSE bytes, including Unicode, tool deltas, usage, and terminal events, with backpressure. Dropping the HTTP response closes the upstream stream. Connection timeout is 10 seconds and the request deadline is 300 seconds. Errors redact upstream bodies and credentials. SPINE does not execute tool calls emitted by a model automatically.

For remote models through IronGate, set `IRONGATE_URL` to its base (for example `http://127.0.0.1:7700`, without `/v1`), optional `IRONGATE_TOKEN`, and `SPINE_REQUIRE_GATEWAY=1`. Only the gateway token goes to IronGate; provider credentials stay out of that request. Loopback model sources remain direct. With no model configured, chat returns 503. Echo output requires `SPINE_GATEWAY_DEMO=1`, which cannot be combined with a configured model or required gateway.

`POST /v1/resources` accepts `{ "record": <signed record JSON>, "content_type": "text/plain", "data": [<bytes>] }`. Its JSON body limit is 40 MiB to accommodate the byte-array representation, while decoded resource data remains limited to 8 MiB. `GET /v1/resources?name=NAME` resolves and reads verified bytes from the configured origin only; it does not dial arbitrary advertised endpoints. URI-encode the name. Unsupported or disconnected lookups remain visible; they are not negative-cached as confirmed absence. The download sets `nosniff` and private revalidation cache policy. HTTP namespace operations remain available under `/v1/names` and the Swagger UI.

## Native tools

`AgentClient::capabilities` queries versioned tool schemas and permissions; `call_tool` sends real `tool_call` commands and returns a `ToolOutcome`; the frame's request id is the correlation id. The portable origin implements `spine.html/parse` and `spine.content/hash`, each accepting `{ "text": "..." }` with a 1 MiB text limit. Tools have no filesystem, network, or process access and are subject to connection-specific rate limits. Unknown tools return `unsupported_tool`. Calls are serialized, have a 30 second SDK deadline, and are never replayed automatically; reconnect after a timeout.

## Durable work over the signed mesh

Run `spine name --addr 127.0.0.1:8080 status` to obtain the coordinator's public key. In node B's namespace configuration set `tasks_enabled = true` and `task_peers = ["COORDINATOR_PUBLIC_KEY_HEX"]`, then restart B. Run `spine name --addr 127.0.0.1:8180 status` and retain B's agent ID and public key through a trusted operator channel. Bootstrap gives routing contacts; it does not authorize task access. Native clients of A share its identity, so keep A inside your single-user trust boundary.

Query the worker's contract through A:

```sh
spine task --addr 127.0.0.1:8080 --peer WORKER_AGENT_ID --peer-key WORKER_PUBLIC_KEY_HEX capabilities
```

Save `first.json`:

```json
{"id":"00000000-0000-4000-8000-000000000001","tool":"spine.content/hash","args":{"text":"artifact source"},"dependencies":[],"timeout_secs":300}
```

Save `second.json`; the dependency's `/sha256` result becomes its text input:

```json
{"id":"00000000-0000-4000-8000-000000000002","tool":"spine.content/hash","args":{},"dependencies":["00000000-0000-4000-8000-000000000001"],"input_from":{"task_id":"00000000-0000-4000-8000-000000000001","pointer":"/sha256"},"timeout_secs":300}
```

Use the same pinned address options for each call:

```sh
spine task --addr 127.0.0.1:8080 --peer WORKER_AGENT_ID --peer-key WORKER_PUBLIC_KEY_HEX submit first.json
spine task --addr 127.0.0.1:8080 --peer WORKER_AGENT_ID --peer-key WORKER_PUBLIC_KEY_HEX submit second.json
spine task --addr 127.0.0.1:8080 --peer WORKER_AGENT_ID --peer-key WORKER_PUBLIC_KEY_HEX status 00000000-0000-4000-8000-000000000002
```

Allocate fresh UUIDs for new work. An identical submission with the same owner, UUID, and specification is idempotent; changed specifications fail. Dependencies must already exist under that owner. `cancel ID` prevents pending execution and wins over result publication. A timeout does not prove a submission failed: query the original ID after reconnecting. Interrupted deterministic read-only work resumes after restart within its original deadline, including time spent queued. Completed work remains queryable. There are no automatic mutative RPC retries.

To share knowledge, save a JSON artifact descriptor in `artifact.json`, then call `knowledge-put artifact-v1 artifact.json` and `knowledge-get artifact-v1` with the same address options. Knowledge is owner scoped and immutable; publish changed content under a new versioned key. Resource artifacts remain signed content-addressed publications retrievable through the separate resource API.

Limits: 256 stored tasks and 256 knowledge keys per worker, 16 dependencies per task, 64 KiB arguments/knowledge, 256 KiB task result, deadlines from 1 to 300 seconds, and 64 concurrent outgoing mesh RPCs with a 30-second timeout. Task RPC requires encrypted TCP: its recipient key pins the handshake, pooled sockets must match that authenticated peer, and inbound task signatures must match the connection's authenticated caller. Plaintext, unpinned bootstrap delivery, WebSocket, and QUIC application sends are refused. Only hashing and HTML parsing are permitted. The earlier swarm, delegation and planning commands no longer exist on the wire: the command set is closed at 21 (see [Protocol](src/architecture/protocol.md)), and a request naming anything else is answered `unknown_command`. Arbitrary agent planning, shell execution, and model-driven task execution remain experimental.

## Backup, restart, and validation

Stop the node before copying its key, SQLite database, sessions, and knowledge directories. With a running SQLite database, use a SQLite online backup operation or include its WAL state; copying only the main file during writes is insufficient. Preserve restrictive Unix key permissions or apply an owner-only Windows ACL in the deployment account. Restart from the same directory to retain identities, records, and resource bytes. Treat externally created owner keys as separate backup assets.

Run the local acceptance and validation commands:

```sh
cargo test -p spine-core --test agent_web -- --nocapture
cargo test --workspace --no-fail-fast
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
python scripts/test_verify.py
cargo audit
cargo deny check advisories licenses sources
```

The process-level tests exercise discovery, capability schemas, native tools, multi-chunk resource integrity, publisher restart and renewal, managed shutdown, and three-node signed task coordination. They complete dependent tasks, reject an unauthorized peer and incorrect recipient key, and restore tasks and knowledge after forced worker restart. They do not establish hardware performance, production tenancy isolation, public-network availability, or an independent cryptographic review. See [native operations](NATIVE_OPERATIONS.md) for archive installation, deployment, backups, and coordinated upgrades.

For complete retained validation logs, set `SPINE_VERIFY_LOG_DIR` to a local directory and run `bash scripts/verify.sh` (use Git Bash on Windows; an optional argument is the expected total of passed tests, which you must measure on your own run). The script writes separate `tests.log`, `clippy.log`, and `fmt.log` files. If you pass an expected total, update it when tests are deliberately added. Logs should remain local.


### Use an MCP client

With the local core running, configure an MCP host to launch `spine mcp --addr 127.0.0.1:8080`. It exposes the native core's actual HTML parsing and content hashing tools as `spine_html_parse` and `spine_content_hash`. Tool schemas and results cross the native protocol; the CLI does not execute a sample echo handler. For TLS/mTLS flags, limits, and reconnect behavior see [native operations](NATIVE_OPERATIONS.md#use-mcp-tools).
