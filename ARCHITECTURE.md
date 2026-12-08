# SPINE Architecture

Reconciled with the source on 2026-12-07, based on commit `6626afc` of branch `completion/agent-web`. Earlier versions of this document described research code and a wire that no longer exist; where this version says something was removed, it gives the commit or the plan item. The layer designs are in [SPINE from first principles](docs/FIRST_PRINCIPLES.md) and the specifications in `docs/spec/`; the state of the work is in [the completion plan](COMPLETION_PLAN.md) and [the handoff](HANDOFF.md). Nothing here is a performance claim: no figure in this document was measured on the current code.

## System Overview

SPINE is an agent web stack: a daemon, a client SDK and a set of edge adapters, built around seven layers (session, names, authority, objects, interaction, discovery, execution). There are 35 Rust crates in two workspaces: 20 in the root workspace under `src/` (the stack and its edge adapters) and 15 in `research/` (experimental code, built separately and opt-in; see "The `research/` workspace"). Python, JavaScript and Go bindings live under `src/` but outside the root workspace (`exclude` in `Cargo.toml`).

| Layer | What is implemented | Where |
| --- | --- | --- |
| 1. Session | The native client to daemon wire, spine-wire v1 (`docs/spec/00-wire.md`), over TCP, TLS or WebSocket; and the mesh handshake between nodes (ML-KEM-768 and Ed25519, AES-256-GCM records), unreviewed. QUIC code exists and is not exercised by the daemon | `spine-protocol`, `spine-session`, `spine-mesh`, `spine-transport` |
| 2. Names | Self-certifying names, signed records, a replicated record store and Kademlia-style lookup, key succession, tombstones | `spine-name`, `spine-mesh`, `spine-core` |
| 3. Authority | Grants, chains, invocations, revocation, receipts and a usage ledger; the daemon enforces them in `[authority] mode = "required"` (the default is `off`) | `spine-authority`, `spine-core` |
| 4. Objects | Content-addressed resources (the id commits to content type and bytes), chunked verified transfer, a raw-byte store with per-publisher accounting. Typed objects, provenance labels and budgeted representations are not built | `spine-name`, `spine-core`, `spine-agent` |
| 5. Interaction | Signed, recipient-bound mesh calls and durable tasks, tool calls and capability queries. Effect classes are declared per command for the authority gate; dry-run and idempotency keys are not built | `spine-core`, `spine-agent` |
| 6. Discovery | Capability lookup by `cap:` name over the mesh. No admission cost or attestations | `spine-name`, `spine-mesh` |
| 7. Execution | HLS compiled to HLB and run in a metered, capability-confined WebAssembly sandbox | `spine-compiler`, `spine-wasm`, `spine-core` |

The plan marks which of these remain open; this document describes what exists. See [the component inventory](docs/COMPLETION_STATUS.md) and the [operations contract](docs/NATIVE_OPERATIONS.md).

```
┌──────────────────────────────────────────────────────────────┐
│  Clients: spine-agent (Rust SDK), spine-cli, spine-ffi (C),  │
│  Python / JavaScript / Go bindings                           │
└───────────────┬──────────────────────────────────────────────┘
                │ spine-wire v1 (TCP, TLS, mutual TLS, WebSocket)
┌───────────────▼──────────────────────────────────────────────┐
│  spine-core daemon                                           │
│  • connections: reader, command loop and writer per client   │
│  • authority gate (off, audit, required)                     │
│  • sessions, knowledge, resources, tasks, outbound fetcher   │
│  • names: local resolver, record store, owner renewal        │
│  • executor: spine-compiler (HLS → HLB) and spine-wasm       │
│  • /health, /ready and /metrics listener                     │
└───────┬──────────────────────────────┬───────────────────────┘
        │ spine-parser (HTML → UR)     │ mesh: spine-mesh
        │ outbound HTTP (policy-       │ spine-session handshake,
        │ checked, no redirects)       │ spine-name records
        ▼                              ▼
   the human web                 other SPINE nodes

   Edge adapters, separate processes that are clients of the daemon:
   spine-gateway (HTTP/SSE, OpenAI-compatible, OpenAPI), `spine mcp`
   (MCP over stdio), spine-grpc (gRPC)
```

## Component Details

### 1. spine-core

**Purpose**: the daemon. It accepts native connections, keeps sessions, and runs commands.

**Key responsibilities**:

- Serve spine-wire v1. Each connection runs a reader, a command loop and a writer over `Connection::split` (`013b7c1`); a `PING` is answered while a command runs, up to `max_inflight` (8) requests are accepted and the rest answered `overloaded`; commands of one connection run one at a time. On shutdown the running command is answered before `CLOSE(shutting_down)`.
- Enforce the authority gate (`src/spine-core/src/authority.rs`, `authority_audit.rs`, `authority_ledger.rs`): in `off` an `AUTH_REQUEST` is refused and plain requests run; in `audit` the gate runs and logs and enforces nothing; in `required` a plain `REQUEST` is refused `authority_required` and an `AUTH_REQUEST` runs only the command the gate authorised. All 21 commands are classified into action, effect and node resource. `required` is documented as not yet to be relied on (`docs/spec/03-authority.md`).
- Fetch web pages through one outbound policy (`outbound.rs`): addresses are checked after resolution and the connection is pinned to them, no redirects, credentials or proxies, a port allowlist, a streamed size cap and deadlines.
- Hold per-session state and knowledge under a daemon-wide byte budget; store resources (`resources.rs`); keep tasks for the mesh (`tasks.rs`).
- Join the namespace (`namespace.rs`): a persistent node key, a record store, owner renewal, seed bootstrap and the mesh listener.
- Serve `/health`, `/ready` and `/metrics` (`operations.rs`); no name, key, peer, session or address is used as a metric label.
- Run HLB programs (`execute_binary`) behind four permits with a 2 s wall-clock deadline.

**Research feature**: the cluster node, the human transpile on `Navigate` and the autonomous loop are compiled only with `--features research`; the default build has none of them (`a109e45`).

**Technology**: `tokio`, `reqwest`, `dashmap`, `rustls`, `rusqlite` (through `spine-storage`), `wasmtime` (through `spine-wasm`).

**Commands** (`BrowserCommand` in `src/spine-protocol/src/lib.rs`, 21): `navigate`, `get_ur`, `get_raw_html`, `execute_binary`, `store_knowledge`, `query_knowledge`, `get_binary_capabilities`, `resolve_name`, `resolve_names`, `find_providers`, `publish_name`, `fetch_name`, `crawl_names`, `publish_resource`, `read_resource`, `namespace_status`, `mesh_call`, `tool_call`, `capability_query`, `delete_resource`, `delete_knowledge`.

### 2. spine-parser

**Purpose**: parse HTML into the Unified Representation (UR), a flat semantic list of elements (headings, links, buttons, images, lists, text) instead of a DOM tree, so a model reads the page without tags or attributes. It builds the tree with `scraper` and `html5ever`, walks it recursively, and flattens it.

Bounds: a representation is at most 128 levels deep (`MAX_ELEMENT_DEPTH`) and parsing a page is cut off after a wall-clock budget (`PARSE_TIME_BUDGET`, 5 s), so a deeply nested page cannot overflow the stack or hold a thread (`802bfc9`, `c9ec5ed` entry in the plan log). The budget is wall-clock, so it is not deterministic.

### 3. spine-protocol and spine-cbor

**Purpose**: the native client to daemon wire, spine-wire v1 (specification: `docs/spec/00-wire.md`, vectors: `docs/spec/00-wire.vectors.json`). It frames and encodes messages; it does not encrypt them. `spine-cbor` is the leaf crate with the one deterministic CBOR encoding (RFC 8949 section 4.2) shared by the wire and the signed structures.

**Frame** (all integers big-endian; `src/spine-protocol/src/frame.rs`):

```
┌──────────────┬─────────┬──────┬───────┬────────────────┬──────────────────┐
│ length : u32 │ version │ type │ flags │ request id:u64 │ body             │
│ (11 + body)  │  u8 = 1 │  u8  │  u8   │ (nonzero for   │ deterministic    │
│              │         │      │       │  requests)     │ CBOR, maybe zstd │
└──────────────┴─────────┴──────┴───────┴────────────────┴──────────────────┘
```

The first frame from the client is `HELLO`, answered by `HELLO_ACK`; they negotiate the version, `max_frame` (at most 16 MiB, 64 KiB before `HELLO`) and extensions. `HELLO_ACK` also carries a random per-connection `binding`, the node's authority mode and its time; it is not signed. Frame types: `HELLO` 0x01, `HELLO_ACK` 0x02, `CLOSE` 0x03, `PING` 0x04, `PONG` 0x05, `IDENTIFY` 0x06, `REQUEST` 0x10, `RESPONSE` 0x11, `AUTH_REQUEST` 0x12, `RECEIPT` 0x13, `STREAM_START` 0x20, `STREAM_TOKEN` 0x21, `STREAM_END` 0x22, `STREAM_CANCEL` 0x23 and `EXT` 0x80. A violation of the format closes the connection with a `CLOSE` code.

- `IDENTIFY` lets a client prove once that it holds an Ed25519 key. The daemon records the key and grants nothing for it; there is no channel binding, so a relay can carry the proof (`00-wire.md` 6.6).
- `AUTH_REQUEST` carries a chain of 1 to 8 grants, a signed invocation and the command; `RECEIPT` is the node's signed statement, sent before the response when the gate authorised the command and it executed (`00-wire.md` 8.5, 8.6).
- Compression is zstd (frame flag bit 0): a single frame, no dictionary, window at most 2^23, the declared length checked before decompression. It is a size optimisation, not a security property.
- A `RESPONSE` is `{ok: result}` or `{err: {code, message[, details]}}`. Callers branch on `code`, never on the message; the codes are `ALL_ERROR_CODES` in `src/spine-protocol/src/body.rs` and the table in `00-wire.md` section 13.
- A body is refused above 1,048,576 CBOR items before it is decoded (`18a9848` entry in the plan log).

`spine_protocol::connection::Connection` implements the state machine for both ends. Removed from this crate: the 2-byte `SP` header and its JSON fallback, `ProtocolHandler`, protocol morphing, padding and speculation (plan Stage 5: `drop-speculation` `eb46c69`, `drop-morphology` `838d363`, `cutover` `96ae4b5`), and the Chameleon key and neural codecs (`relocate-research` `254e642`; they are in `research/spine-protocol-research`). The `MorphProtocol` and `Decoy` HLB instructions still exist in the instruction set and are inert (see "spine-wasm").

**Confidentiality**: none in the frame. Confidentiality and server authentication on the client wire come from TLS 1.3 (rustls) on the TCP and WebSocket listeners, with optional mutual TLS; TLS is off by default, and a non-loopback bind is refused without mutual TLS or an explicit `allow_unauthenticated_remote`.

### 4. spine-compiler

**Purpose**: compiles SPINE Source (HLS) into SPINE Binary (HLB), a stack machine over the `Instruction` enum in `spine-protocol`. The parser uses `nom`. The language is documented in `docs/src/sdk/hls.md`; the points below are those that matter for the architecture.

```hls
state count = 0

fn bump(ev) {
    count = count + ev.amount
}

fn render() {
    element Button {
        on click bump
        text "Add"
    }
}
```

The language has `let` and `state`, functions with parameters and function-local variables, `if`/`else if`/`else`, `while`, `for` over lists, expressions with `?:`, string `+` and `++`, object literals, property and index access, `attribute` lines and `on EVENT HANDLER` in element bodies, and a program result value (`return EXPR` at the top level). Compilation emits HLB instructions; programs with jumps compile to a dispatch loop over basic blocks. Input that cannot be parsed to its end is a compile error. Sources are bounded in size, nesting and operator chains (`19e79bc` entry in the plan log).

**Instruction set**: the structural instructions (`DefineElement`, `SetAttribute`, `AddChild`, `EmitEvent`, `StreamLatent`), state (`DeclareState`, `UpdateState`), stack and control flow (`Push`, `Pop`, `Load`, `Store`, `LoadLocal`, `StoreLocal`, `BinOp`, `UnaryOp`, `Jump`, `JumpIf`, `JumpIfNot`, `Call`, `CallTarget`, `Return`) and stack-based DOM operations, with the full list in `src/spine-protocol/src/lib.rs` (`Instruction`) and `docs/spec/00-wire.md`. `MorphProtocol` and `Decoy` are still in the enum; the executor accepts them and does nothing.

### 5. spine-wasm

**Purpose**: the execution layer. It turns HLB into WebAssembly text and runs it with `wasmtime`; host functions are the only way for a program to act.

- Confinement and metering: host budgets are checked before allocating, host calls draw on fuel, a store memory limiter, an instruction cap, and every requested capability is checked before any action is carried out (`729a6f4` entry).
- A 2 s wall-clock deadline, enforced at each host call and by wasmtime epoch interruption at function entries and loop headers (`19531c6`, `d537316` entries). One host call and compilation are outside the deadline.
- `WasmRuntime::execute` runs the top level, then `render` if exported; `execute_event(binary, handler, payload)` runs the top level, one `on:`-exported handler and `render`. The result carries the elements, events, actions, statistics and the program's result `value`. There is no daemon command or wire frame for dispatching an event.
- Not connected to tasks, and no deterministic replay for audit.
- `MorphProtocol` and `Decoy` are host functions that count an instruction and do nothing (`src/spine-wasm/src/lib.rs`); no traffic is generated and the native wire has no traffic-analysis resistance.

The daemon's Virtual DOM (`src/spine-core/src/vdom.rs`, `VirtualDom` and `VNode`) is built from a `WasmExecutionResult` and can render a UR string, a JSON tree and a diff against an earlier tree.

### 6. spine-authority

**Purpose**: layer 3 as a pure library with no I/O and no clock (`docs/spec/03-authority.md`, vectors in `03-authority.vectors.json`).

- Grants and invocations are deterministic CBOR under domain strings; delegation can only narrow scope, shorten lifetime or lower a limit; verification is eleven steps with one denial family per step.
- Revocation records and feed heads are signed and loaded all-or-nothing; receipts are signed by the recipient; the usage ledger charges every limited grant in a chain or none.
- `spine-core` builds the gate on it (`AuthorityGate`) and a durable ledger (`DurableLedger`); revocations are read from local files; nothing distributes a revocation feed or stores receipts.
- Provisional decisions P1 to P67 are listed in the specification and are the owner's to overturn.

### 7. spine-name

**Purpose**: layer 2, the name and record model (`docs/spec/02-names.md`, vectors in `02-names.vectors.json`).

- A name is a `spine://` URI whose authority is a key (`did:`, a base32 Ed25519 key), a content hash (`blob:`, immutable) or a capability term (`cap:`, which resolves to providers). A `NameRecord` is signed over a length-prefixed layout that covers every field; its lifetime is at most 7 days and a tombstone revokes it.
- Resource ids commit to the content type and the bytes (`spine_name::resource_id`).
- Key succession: a name commits to an inception key and a signed log of pre-committed next keys with a permanent retire entry and equivocation proofs.
- A record store with replica placement, expiry and eviction; a routing table; lookups that wait for a quorum of distinct peers and prefer the highest sequence.

### 8. spine-session and spine-mesh

**spine-session** holds the mesh handshake, `spine-mesh-hs-v1` (`src/spine-session/src/handshake.rs`, no workspace dependencies): ML-KEM-768 (FIPS 203) for the key exchange, Ed25519 signatures for identity, HKDF-SHA-256 for keys and AES-256-GCM for records with a counter nonce per direction. It has no independent review, no key confirmation and no rekeying (`HANDSHAKE-REVIEW.md`; `docs/spec/01-session.md`); that is an open item in the plan, not a claim.

**spine-mesh** is the node-to-node layer: identities and self-certifying agent ids, signed envelopes (signature v3 over deterministic CBOR), the name service over the mesh (`naming`, `naming_mesh`), and the TCP, WebSocket and QUIC transports (`mesh_tcp`, `mesh_ws`, `mesh_quic`), each with connection limits and bounded frames. A key is pinned on dial (`PinMismatch` is a hard error); a bare seed is accepted once per process (trust on first use). The daemon uses the TCP transport only; the WebSocket and QUIC paths are exercised by tests.

### 9. spine-agent

**Purpose**: the Rust SDK for the daemon. `AgentClient` connects over TCP, TLS (`connect_tls`) or WebSocket (`connect_ws`), handles the handshake and `IDENTIFY`, and exposes the commands (navigate, `get_ur`, execute HLS, names, resources with `*_with_log` variants for rotated names, `request_authorized` for invocations with receipt verification). It verifies name evidence itself and treats evidence that does not verify as an error distinct from "not found".

```rust
let mut client = AgentClient::connect("127.0.0.1:8080").await?;
client.navigate("https://example.com").await?;
let ur = client.get_ur().await?;
let binary = Compiler::compile("element App {}")?;
let result = client.execute_binary(binary).await?;
```

### 10. Edge adapters

Adapters shape no layer. The gateway and `spine mcp` are clients of the daemon.

- **spine-gateway**: an Axum HTTP gateway: sessions, navigation, HLS execution, names, resources, an OpenAI-compatible `/v1/chat/completions` with SSE, Swagger UI, `/health`, `/ready`, `/metrics`. Large JSON routes share permits and a body item bound. It attaches no credentials unless `SPINE_GATEWAY_AUTH_CHAIN`, `SPINE_GATEWAY_AUTH_KEY` and `SPINE_GATEWAY_AUTH_NODE_KEY` are all set (decision P67); with them it holds that authority for every caller of the bearer token.
- **spine-cli**: `spine` with `init`, `connect`, `query`, `deploy`, `benchmark`, `status`, `cert`, `name` (including `rotate`, `retire`, `revoke`, `verify`), `task`, `authority` (keygen, issue-root, delegate, inspect, revoke) and `mcp` (native tools over MCP stdio).
- **spine-grpc**: a tonic `AgentService` bridge over `spine-protocol` types for tool calls, capabilities and streaming.
- **spine-ffi**: a C interface (15 `spine_*` functions, `include/spine.h`), plain TCP only. `src/spine-go` is a cgo binding on it; `src/spine-python` (PyO3) and `src/spine-js` (wasm-bindgen, offline parsing and compiling only) are outside the root workspace.
- **spine-web**: an umbrella crate re-exporting the components behind feature flags; its `research` feature is opt-in.

### 11. Supporting crates

- **spine-transport**: pooled buffers, BBR congestion control, connection pooling and its own CRC32-checked binary framing (a 12-byte header), separate from the native wire. `io_uring` is not implemented: the non-default feature builds types that perform no I/O and waiting on it returns `Unsupported`. Its QUIC frame reader grows its buffer as payload arrives.
- **spine-stream**: stream multiplexing, AIMD flow control, chunked transfer with bounded decompression and priority queues. No shipped binary calls it.
- **spine-storage**: the `StorageBackend` trait with in-memory, SQLite (default, WAL) and optional RocksDB backends, and a typed wrapper; it holds the name, resource, task and knowledge stores of the daemon.
- **spine-cache**: a tiered L1 (memory), L2 (memory-mapped file) and L3 (remote trait) cache.

## The `research/` workspace

`research/` is a second, independent workspace (`research/Cargo.toml`, own lockfile, built with `cd research && cargo build`) holding the experimental, unreviewed crates: `spine-agentic`, `spine-browser`, `spine-cluster`, `spine-crypto`, `spine-embedded`, `spine-gpu`, `spine-human`, `spine-k8s`, `spine-kernel`, `spine-knowledge`, `spine-mechgen`, `spine-neural`, `spine-nostd`, `spine-protocol-research` and `spine-recursive`. It moved out of the root workspace in `a580b33`, and the root default build reaches none of it (plan Stage 4). Root crates reach it only through optional `research` features (`spine-core`, `spine-agent`, `spine-gateway`, `spine-web`), and `spine-nostd` and `spine-embedded` are dev-dependencies of `spine-protocol` and `spine-agent`. None of it is on the native wire, and a node refuses `authority.mode = "required"` in a research build.

What each part is, for orientation (none of these is a protocol layer):

- Neural and prediction code: `spine-neural` (VAE and Titans/MIRAS latent encoders), the Titans predictor and Ring-LWE and hash-chain key-evolution experiments in `spine-crypto`, the Chameleon latent-space key and the Titans latent codec in `spine-protocol-research`. They are keyed projections and predictors, not encryption, and make no confidentiality or traffic-analysis claim. The Titans/MIRAS background is the framework described at <https://research.google/blog/titans-miras-helping-ai-have-long-term-memory/>.
- Agent frameworks and coordination: `spine-agentic` (swarm, cognition, marketplace, identity and game-theory experiments), `spine-cluster` (consistent hashing, heartbeats, Sybil-resistance code including Argon2id proof of work), `spine-knowledge` (a CRDT knowledge base), `spine-recursive` (recursive language model retrieval with several LLM dispatchers), `spine-mechgen` (a bridge from ABL envelopes).
- The legacy web bridge: `spine-human` transpiles HTML into HLS; the daemon calls it on `Navigate` only in a `research` build.
- Platform and hardware: `spine-browser` (an egui GUI built on `spine-agent`), `spine-kernel` (SIMD, allocators, lock-free structures, optional `io_uring`), `spine-gpu` (wgpu and CPU compute backends), `spine-k8s` (an operator), `spine-nostd` and `spine-embedded` (no_std and embedded targets).

Earlier versions of this document described these as layers of the stack and gave measurements for them (SIMD throughput, allocator latency, binary sizes, latency targets). Those figures were not measured on the current code and have been removed.

## Security Model

State as of this commit (`SECURITY_AUDIT.md`, `THREAT_MODEL.md` and `docs/spec/03-authority.md` are the detailed sources):

- **Native wire**: TLS 1.3 with optional client certificates is the only confidentiality and server authentication, and it is off by default. There is no SPINE-level encryption, obfuscation, padding, morphing or traffic-analysis resistance on this path.
- **Authority**: enforced only in `[authority] mode = "required"`; the default `off` gives every connected client operator-level access. `required` has known gaps: `HELLO_ACK` is unsigned, there is no channel binding, an invocation's `cost` and `bytes` are declared by the invoker, revocation is read from local files.
- **Mesh**: the `spine-session` handshake and signed envelopes, with pinned keys on dial, are unreviewed.
- **Names**: signed records and succession logs verify from the inception key without trusting a node; a tombstone can be evicted, and only a retire entry is permanent.
- **Input bounds**: frame, body-item, JSON-item, parse-depth, parse-time, compile-size and fetch-size limits are in place on the daemon, mesh and gateway (plan verification log, 2026-12-04 and 2026-12-05 entries).
- **Execution**: `execute_binary` is confined and metered as described under spine-wasm; it is mediated by the gate in `required` mode.

## Verification

CI on pull request #49 is the verification of record. The latest recorded entry (`b31b86d`, Linux, root workspace) lists 68 suites, 2,169 passed, 0 failed and 3 ignored, with lint, docs, MSRV 1.89, coverage, the research jobs, wire vectors, audit and deny passing; later commits have no recorded CI result. See the verification log in [the completion plan](COMPLETION_PLAN.md).

## Conclusion

SPINE provides a tool for AI agents to read the web as structured, semantic content and to publish, discover and call each other under verifiable names and delegated authority. What remains open (independent review of the handshake, objects with provenance, discovery admission costs, release) is tracked in the completion plan.
