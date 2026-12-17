# SPINE Threat Model

**Status of this document.** Updated 2026-12-17 for the Stage 5–12 implementation on branch `completion/agent-web` (SPINE 3.0.0 development line). It describes the default build of the daemon (`spine-core` without the `research` or `quic` features) and the stack crates under `src/`. Research crates under `research/` are not covered except where named as not deployed. Every statement about what is enforced cites a file and function. Earlier text describing stake-weighted voting, reputation, working-memory isolation, and Chameleon/RLWE as deployed mitigations has been removed: none of those is in the default daemon.

## The largest residual risks, stated first

These are the points most easy to overstate. Read them before the rest.

1. **The authority gate is enforced only in `[authority] mode = "required"`, and the default mode remains `off` pending external cryptographic review.** With the default `off`, **any client that can connect to the native port has operator-level access to all 21 commands**, including `navigate`, `execute_binary`, `mesh_call`, `publish_name`, and `publish_resource`. In `required` mode, plain `REQUEST` frames are refused `authority_required`, `AUTH_REQUEST` frames are verified with server-measured `cost`/`bytes` floors (`AuthorityGate::authorize_measured`), mesh task RPCs require signed `TaskAuth` chains, Layer 2 CBOR revocation feeds and per-effect-class staleness bounds are supported, and signed receipts are retained in `ReceiptStore`. On TLS 1.3 and QUIC connections, `IDENTIFY` is bound to the outer transport via RFC 5705 exporter `EXPORTER-spine-wire-v1`; over plaintext TCP there is no outer transport binding.
2. **The mesh session handshake (`spine-mesh-noise-v2\0`) has had no independent external cryptographic review.** Stage 8 replaced the legacy 2-message handshake (`spine-mesh-hs-v1`) with a 3-message Noise XX-style hybrid X25519 + ML-KEM-768 + Ed25519 handshake (`src/spine-session/src/handshake.rs`) providing identity hiding, canonical strict Ed25519 verification, Msg 3 key confirmation, automatic HKDF key ratcheting every `2^20` frames, and QUIC TLS 1.3 channel binding (`EXPORTER-spine-mesh-v2`). Independent external review (`HANDSHAKE-REVIEW.md`, `docs/CRYPTO_REVIEW_PACKET.md`) and machine-checked Tamarin proof execution (`formal/tamarin/README.md`) remain open external prerequisites before relying on `spine-session` for untrusted Internet deployments.
3. **The log in a resolve answer is only as long as the node holds it.** `NameResolution::Resolved` carries the node's succession log and `retired`, `compromised`, and `revoked` carry their evidence (`docs/spec/00-wire.md` 12.5); `StaleCache` entries revalidate over the mesh before falling back, equivocation log pairs propagate over the mesh so compromised names return `NameResolution::Compromised`, rotated current keys can authorize `delete_resource`, and `POST /v1/resources` accepts an optional `succession_log`. What remains: a node that is partitioned or behind holds a shorter log than exists (`02-names.md` 10.8), and a client holding no superseding entry accepts a record signed by an older key if the record carries no head claim (10.6).
4. **Publisher keys are free to mint, so per-publisher quotas bound a key, not a party.** A `did:` name is a fresh Ed25519 key. Optional Argon2id admission stamps (`namespace.capability_admission_bits`, off by default) price capability publication per key/epoch; without them, an adversary with many keys is bounded only by the global store and admission limits.
5. **Tombstones survive restarts via `BackendReplicaStore`, but an evicted tombstone still allows resurrection until expiry.** Replicated records and tombstones persist in `spine-mesh-replicas-v1` when `records_path` is set; tombstones are capped at half of `RecordStore` capacity and evicted only when no live record remains. Only a `retire` succession-log entry is permanent for verifiers holding the log.
6. **One host call in `execute_binary` is not interruptible, and compile time is outside the 2 s deadline.** The deadline is checked at host calls (`src/spine-wasm/src/lib.rs`, `DEFAULT_EXECUTION_DEADLINE`) and by wasmtime epoch interruption every `EPOCH_TICK` (100 ms) at function entries and loop headers. Compilation is bounded by `MAX_INSTRUCTIONS` (65,536) and `MAX_STRING_DATA_BYTES` (64 KiB).
7. **Mesh WebSocket and QUIC transports are implemented and tested in `spine-mesh` (including key-pinned encrypted `Application` over WebSocket and RFC 5705 channel-bound `connect_to_key` over QUIC), while `spine-core` itself uses `TcpNameTransport` by default.** QUIC flow-control windows remain at quinn defaults.

## Overview

SPINE is a headless semantic browser and name layer for software agents. The daemon (`spine-core`) listens on a native client port (TCP, plus WebSocket on port + 1, plus QUIC on port + 2 only in a build with `--features quic`), on a mesh port, and on a metrics port. The native client wire is spine-wire v1 (`docs/spec/00-wire.md`): frames and deterministic-CBOR bodies, 21 commands, no encryption or authentication of its own. Confidentiality and server authentication on that path come from TLS only. There is no SPINE-level encryption, obfuscation, morphing, padding or traffic-analysis resistance on it. This document states what each part defends against, what it does not, and where the code that does the defending lives.

## What SPINE is not

- **Not an access-control system today.** See risk 1.
- **Not a replacement for TLS.** The native wire relies on it.
- **Not post-quantum end to end.** The mesh handshake's key exchange is ML-KEM-768; its signatures are Ed25519, so authentication is classical. The native wire's TLS is whatever rustls negotiates.
- **Not a trustless system.** First contact with an unconfigured mesh seed is trust on first use (below).
- **Not anonymous.** Peers see IP addresses; observers see sizes and timing.

## How the native port is exposed (TLS and who may connect)

Rule, from `SpineConfig::validate` (`src/spine-core/src/config.rs:562-598`):

- `tls.enabled` defaults to false and `server.host` to `127.0.0.1`. With defaults, the native wire is plaintext on loopback.
- `tls.mutual_tls` requires TLS enabled and an explicit CA path; a client revocation list requires mutual TLS.
- A `server.host` that is not loopback is **refused at start-up** unless `tls.mutual_tls` is on or `server.allow_unauthenticated_remote = true`. Server-only TLS does not satisfy the rule. Setting the flag is the operator stating that the network is trusted: with the flag, TLS off and a wide bind, the native port is plaintext and open to anyone who can reach it.
- The mesh listener binds `server.host`, so a non-loopback host exposes it; the metrics listener binds `server.metrics_host` (`ServerConfig::metrics_bind_host`), which is loopback unless set, and a non-loopback value is refused unless `allow_unauthenticated_remote = true` (`SpineConfig::validate`). Mutual TLS covers neither: the metrics listener has no authentication, and the mesh listener has its own handshake.
- A `research` build also binds a cluster listener on `server.host`, with no TLS and no authentication. Mutual TLS does not protect it, so in that build a non-loopback host is refused unless `server.allow_unauthenticated_remote = true` (`SpineConfig::validate`; verification log, `de83cf7`), and `authority.mode = "required"` is refused (`AuthorityConfig::validate_for_node`). `spine init --tls` writes a loopback bind (`6626afc`).
- TLS applies to native TCP and to the WebSocket port. A build with `--features quic` refuses to start when `tls.enabled` is true (`main.rs` `anyhow::ensure!(!config.tls.enabled, ...)`), because the QUIC listener cannot enforce the TLS policy; it uses an ephemeral certificate that clients cannot obtain, and there is no QUIC client in the SDK. QUIC is not built by default and no CI job exercises it.
- With mutual TLS, authentication is an X.509 client certificate. A client may also prove that it holds an Ed25519 key with `IDENTIFY` (`docs/spec/00-wire.md` 6.6); the daemon records the key for the life of the connection and logs it at debug level, and it grants nothing, except that in `audit` and `required` an `AUTH_REQUEST` on an identified connection must be signed by that key: an identified and an anonymous client get the same answers to a plain request. The proof is not bound to the channel, so a relay can carry it; keys are free to mint, so they are never a metric label. There is no per-client role.
- Certificate rotation requires a restart (`docs/NATIVE_OPERATIONS.md`).

## Adversary tiers

### Tier 1: passive network observer

**Capabilities**: packet capture, timing analysis, traffic correlation.
**Enforced today**: native wire, only if TLS is enabled; mesh, always (the daemon uses the encrypted TCP transport, `namespace.rs:232`). Metrics, `/ready` and the gateway use plain HTTP unless fronted by something else.
**Residual**: message sizes and timing are visible on both paths; the mesh handshake sends both identities and signatures in clear (no identity hiding). The Chameleon encoder and latent codec exist only in `research/spine-protocol-research` and are not a mitigation.

### Tier 2: active network attacker (man in the middle)

**Capabilities**: injection, replay, connection hijacking.
**Enforced today**:
- Native wire with TLS: rustls authenticates the server certificate; with mutual TLS it authenticates the client. Without TLS nothing authenticates anything.
- Mesh: signed ephemeral ML-KEM-768 exchange with Ed25519 identity signatures (`handshake.rs` `Initiator::start_with_rng`, `Initiator::finish`, `Responder::accept_with_rng`), HKDF-SHA-256 key derivation with a per-direction key, and AES-256-GCM frames with a strict counter that is also the AAD (`Session::seal` `:483`, `Session::open` `:509`). Signatures are verified with `verify_strict` (`handshake.rs:168`).
**Residual**: see "Deployed mesh handshake" for what the handshake does not give, and risk 2 for the lack of external review.

### Tier 3: compromised or malicious peer node

**Capabilities**: speaks the mesh protocol with its own valid key, announces records, answers lookups, sends referrals.
**Enforced today**: see threats M1 to M4 below. A peer cannot forge another node's identity (the agent id is derived from the key, `SigningIdentity::new`; a pair that does not derive is dropped and counted). It can mint unlimited identities.
**Residual**: no Sybil resistance is on by default in the stack crates; an optional proof of work for capability publishing exists and is off unless an operator sets it (section 2026-12-08). The earlier claims of stake-weighted voting, slashing and reputation describe `research/spine-cluster` and are not in the default daemon.

### Tier 4: store now, decrypt later

**Enforced today**: mesh confidentiality rests on ML-KEM-768 (FIPS 203) with a fresh ephemeral key per connection, so later compromise of a long-term Ed25519 key reveals nothing about past mesh traffic. The native wire's confidentiality is TLS and inherits whatever rustls negotiates.
**Residual**: no part of this is externally reviewed; authentication is classical; the research RLWE code (`research/spine-crypto`) is not used by the daemon and no claim is made for it. No crate is a FIPS 140-3 validated module.

## Threats, by asset

Each threat gives the asset, the adversary, what is enforced today and where, and the residual risk.

### N1. The node's authority over itself (the native command surface)

- **Asset**: the node's outbound network position, its signing key, its stores and its CPU.
- **Adversary**: any client that can open a native connection; any malicious page content that steers an agent holding such a connection.
- **Enforced**: reachability only (the TLS rule above); admission bounds (N6). Per connection: a token bucket of 100 commands refilled at 10 per second (`main.rs` `check_rate_limit`, applied in `handle_command` before a session is created); `max_inflight` 8 (`spine-protocol` `native.rs:127`, `DAEMON_MAX_INFLIGHT`), beyond which a request is answered `overloaded`.
- **Enforced in mode `required` only** (`authority.rs` `classify`, an exhaustive match over the 21 commands; `authority_audit.rs`; `main.rs` `answer_job` and `admit_auth_job`): a plain `REQUEST` is refused `authority_required` before its body is decoded (no session, no effect); an `AUTH_REQUEST` runs only if the gate authorised exactly that command (the invocation names the command's action, an effect class at least its own, exactly its node resource, and the SHA-256 of the command bytes the node received), the nonce and the charge are written to the durable ledger before the command runs, and a refusal records nothing. All three native listeners (TCP/TLS, WebSocket, QUIC) share the one handler. Start-up refuses `required` when it cannot be honoured: a `research` build, `namespace.tasks_enabled`, no node key file, no durable ledger, no revocation source or one that cannot be read. Revocations come from local files read at start-up and every `revocations_reload_secs`; a failed read keeps the last good set; once the data is older than `revocations_max_age_secs` every command is refused at step 8. Inbound mesh application calls are not served (`unsupported`). An `execute_binary` program that declares `network`, `storage` or `search` is refused `capability_denied` (the invocation covers `node/binaries` only). An `AUTH_REQUEST` costs the node up to nine signature checks, so it is charged to the connection's command bucket before the gate runs, and the verdict log is limited to 20 lines per second. In `off` and `audit` nothing is enforced; the classification only logs and counts in `audit`.
- **Residual**: with `off` (the default), total: treat every client that can connect as the operator. With `required`: whoever can read the node key file is the root of authority and can issue any grant; a revocation takes effect at the next successful reload, so it lags by up to `revocations_reload_secs`, and if reloads fail the old set is used until `revocations_max_age_secs`; there is no network revocation feed; **not mediated** are the metrics, health and readiness listener (read-only, runs no command, no authentication) and the mesh name protocol (signed records into a bounded cache); without TLS a chain and invocation cross the wire in the clear (they are bearer credentials only together with the invoker's key, but they disclose who may do what); authorisations are serialised by one ledger lock, so throughput is bounded by one verification at a time; a charge made for a command the node then refuses for its own reasons (tool rate limit, session capacity) is not refunded; grant windows and invocation freshness depend on the node's clock; the gateway attaches no credentials by default and then cannot be used against a `required` node (with `SPINE_GATEWAY_AUTH_*` it holds a chain of its own: see N9); the authority crate and gate have had no external review. The gateway bearer token (N9) and mutual TLS do not create per-user roles; a grant does.

### N2. Identity pins and mesh peer authentication

- **Asset**: the binding between an agent id and the Ed25519 key that signs records and holds the connection.
- **Adversary**: a network attacker or a malicious referrer.
- **Enforced**: every authenticated mesh dial carries an expected key. A pooled dial expects the key named by the hello, ack or referral that introduced the peer, or the signed `recipient_key` of an application call; a bare seed address is accepted on first contact only, its key recorded and required for every later dial in the process; `[namespace.seed_keys]` configures a seed's key from the first dial. The writer is `pin_if_absent` (`src/spine-mesh/src/mesh_tcp.rs:499`): the first claim stands and later referrals cannot replace it. A mismatch is a hard failure (`NameMeshError::PinMismatch`, logged and counted). The agent id is derived from the public key (`SigningIdentity::new`, `from_seed`); a hello, ack, referral or application message whose id is not the derivation of its key is dropped and counted. A `NameResolveResponse` is absorbed only when its envelope signature verifies under a key recorded for the sender and, on an authenticated connection, that key equals the session key.
- **Enforced, routing**: `NameService::mark_unreachable` soft-marks a routing entry; lookups, referrals and closest-peer answers skip a marked node, and the entry keeps its slot until a newcomer replaces it, the peer is heard from again, or `prune_stale` drops it (verification log, `6626afc`; `CHANGELOG.md`).
- **Residual**: pins are in memory and forgotten on restart; an unconfigured or DNS-discovered seed is trust on first use once per process; a pin from a referral is the referrer's unsigned claim, so a malicious referrer can make dials to an id it names first fail (it cannot make them reach an impostor); the pin tables stop recording at 1,024 entries (`MAX_KNOWN_PEERS`, `mesh_tcp.rs:69`); the replay guard for mesh RPC has a 120 s window, 4,096 entries and 256 per verified key (verification log; its persistence was not checked). A genuine resolve response can be replayed on an unauthenticated connection while its lookup is open (verification log, `faa5aaa`; not re-checked here).

### N3. Mesh over QUIC and WebSocket

- **Asset**: as N2.
- **Adversary**: a party able to terminate TLS.
- **Enforced** (library only; the daemon uses TCP): the QUIC client no longer accepts any certificate; it verifies against an empty set that a deployment fills with `QuicNameTransport::trust_certificate` (`mesh_quic.rs:252`). The key proved by the first-stream handshake is kept for the connection and passed to the handlers for every stream; application calls over QUIC require the connection key to equal the signed recipient key.
- **Residual**: the handshake is not bound to the TLS channel, so a party that can terminate TLS with a certificate the client trusts can relay a genuine peer's handshake and sit in the middle; closing it needs a channel-context input in `spine-session`, which is not implemented. Since the daemon does not use these transports, the exposure is to anyone who builds on the library.

### N4. Name records: forgery, staleness, revocation

- **Asset**: the binding of a name to endpoints and content.
- **Adversary**: a peer or a replayer.
- **Enforced** (`src/spine-name`): a record is signed by the name's own key and `verify` uses strict Ed25519 (`record.rs`); a TTL is at most 7 days (refused at signing and by `verify`); a record dated more than 300 s ahead of the verifier's clock is refused at admission (`validate_not_postdated`), including at the daemon's resource store; a tombstone is an ordinary record with the signed meta entry `spine.revoked`, the maximum TTL and nothing else, ordered above a same-`seq` record, and a store holding one refuses lower or equal `seq`; a full store drops lapsed records first, then evicts the furthest live record, and caps tombstones at half of capacity (`RecordStore::put`; decisions 47, 48, 52); a node's own publication into a full store answers `Capacity` and replicates nothing; republishing a record the node already outranks answers `StalePublication`.
- **Residual**: the wire has no revoked outcome, so the daemon reports a tombstoned name as `invalid` with a reason; revocation lasts at most as long as the tombstone and an evicted tombstone allows resurrection (risk 5); the replay argument assumes the owner assigns `seq` in publication order; `AgentId` is derived from a key but the label a peer attaches to a message is still the sender's claim until the signature is checked.

### N5. Names across key change (succession)

- **Asset**: a name that outlives a key.
- **Adversary**: a holder of a leaked or superseded key; a peer that forks a name's history.
- **Enforced** (`spine-name` `succession.rs`, `logbook.rs`; `spine-mesh` `naming.rs`, `naming_mesh.rs`; `spine-core` daemon): signed succession logs of at most 64 entries; each rotation is signed by the current key and commits to the next; a retire entry ends the name for verifiers that hold the log; a record signed by a superseded key is refused whatever its remaining lifetime; two valid, non-prefix logs are an equivocation proof and the name then fails closed for good at that verifier; every admission point checks against the held log, and each store keeps the best verified log per name, persisted beside the records; the log travels with the record on announce and in lookup responses; a node that refuses an announced record for want of its log sends one fetch to the announcer (bounded: one per name per 60 s, 64 names tracked, 8 per peer per 60 s); the daemon accepts the log on `publish_name` and `publish_resource`; the mesh service's logs and proofs are persisted when `namespace.records_path` is set, written before they are applied, and rows that do not verify are dropped and deleted at load; an equivocation proof is answered as its two logs when a peer asks.
- **Residual** (`docs/spec/02-names.md` 10.4, 10.8, 10.11): before entry 1 exists the inception key alone can take or retire a name; a lost current key cannot be recovered; a holder of a superseded key can still sign for verifiers that lack the superseding entry, with no 7-day bound on fresh records; a retire is permanent only where the log is held; a record that arrives ahead of its log is refused, not fetched, except for the single announcer fetch; a lookup whose peers all answer ahead of their log ends not found; a proof is not pushed (risk 5); the daemon has no commands to rotate or retire (the CLI commands are offline); the wire has no retired or compromised outcome; a blob stored before a rotation stays readable by id (decision 41); the gateway cannot serve a rotated name's resource at all; a rotated name whose inception key is the node key is not renewed by the node; and risk 3.

### N6. Resource exhaustion on the native and mesh ports

- **Asset**: availability.
- **Adversary**: a connecting client or peer.
- **Enforced**: `server.max_connections` 256 and `max_connections_per_ip` 50 across TCP, WebSocket and QUIC, including unfinished handshakes, refused immediately beyond the limit and released on close; 10 s for TLS and WebSocket upgrade and for QUIC connect and first stream; `server.hello_timeout_secs` (10) for `HELLO`, after which the daemon closes with `CLOSE(timeout)`; `idle_timeout_secs` (300) restarted by any frame; a frame is capped at the negotiated 16 MiB (64 KiB before `HELLO`) before any body is allocated; a body a server receives is also capped at 1,048,576 CBOR data items (`MAX_BODY_ITEMS`, checked by the same scan that checks determinism and stopping at the first item past it), because a 16 MiB body of one-byte items would otherwise decode to roughly 500 MiB of `serde_json::Value`s and `String`s (estimated from type sizes, not measured), and that multiplies by the number of connections; clients do not bound the answers they receive; a compressed body declares its length, checked before decompression, with an 8 MiB zstd window; 30 s write deadline; `max_sessions` 1,000 and a retention timer for detached sessions. Mesh TCP listeners (inbound and outbound, 64 connections each by default, 1 to 1,024 configurable) have handshake, write, frame and queue timeouts, a 64-envelope inbound queue, a 4 MiB frame cap and a cap of 262,144 JSON items per envelope (`MAX_ENVELOPE_ITEMS`, counted before decoding, because 4 MiB of two-byte items would otherwise decode to roughly 64 MiB per envelope; estimated, not measured); the QUIC and WebSocket mesh listeners take the same `ConnectionLimits` (connection semaphore with immediate refusal, handshake and frame timeouts, at most 64 served streams per QUIC connection, the frame reader allocates as bytes arrive; `QuicConnection::recv_frame` in `spine-transport` grows its buffer as bytes arrive too since `6626afc`, and the daemon does not use that path).
- **Residual**: these are component bounds, not a process-wide memory guarantee or a sustained-load result; QUIC receive windows are library defaults; a silent client holds one admission slot for up to the hello timeout; `server.max_connections` is global, so a single well-placed client population can consume it. Sustained resource measurements remain open.

### N7. `execute_binary`: client-supplied programs

- **Asset**: the daemon's CPU, memory and its outbound position.
- **Adversary**: any client (N1).
- **Enforced** (`src/spine-wasm/src/lib.rs`; `src/spine-core/src/main.rs` `BrowserCommand::ExecuteBinary`, line 1062): no WASI, network or filesystem import; wasmtime `consume_fuel` with a 1,000,000,000 default budget; host calls draw on fuel (`HOST_CALL_FUEL` 64) and are charged against byte and value budgets checked before allocating (`MAX_VALUE_BYTES` 64 KiB, `MAX_LIVE_BYTES` 1 MiB, `MAX_STRING_DATA_BYTES` 64 KiB, `MAX_ELEMENTS`, `MAX_EVENTS`, `MAX_ACTIONS` 64 and others); instruction cap 65,536 (refused while the command is decoded, before the program is built in memory); a store memory limiter (256 pages, 16 MiB); a 2 s wall-clock deadline checked at each host call and, by epoch interruption, at function entries and loop headers; execution on `spawn_blocking` behind 4 process-wide permits, with `overloaded` after 2 s of waiting for a permit; the declared capability list is checked against every action the program produced (`navigate` needs `network`, `search` needs `search`, `store_knowledge` needs `storage`) before any is carried out; at most 4 navigations per call; at most 256 state variables and 1,024 knowledge entries per session (past it `knowledge_capacity`); knowledge is written under the caller's session; a program that fails to compile or run is `execution_failed`, not a daemon abort.
- **Program result and events**: a top-level `return EXPR` is the program's result, `WasmExecutionResult.value`, returned as `value` in the daemon's `execute_binary` reply and through the gateway's execute route; it carries no authority. `WasmRuntime::execute_event(binary, handler, payload)` exists in `spine-wasm` and nothing in the daemon, gateway or wire calls it, so a remote client cannot dispatch an event (verification log, `b31b86d`); see the 2026-12-07 subsection for what it trusts.
- **Not enforced**: that the client may run programs at all (N1: in mode `required` the grant decides, and a program declaring `network`, `storage` or `search` is refused). A `navigate` action in a program uses the outbound policy (N8), not the client's authority.
- **Fixed 2026-12-04**: until then a newline in a tag, an attribute key or value, or an event or state name ended a comment in the generated WebAssembly text, and the rest of the string became instructions of the guest. That broke the assumption the bounds above rest on (a guest that is a straight line of host calls): a loop without a host call is never stopped by the deadline, and bulk memory instructions make fuel a weak bound on time. It gave no host access. Those strings are no longer written outside escaped data segments (`HlbToWatCompiler::compile` and its test). The bounds above that count work in host calls are sound only while every instruction of the guest comes from the generator, and nothing checks the generated module for loops. The wall-clock deadline no longer depends on that: a loop with no host call is stopped by epoch interruption (at the time, defence in depth for a guest with no loop). Since `ff40473` (2026-12-05) a program that holds `if`, `while` or a user function call compiles to a dispatch loop over basic blocks, so the generated guest does contain a loop; it is stopped by fuel, by the epoch trap at the dispatch loop's header and by the deadline at each host call, and `MAX_CALL_DEPTH` (256) and `MAX_BASIC_BLOCKS` (4,096) bound call nesting and program shape (`src/spine-wasm/src/lib.rs`). A program with none of these compiles to the straight-line body described above.
- **Residual**: risk 6; the permits are process-wide, so one client can hold all four for the run time and make others see `overloaded`; `get_ur` on a page not yet parsed takes one of the same four permits for the whole parse (`spine_parser::parse_html` in `spawn_blocking`, time quadratic in nesting depth for a very deep page, estimated and not measured, and not cancellable), so a few such requests starve `execute_binary` and each other; navigations spawned by a program run detached and accumulate across calls up to the per-connection command rate; a program that requests an action the daemon does not perform (`search` without `research`; `query_knowledge` and `reason` in any build) is refused whole with `action_unsupported` instead of being answered `executed` (`actions.rs`).

### N8. Outbound fetch from `navigate` and program navigation (SSRF)

- **Asset**: internal network services and cloud metadata endpoints reachable from the node.
- **Adversary**: any client (N1) naming a URL; a hostile DNS answer.
- **Enforced** (`src/spine-core/src/outbound.rs`; defaults in `FetchConfig`): `http` and `https` only; no credentials or fragments in the URL; URLs at most 8 KiB; ports limited to `allowed_ports` (default 80 and 443) and checked before any DNS lookup, except for configured internal origins; one DNS resolution per fetch, at most 64 answers, and **every** answer must be a public unicast address (`public_address`, `:188`: loopback, private, link-local, shared, multicast, documentation, benchmarking and reserved ranges are refused; IPv6 only inside 2000::/3 minus documentation and transition ranges; IPv4-mapped IPv6 is judged as IPv4); the connection is pinned to those checked addresses (`resolve_to_addrs`, `:480`) on a fresh client per fetch, so a second resolution cannot differ; no redirects (a 3xx is `outbound_redirect_denied`), no proxies, no compressed responses; response bytes counted as they arrive against `max_response_bytes` (2 MiB default, 8 MiB maximum); a per-chunk read timeout (10 s) and a total timeout (30 s); at most 16 concurrent fetches (`outbound_busy` beyond) and 4 per caller session (`max_concurrent_per_caller`); an operator exception in `internal_origins` matches an exact scheme, host and port, and an exception naming a literal link-local (169.254.0.0/16, fe80::/10) or unspecified address is refused at configuration unless `allow_link_local_exceptions = true`, with a log line per exception at start-up. Failures return stable `outbound_*` codes without URL contents, and `/metrics` counts failed calls per code in `spine_outbound_calls_failed_by_code_total{code=...}` over the closed set of 21 codes, with no URL or host label (verification log, `6626afc`).
- **Residual**: an internal-origin exception is authority granted to every native client, because of N1; the policy does not govern operator-configured model endpoints or signed mesh resource endpoints; a body that keeps dripping bytes is cut only by the total timeout; an unknown hostname and an internal one answer with different codes, which leaks a little about internal DNS; the address policy can deny unusual public ranges; the fetched HTML then goes to the parser and, in a `research` build, a transpiler, whose total memory use this bound does not cover; network-level egress policy is still the right second control.

### N9. The HTTP gateway and the diagnostic listeners

- **Asset**: the gateway's routes (sessions, parse, compile, execute, names, resources, chat, embeddings) and the process metrics.
- **Adversary**: any HTTP client that can reach the listener.
- **Enforced**: `spine-gateway` refuses to start unless `SPINE_GATEWAY_BEARER_TOKEN` (non-empty) or `SPINE_GATEWAY_ALLOW_UNAUTH=1` is set, and refuses both (`auth.rs` `AuthMode::resolve`); with a token, `require_bearer` compares in constant time (`subtle::ConstantTimeEq`, `auth.rs:156`); bodies are limited to 8 MiB, and 40 MiB on `/v1/resources` (`main.rs:640`, `:653`); the gateway binds `server.host`. `/metrics`, `/health` and `/ready` on `metrics_port` have no authentication and bind `server.metrics_host` (loopback unless set, whatever `server.host` is); `/metrics` labels come from fixed sets and carry no name, key, peer, session, URL or address (`docs/NATIVE_OPERATIONS.md`). The gateway's `/api/sessions/{id}/execute` forwards to the daemon through the agent client (`spine-gateway` `execute_hls`), so the `execute_binary` limits of N7 apply to it, and its answer carries the program result as `value`. Since 2026-12-05 the routes that take large JSON (`/v1/chat/completions`, `POST /v1/names/resolve`, `/v1/names/publish`, `/v1/resources`, and `/v1/embeddings` in a research build) share 8 permits taken after authentication and before the body is read (503 when none is free); `BoundedJson` refuses a body of more than `MAX_JSON_BODY_ITEMS` (262,144) values and keys with 413 before decoding it; sessions idle for `SPINE_GATEWAY_SESSION_IDLE_SECS` (default 1,800) are removed by a reaper (verification log, `b3dac8e`, `5d2bd08`).
- **Gateway credentials (opt-in; `docs/spec/03-authority.md` P67)**: with `SPINE_GATEWAY_AUTH_CHAIN`, `SPINE_GATEWAY_AUTH_KEY` and `SPINE_GATEWAY_AUTH_NODE_KEY` set, the gateway signs every command it sends to the node, so the gateway bearer token plus the gateway's chain is that chain's authority for whoever holds the token (or reaches the listener with `SPINE_GATEWAY_ALLOW_UNAUTH=1`): the gateway holds ambient authority for all its callers and the node cannot tell them apart. Mitigations: issue the chain narrow (only the node areas the deployment needs, the lowest effect ceiling, `delegable` 0) and short-lived (the gateway refuses to start on an expired chain, and a chain that expires while it runs is refused on every call until the gateway is restarted with a new one); revoke it at the node (`revocations_path`, effective within `revocations_reload_secs`); the credentials require a node in `required`, refuse start-up when partly or badly configured, and pin sessions to the configured backend address; keep the gateway listener on loopback or behind TLS, since the token crosses plain HTTP in the clear. Not done: per-caller chains through the gateway (a gateway protocol change). Whoever can read the gateway's key file can use it against the node directly, within the chain.
- **Residual**: one bearer secret, no per-user roles, and the gateway reaches the daemon as one client with its own identity, so the token does not create tenancy; the diagnostics, the dashboard and the research-feature cluster listener are inside a trusted-operator-network boundary; the research-feature cluster listener has no authentication and the rule that refuses a non-loopback host in that build is stated under "How the native port is exposed"; the configurations in `examples/config` bind loopback; the `/ready` endpoint does not probe model or bridge dependencies.

### N10. Resource store and resource transfer

- **Asset**: stored blobs and the node's disk.
- **Adversary**: a client or peer publishing resources.
- **Enforced** (`src/spine-core/src/resources.rs`): a resource id commits to the content type and bytes (`spine_name::resource_id`, `verify_resource`), checked on every publish and fetch path; the store is 256 MiB with a 64 MiB per-publisher fair share (`MAX_STORED_BYTES`, `FAIR_SHARE_BYTES`); at capacity the oldest unreferenced blob of the most over-share publisher is evicted; a blob is charged to the name's inception key whichever key signed; a blob is hashed on write, at load and on the first read per process; blobs named by a currently published record are protected from eviction until that record expires; the binding record is judged by the local resolver's current key authority (`LocalResolver::authorise`) and refused first if post-dated.
- **Enforced, delete**: `delete_resource` removes a blob only on a proof by the recorded publisher, an Ed25519 signature over a domain-separated message that includes this connection's `binding`, verified strictly before the store is touched (`resource.rs` `verify_delete_proof`); a proof that does not verify is `delete_refused`, a valid proof by a key that does not own the blob is `deleted: false`, so a probe learns nothing about other publishers' blobs; a captured proof does not verify on another connection, and the same proof is refused a second time on its own connection because it carries a nonce the connection remembers (`00-wire.md` 12.2). The command is not authorised by any grant (N1).
- **Residual**: risk 4; the publisher is the name's inception key, so after a rotation the current key cannot delete and the superseded key can (`00-wire.md` 16, item 25); within one connection a captured proof can be repeated, which deletes nothing more; a blob can be published again by anyone holding the signed record; the load pass hashes every stored blob at start-up; a blob stored before a rotation stays readable by id; the first-read verified set is deliberately not seeded from load (corruption between load and first read is detected today).

### N11. Knowledge and session state

- **Asset**: per-session state and the knowledge store.
- **Adversary**: a client filling memory.
- **Enforced** (`main.rs` constants at `:600-613`; `src/spine-core/src/knowledge.rs`): 1,024 knowledge entries per session and 64 KiB per entry for both `store_knowledge` and the entries a program stores; `query_knowledge` returns at most 128 entries without cloning the rest; 256 reactive state variables per session; knowledge is session-scoped and removed with the session; session snapshots are limited to 64 MiB (`session_store.rs:9`).
- **Enforced, daemon-wide**: a 32 MiB byte budget over all knowledge (`knowledge.rs` `KnowledgeBudget`; each entry counts its bytes plus 128), reserved before every store (`store_knowledge`, a program's stores, and the research-only `cluster_shared` and `cluster_consensus` buckets, which now take the per-session entry cap too) and released when a session is reaped; start-up charges what a snapshot restores. A store past it is refused with `knowledge_capacity`, and `delete_knowledge` releases an entry's share. The worst case that remained, of the order of 1,000 x 1,024 x 64 KiB, is closed. The budget is half the 64 MiB snapshot bound; a save that would pass that bound fails, keeps the previous snapshot and is logged, and a start-up that finds a file past it stops.
- **Residual**: reconnecting creates a new session, so the per-session bounds restart while the budget holds. Native session ownership and reconnect or resume are open work: sessions are not tenanted.

### N12. Key material at rest and in memory

- **Asset**: the node's Ed25519 mesh and publication key.
- **Adversary**: a local reader of the state directory, a core dump, swap.
- **Enforced**: the key file is created with mode 0600 on Unix (`namespace.rs` `load_or_create_key`, `:613-636`); handshake secrets and ephemeral state zeroize on drop (`handshake.rs` derives `Zeroize` and `ZeroizeOnDrop`), and `ed25519_dalek::SigningKey` zeroizes on drop (`identity.rs`).
- **Residual**: the key is stored as a plain file; an existing file open to other users draws a start-up warning and is not changed. `load_or_create_key` returns a `SigningKey` (self-wiping on drop), and the hex text it reads or writes, the seed array and the `to_bytes()` copy passed to `SigningIdentity::from_seed` are `zeroize::Zeroizing`, wiped on drop; copies made by the operating system (page cache, swap, core dumps), the allocator or the compiler, and the seed copy inside `spine-mesh`'s identity type, are not reachable and are not wiped. Windows access control is the operator's (`docs/NATIVE_OPERATIONS.md`). The earlier claim that every private-key struct in `spine-crypto` and `spine-agentic` zeroizes is out of scope here: those are research crates and no code under `src/` uses them. No automated encrypted backup or key escrow exists. Name publication keys are separate files owned by the publisher.

### N13. Dependencies and build

- **Asset**: the supply chain.
- **Enforced**: CI runs `cargo audit` and `cargo deny` (including for `research/`), the MSRV job uses `--locked`, and `release_gate.py` runs the same deny checks (verification log, `fce11b1`). At 2026-11-20 the audit job reported zero vulnerabilities and 14 unmaintained-crate warnings; the job has failed intermittently posting its result to the GitHub API with no finding behind it.
- **Residual**: the unmaintained warnings are accepted, not fixed; the figures above are from the log, not from a run for this document.

## Stage 6 review: fixed and remaining

Fixed in the stage 6 review (`docs/spec/00-wire-revision.md` section G; decisions P55 to P63 of `docs/spec/03-authority.md`, each provisional and the owner's to overturn). The change passed the CI build and test suites on 2026-12-04; that is what those tests cover and not a proof.

1. Grant and invocation ids cover the signed body, not the signature, so a re-encoded signature no longer gives a second id (P55).
2. The nonce table's low-water mark only rises and is durable, so a restart cannot reopen the replay window (P56). The cost is availability: the mark follows the node's clock forward, so a clock stepped far ahead by mistake (a bad time source, a wrong hardware clock) leaves a mark in the future, and once the clock is corrected the node refuses every invocation until real time reaches the mark. Item 12 below adds a warning, a gauge and an offline reset for that case.
3. An invocation carries `exp`; the client dates it from its own clock and the verifier bounds skew and lifetime (P57).
4. Invocation and grant signatures are domain separated by `op` (P58).
5. A `delete_resource` proof carries a nonce, and a connection refuses a repeated `(owner, nonce)` pair, up to 1,024 per connection (P59).
6. Receipts carry the handshake transcript digest; the SDK can require an enforcing node; credentials against a node in mode `off` are an error and no longer a silent plain request (P60).
7. No signing domain is a prefix of another and each ends in one NUL; the mesh session labels are a documented exception (P61).
8. A public key with `y >= 2^255 - 19` is refused wherever one is read from the wire or a file, by one function (P62). The `spine-session` handshake, which was not touched, still decodes keys without this check.
9. Rule-level tests in `spine-authority/tests/rules.rs` name the line each pins.
10. The cheap half of invocation checking runs before any signature is verified (P63).

Fixed after the stage 6 review (stage 7, decisions P64, P65 and P66 of `docs/spec/03-authority.md`, each provisional and the owner's to overturn). None of these changes has been built or run by its author; CI is the first build.

11. The nonce table has a quota per first grant of a chain, 1,024 live nonces by default (P64). One holder with a chain that has no `rate` limit can no longer fill the table and make every other chain refuse at step 11; it can fill only the quota of the root-issued grant its chain hangs from. What remains: a holder can still starve its own subtree (every key it delegates to shares the quota), the quota is not exposed in the node's configuration, and it is a count of live nonces, not a rate.
12. A low-water mark ahead of the clock is reported and can be reset (P65). At start the node warns when the mark is ahead of `now` by more than the maximum invocation age, and `spine_authority_floor_ahead_seconds` reports how far ahead it is. `spine authority reset-floor --config <file> --yes-the-node-is-stopped` sets the mark to `now + skew_secs` and deletes the nonce rows dated below it. What remains: the reset is manual and offline; it cannot tell whether the node is running (the SQLite store has no lock the command can test); nothing stops the mark moving far ahead in one step (a monotonic-clock guard was considered and not done); and an invocation dated in the future that was accepted while the clock ran ahead, and whose nonce row had already been deleted, could be accepted once more after a reset (`docs/spec/03-authority.md`, "The low-water mark").
13. Verification no longer runs under the ledger lock (P66). The gate reads the low-water mark and the nonce under the lock, releases it for the signature checks, and takes it again to repeat the ledger-dependent checks and charge; the charge re-checks the nonce, the mark and every limit atomically, so two requests still cannot both use one nonce or pass one limit. What is still serialised: the ledger checks and the charge, and, for a durable ledger, the store write, which happens inside the charge under the same mutex (a slow or stalled backend still stalls every authorisation; nothing bounds it). One change in refusal order: a request that fails a gate check (action, effect, resource, op) and would also exceed a limit is refused for the gate check, not at step 11. A request whose invocation signature or chain is bad but whose nonce is fresh still costs its signature checks, outside the lock.

Remaining, not fixed: `HELLO_ACK` is unsigned; there is no channel binding between a grant and the transport; one holder can still fill the nonce quota of its own root-issued grant and starve its own subtree (item 11); the ledger checks, the charge and a durable ledger's write still run one at a time under one lock (item 13); the `cost` and `bytes` of an invocation are declared by the invoker and not measured; the nonce lookup before the invocation signature lets a caller without the key probe whether a pair was used.

## 2026-12-07

What the log of 2026-12-05 to 2026-12-07 changed in the text above: HLS control flow, function calls, scopes, the program result and event handlers now execute (N7); the gateway may hold credentials (N9); the research cluster listener has a bind rule (exposure section); `/metrics` has an outbound-by-code family (N8); `mark_unreachable` soft-marks (N2); `QuicConnection::recv_frame` grows as bytes arrive (N6). Residual risks that log records and the text above lacked:

1. `CtPolicy::verify_scts` reports an SCT valid without verifying its signature; the `ct` module is `#[allow(dead_code)]` and nothing calls it, so nothing is affected today, and wiring it in would be (`docs/STUB_REVIEW.md`; a test asserts the answer).
2. `on EVENT HANDLER` puts the attribute `on:EVENT` on an element, naming a handler, but `execute_event` takes the handler name and payload from its caller and checks only that the program exports an `on:` entry of that name: it does not check that any element binds that event to that handler, so the caller chooses among all exported `on:` handlers (`src/spine-wasm/src/lib.rs`, `WasmRuntime::execute_event`; verification log, `b31b86d`). Nothing remote can call it today.
3. The research cluster listener has no authentication: a voter id is whatever the sender wrote, so votes count per sender-chosen id, and committed knowledge and session imports are accepted from any peer that can reach it; proposals and plans are now capped at 256 each and votes at 1,024 per proposal, and nothing is evicted (verification log, `e5e2af8`, `c9ec5ed`).
4. In a research build the cluster search handler lowercases every session's page on the event loop, and its reply gives every match a fixed relevance of 0.95 (verification log, `e5e2af8`; `docs/STUB_REVIEW.md`).
5. The page-parse time budget is wall-clock (`PARSE_TIME_BUDGET`, 5 s), so a page that parses on one machine can be refused on a slower one; a `Record` field of the schema extractor still parses inner HTML without it (verification log, `c9ec5ed`, `5d2bd08`).
6. `/v1/resources` still decodes a body of up to `MAX_RESOURCE_BYTES` plus 65,536 JSON items, eight at a time; a streamed chat response does not hold its permit; the `/api/*` bodies have no item bound (verification log, `5d2bd08`, `b3dac8e`).
7. The gateway checks its chain's validity window only when it starts (an expired chain refuses start-up, one near expiry is a warning, and `GET /health` reports `credentials_expires_at`); a chain that expires while the gateway runs is refused on every call until the gateway is restarted with a new one (`CHANGELOG.md`, 2026-12-07 entry on the chain's validity window).
8. Dependency advisories arrive between pushes: `audit` and `deny` failed at `8d55895` on RUSTSEC-2026-0649 and RUSTSEC-2026-0650 (the second can overflow the stack when parsing a `Value` from untrusted input) and passed after a `serde_json` bump (verification log, `8d55895`).
9. Some paths have no test that runs them: the gateway's authorised path was run against a node in `required` only from `197d279`, the QUIC read tests do not measure allocation, and the C and Python interfaces have no test that runs a program (verification log, `197d279`, `6626afc`, `8d55895`).

## 2026-12-08

What the work of 2026-12-07 and 2026-12-08 changed in the text above. Every item is provisional: the owner's to overturn.

1. Capability admission (Tier 3, N4). Publishing a capability costs one key generation unless a node sets `namespace.capability_admission_bits`, in which case it refuses capability records that lack an Argon2id proof of work bound to the publisher's key and the day. This raises the price of each additional publisher identity per day on nodes that ask for it. The requirement is per node and not agreed across the mesh, one stamp covers every record the key publishes that day, and a stamp says nothing about whether the publisher is honest. Records a node already held when the setting was switched on are kept, and answers cached from the node's own lookups are not checked, so discovery can still return an unstamped record. The time of one evaluation was not measured. A junk stamp costs the node nothing if it is malformed or for the wrong day; a well-formed one costs one evaluation of about 19 MiB behind a small number of permits (`docs/spec/02-names.md`, "Capability admission cost").
2. Referred peers (N2). A peer a node has only been told about is unverified until it answers with its proven key. Unverified peers are not offered to others, a referred peer that proves another key is dropped, forgotten by the transport and counted, and an unverified peer cannot evict a verified one from the identity table. This removes the amplification of one liar's referrals. Verification is in memory and lost on restart, and first contact with an unconfigured seed is still trust on first use (`docs/spec/02-names.md`, "Peer exchange in bootstrap").
3. Provider order (Tier 3). Nodes ordered providers by self-declared endpoint count and truncated to the caller's limit after that sort; they now order by name only, and the SDK has a caller trust policy (`TrustPolicy`, `find_providers_ranked`). A provider can still choose a key whose name sorts early, so a node-side limit is a weak cut. Provider records carry no attestations.
4. Content labels (N10). The SDK can return content with a label saying whether it was verified against a signed record, fetched unsigned from a third-party URL, or derived. The label is computed by the client from its own checks. It is not carried on the wire and is not evidence to anyone else, and content inside the node (session HTML, tool results) carries none. Its purpose is to keep network content marked as data when it is handed to a model; it does not stop a model from following instructions in that content.
5. Fetch at a budget (N10). No size is signed before download: the resource id commits to length and type without stating them. A budgeted fetch therefore refuses on the serving node's claim in the first chunk, or when received bytes pass the budget. A serving node can lie about the size only until the id check at the end.
6. Items 1 and 2 of the 2026-12-07 list are changed. `CtPolicy::verify_scts` now reports every SCT as not valid, since it verifies no signature; it is still not called. `execute_event` now refuses a handler name that is not an identifier, an `on:` export that is not the trampoline of that function, and an oversize payload before anything runs. It still does not check that an element binds the event to the handler, so the caller chooses among the exported handlers.
7. Knowledge restore (N11) applies the live per-entry and per-bucket caps. The daemon-wide byte budget is not applied at restore.
8. `argon2` is a dependency of the default build through `spine-name` (N13). It was already in both lockfiles through the optional research crate.

## Deployed mesh handshake

Source: `src/spine-session/src/handshake.rs` (`spine-mesh-hs-v1`); full description in `HANDSHAKE-REVIEW.md`. **Not externally reviewed.**

| Role | Primitive |
|---|---|
| Key exchange / KEM | Ephemeral ML-KEM-768 (no Diffie-Hellman; no hybrid) |
| Signature | Ed25519 verified with `verify_strict` (`handshake.rs:168`; name records `spine-name/src/record.rs`; agent identities `spine-mesh/src/identity.rs`; `spine-authority` grants, invocations, receipts and revocations). An audit found no other Ed25519 verification site in `src/` at the time; not repeated for this document beyond a search of `verify` and `verify_strict` calls. |
| KDF | HKDF-SHA-256, salt = SHA-256 of both handshake messages, one key per direction |
| AEAD | AES-256-GCM, counter nonce, counter as AAD |

Properties the code does not provide:
- No key confirmation: no message under the session keys is exchanged or required to finish the handshake.
- No identity hiding: both identities and signatures travel in clear.
- No rekeying; a session uses its two keys for its lifetime.
- The initiator signature covers only its label, ephemeral key and identity (`Initiator::start_with_rng`, `:218-222`), not the responder, so a recorded first message is replayable; a replayed hello makes the responder complete the handshake, and the replayer cannot derive session keys (module docs, `handshake.rs:52-58`).
- Authentication is classical (Ed25519); only the key exchange is post-quantum.
- No binding to an outer channel (N3).

## Not deployed / research

The following are not in the default daemon and are retained as design or research material. None is a mitigation.

- Chameleon key, latent-space encoding and morphing: `research/spine-protocol-research`. Removed from the native wire on 2026-11-21.
- X3DH, double ratchet, X25519 and ChaCha20-Poly1305 "security levels", the RLWE KEM and the RLWE plus ML-KEM hybrid: `research/spine-crypto`. The security-levels table that was here described example output of that crate.
- Stake-weighted consensus, reputation, swarm coordination, Sybil resistance by stake: `research/spine-cluster` and `research/spine-agentic`.
- The legacy web bridge `research/spine-human` and its claims of process isolation.

## Explicit assumptions

1. ML-KEM-768, Ed25519, SHA-256, HKDF and AES-256-GCM assumptions hold for the mesh handshake; rustls and the platform trust store behave for TLS.
2. The operating system's CSPRNG is sound (`OsRng` in `handshake.rs`).
3. Rust memory safety holds in the dependency tree; `unsafe` kernel and FFI paths have not been run under Miri or sanitizers (open item of Stage 12).
4. Clocks agree within the 300 s skew the name layer allows.
5. An operator who sets `allow_unauthenticated_remote` has a network that is trusted.
6. The host's file permissions protect the state directory.

## Known limitations

1. No anonymity: IP addresses are visible to peers and sizes and timing to observers.
2. No authorisation on the native wire (risk 1).
3. Trust on first use for unconfigured seeds, once per process.
4. Side-channel resistance has not been assessed.
5. Native sessions are not tenanted; the HTTP gateway token and mutual TLS define no per-user roles.
6. No external review of the handshake, the authority crate, the succession design or the wire.

## Incident response

What exists in the code, and nothing more:

1. **Name or key compromise**: publish a tombstone (`spine name revoke`), or rotate and then retire through a succession log (`spine name rotate`, `retire`). A tombstone lives at most 7 days and can be evicted; a retire is permanent only for verifiers that hold the log. Distribute the log to peers (it travels with later records) because nothing pushes it.
2. **Node key compromise**: the node key is also its DHT position and its agent id; changing it changes the node's identity and does not transfer ownership of old names (`docs/NATIVE_OPERATIONS.md`, back up and recover). Peers' pins for the old key must be updated by an operator channel.
3. **Equivocation detected**: the name fails closed at the node that holds the proof; there is no operator action that spreads it faster than lookups.
4. **Resource abuse**: an owner can delete its own blobs on the wire (`delete_resource`), a stranger's are not deletable; restart does not clear the store.
5. **Vulnerability reports**: `SECURITY.md`.

Earlier text here promised revocation "via directory", stake-based Sybil response, an "emergency upgrade mechanism" and "automatic restart with fresh state". No such mechanism was found in the code, and they are not listed.

## References

- `docs/spec/00-wire.md`, `01-session.md`, `02-names.md` (especially 10.9 to 10.11), `03-authority.md` (What is mediated, Bootstrapping, Revocation source, Node enforcement, Durable ledger), `04-objects.md`
- `docs/NATIVE_OPERATIONS.md`, `HANDSHAKE-REVIEW.md`, `SECURITY_AUDIT.md`
- `COMPLETION_PLAN.md`, verification log
- Signal Protocol specification (X3DH, Double Ratchet): design reference only, not deployed
- Douceur 2002 (Sybil attack); NIST FIPS 203

## Not covered

- Per-user tenancy, multi-user native sessions and historical credential revocation.
- The task service (`namespace.tasks_enabled`, off by default) beyond what `docs/NATIVE_OPERATIONS.md` says: encrypted TCP, pinned recipient key, explicit coordinator keys, read-only HTML parse and hash tasks. Not reviewed here.
- The `research` feature build of the daemon (cluster listener, human transpiler, knowledge broadcast) and everything under `research/`.
- The Go, Python, JS, browser and fuzz code, which no CI job builds; `extension/`, which talks to a port nothing listens on.
- The MCP and gRPC bridges beyond the statement in `docs/NATIVE_OPERATIONS.md` that the MCP adapter is read-only.
- Memory safety of `unsafe` kernel and FFI paths; formal models in `formal/` (written, not executed as proofs).
- Hardware backends (`IbVerbsRdma`, `GpuDirectRdma`, io_uring), which are typed stubs that return explicit unsupported errors (see the marker table in `SECURITY_AUDIT.md`).
- Timing and side channels; traffic analysis resistance; load and sustained-resource behaviour.
- Anything about deployments: operating system hardening, container isolation, network egress policy.
