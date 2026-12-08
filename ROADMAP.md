# SPINE Roadmap

> **The current plan is [`COMPLETION_PLAN.md`](COMPLETION_PLAN.md)**, with its dated verification log. This file is a history of phases. A phase marked complete means its work was done at the time, not that the feature is supported now: where a feature has since moved to the `research/` workspace, been removed, or returns an explicit unsupported error, a status note under the phase says so. Test counts below are historical.

Current local work is tracked in [the completion checklist](COMPLETION_PLAN.md) and [verification report](docs/COMPLETION_STATUS.md). Counts and completed phases below are historical; they do not close the remaining production and release gates.

> **An agentic-first web stack — a World Wide Web built for agents from the ground up**
> 35 crates in two workspaces (20 in the root, 15 in `research/`) · AGPL-3.0-or-later · test figures: see the verification log of `COMPLETION_PLAN.md`

> **Note, 2026-11-21:** On this date the native client to daemon wire became spine-wire v1 (`docs/spec/00-wire.md`, `CHANGELOG.md` Unreleased). Removed since this text was written: the speculative layer, protocol morphing and padding, the Chameleon key and latent AEAD on the native path (research code is in `research/spine-protocol-research`), the pre-shared-key AES-GCM layer, `ProtocolHandler`, the `SP` header, and many commands. Items below that mention those features are history, not current capabilities.

---

## Completed

### v1.0 — Core Features ✅

> **Status, 2026-12-07:** The native-wire AES-256-GCM layer was removed in the spine-wire v1 cutover; confidentiality on the native wire is TLS, off by default (`THREAT_MODEL.md`).

- [x] Rust workspace with core, parser, protocol, agent crates
- [x] Unified Representation (UR) parser for semantic HTML extraction
- [x] Low-latency binary protocol with encryption (AES-256-GCM) and compression (Zstd)
- [x] Navigate and GetUR browser commands
- [x] High-level `AgentClient` API and examples

### v1.0 — Advanced Features ✅

> **Status, 2026-12-07:** The parser, the HLS/HLB compiler and the WebAssembly runtime are in the root workspace. The Chameleon key, clustering, the neural encoder, lattice keys, the human layer, MIRAS, the recursive language model, the knowledge memory and protocol evolution are in `research/` (not built by default, not on the native wire, not reviewed); speculative decoding was removed.

- [x] HLS/HLB compiler (variables, state, conditionals, loops, expressions, functions)
- [x] Virtual DOM runtime with reactive re-rendering
- [x] Chameleon Protocol (latent-space encoding; since moved to `research/spine-protocol-research`, not on the native wire, not a cipher)
- [x] Speculative Decoding (bidirectional Titans-based message prediction; since removed from the wire)
- [x] WebAssembly runtime (HLB → WASM near-native execution)
- [x] Distributed clustering (load balancing, session affinity, leader election)
- [x] Neural Latent Encoder (VAE + Titans Memory + Attention)
- [x] Quantum-resistant keys (RLWE lattice cryptography with forward-secure evolution)
- [x] Human interaction layer (realistic mouse paths, typing delays)
- [x] MIRAS memory framework (YAAD, MONETA, MEMORA variants)
- [x] High-performance transport (zero-copy I/O, BBR congestion control, connection pooling)
- [x] Reactive streaming (multiplexing, flow control, chunked transfer, priority queuing)
- [x] Recursive Language Model (infinite context via REPL per arXiv:2512.24601)
- [x] Unified bioinspired memory (episodic/semantic/working/collective + CRDT distributed)
- [x] Evolvable neural protocols (genetic algorithm-based protocol evolution)
- [x] Co-evolutionary arms race (Red/Blue adversarial protocol cryptography)

### v1.1 — Architecture Fix ✅

> **Status, 2026-12-07:** X3DH, the security levels and Sybil resistance (stake voting, reputation, proof of work) are research code (`research/spine-crypto`, `research/spine-cluster`) and are not deployed. The current `THREAT_MODEL.md` does not list them as mitigations.

- [x] Honest framing as "headless semantic browser"
- [x] THREAT_MODEL.md with 4 adversary tiers
- [x] X3DH key exchange for initial trust establishment
- [x] Security levels: Standard, Hardened, PostQuantum
- [x] Sybil resistance: stake-weighted voting, node reputation, proof-of-work
- [x] Titans/RLM qualification with documented tradeoffs
- [x] Legacy web bridge reframed as compatibility layer

### Phase 1 — Optimization Pass ✅

> **Status, 2026-12-07:** The latent-encoding, LatentVector and neural matmul items are in `research/` (`spine-neural`, `spine-protocol-research`). The figures were not re-measured.

- [x] 121 Clippy fixes (loop patterns, matches!, iterators)
- [x] Zero-copy serialization: 12× faster latent encoding (22 GiB/s)
- [x] Single-pass cosine similarity: 2.5× faster (9 GiB/s)
- [x] Iterator-based neural matmul for LLVM vectorization
- [x] Mathematical proofs (OPTIMIZATIONS.md)
- [x] ~~TCP/IP benchmark: 514× lower latency, 610× higher throughput~~ **Retracted 2026-05.** The original bench compared real TCP loopback I/O against pure in-memory codec; it was not a like-for-like measurement. Honest numbers in `BENCHMARK_REPORT.md`: SPINE is within ±10% of raw TCP echo at every size, and **1.32–1.87× faster than real HTTP/1.1** on real-loopback latency and throughput.

### Phase 2 — SIMD & Binary Optimization ✅

> **Status, 2026-12-07:** The neural, Titans and LatentVector items are in `research/`. The figures were not re-measured.

- [x] 8-wide SIMD-friendly dot products for AVX2
- [x] Zero-allocation TitansMemory forward pass (25-40% faster)
- [x] Quake III-style fast rsqrt for attention scaling
- [x] Zero-copy frame decode via Bytes slicing (30% speedup)
- [x] Binary LatentVector with bytemuck/bincode (7-22× faster)
- [x] FlatDenseLayer: cache-optimal flattened weight storage (20-30% inference speedup)

### Phase 3 — Kernel Primitives ✅

> **Status, 2026-12-07:** `spine-kernel` is in `research/`. The io_uring ring has no kernel ring: `submit_and_wait` returns an `Unsupported` error (`SECURITY_AUDIT.md`, sections 0 and 8).

- [x] `spine-kernel` crate: ultra-low-level hardware primitives
- [x] AVX2/NEON SIMD intrinsics: dot product (57 GiB/s), matmul (15.5 Gelem/s)
- [x] Custom allocators: BumpAllocator (505 ps), SlabAllocator, ArenaAllocator
- [x] Lock-free atomics: PaddedAtomicU64, SeqLock, LockFreeStack (4.4 ns)
- [x] Wait-free ring buffers: SPSC/MPSC (1.36 ns/op, 700M ops/sec)
- [x] RDTSC sub-nanosecond timing (2.6× faster than Instant::now)
- [x] Direct syscalls: mmap, CPU affinity, NUMA, thread priority
- [x] io_uring kernel bypass I/O (optional feature)

### Weakness Remediation ✅

> **Status, 2026-12-07:** The dispatchers (`spine-recursive`) and the RLWE tests are in `research/`.

- [x] W1: Realistic network benchmarks with actual TCP I/O
- [x] W2: Real LLM dispatchers (OpenAI, Anthropic, load-balanced)
- [x] W3: Comprehensive RLWE security tests (12 new tests)
- [x] W4: Scalability benchmarks (1000+ agents, 100M+ chars)
- [x] W5: Graceful degradation (OfflineDispatcher, AdaptiveDispatcher)

### Phase 4 — Hot-Path Optimization ✅

> **Status, 2026-12-07:** The speculation path was removed with `ProtocolHandler`; the zero-copy and buffer-reuse items refer to code that has been rewritten or moved since.

- [x] Protocol buffer reuse (eliminated 8 heap allocs/message)
- [x] Single-pass serde_json::to_writer (no double serialization)
- [x] Adaptive compression: 1-byte flag, skip < 64 bytes
- [x] Stack-allocated headers `[u8; 16]` and signatures `[f32; 8]`
- [x] `std::mem::take` in speculation miss path
- [x] RwLock for concurrent encoder reads
- [x] Cached WasmRuntime, NeuralProtocol, UnifiedRepresentation
- [x] Async file I/O (tokio::fs)
- [x] OnceLock CSS selectors, single-pass text extraction
- [x] Partial sort retrieval: O(n) avg via `select_nth_unstable_by`

### Phase 5 — Protocol Evolution ✅

> **Status, 2026-12-07:** The capability marketplace is in `research/spine-agentic`. QUIC is behind the non-default `quic` feature of `spine-core`, and no CI job exercises it (`THREAT_MODEL.md`).

- [x] Transport plugin system: composable `TransportPlugin` trait with ordered pipeline
- [x] Built-in plugins: Metrics, RateLimiter, Tagging, Logging, SizeLimiter
- [x] WebSocket bridge: client/server `AsyncRead+AsyncWrite` adapters
- [x] `WebSocketClientStream` for agent→server ws:// connections
- [x] Multi-transport server: `tokio::select!` TCP + WebSocket + QUIC
- [x] `AgentClient::connect_ws()` for WebSocket transport
- [x] QUIC server integration (feature-gated quinn endpoint)
- [x] Agent capability marketplace: registry, discovery, bidding, contracts, reputation, audit log
- [x] 245 tests passing (+27 from Phase 5)

### Phase 6 — Production Hardening ✅

- [x] **Configuration management**: TOML/env-based `SpineConfig` with layered overrides (`spine.toml` → env vars → defaults)
- [x] **Health check endpoints**: `/health` (status, uptime, connections), `/ready` (session capacity), `/metrics` (Prometheus)
- [x] **Graceful shutdown**: `tokio::signal::ctrl_c` handler with connection draining and configurable timeout
- [x] **Connection limits**: Per-IP max connections enforcement, active connection tracking, reject during shutdown
- [x] **Watchdog timer**: Background task reaping abandoned/idle sessions on configurable interval
- [x] **Error recovery**: `AgentClient::connect_with_retry()` with exponential backoff (capped at 60s)
- [x] **Session persistence**: Automatic save on shutdown, config-driven persistence interval
- [x] **SESSIONS_ACTIVE gauge**: Upgraded from Counter to IntGauge for accurate session tracking
- [x] **Config-driven server**: All ports, hosts, timeouts, limits, TLS paths from config
- [x] 249 tests passing (+4 from Phase 6)


### Phase 7 — Testing & Verification ✅

> **Status, 2026-12-07:** The chameleon tests are research. The fuzz targets in `fuzz/` (seven files at this commit, not five) are built by no CI job. The test counts here are historical.

- [x] **Property-based testing**: proptest for protocol, parser, transport, and crypto (41 properties across 4 crates)
- [x] **Fuzz testing**: 5 cargo-fuzz targets for parser HTML, latent vectors, frame decode, message deser, frame headers
- [x] **Integration test harness**: 11 multi-session in-process tests (plaintext, encrypted, chameleon, concurrent, stress)
- [x] **Coverage tracking**: scripts/coverage.sh with HTML/JSON/LCOV modes via cargo-llvm-cov
- [x] **Deterministic replay**: TraceLog, ReplayVerifier, TraceSummary in src/spine-protocol/src/replay.rs
- [x] **Chaos testing**: 13 tests — random disconnects, corrupted headers, truncated messages, rapid reconnect, floods
- [x] **Bug fixes from testing**: header_size minimum bound, morphology evolution ordering, bytemuck alignment fallback
- [x] **321 tests passing**: +72 tests, 0 failures, 0 clippy warnings

### Phase 8 — Developer Ecosystem ✅

- [x] `spine` CLI tool: init, connect (REPL), query, deploy, benchmark, status — 6 commands with clap derive
- [x] Agent SDK cookbook: 12 examples — simple, encrypted, batch scraper, HLS executor, latent analysis, session transfer, reconnect, WebSocket, swarm, knowledge, web intelligence, autonomous
- [x] OpenAPI gateway (spine-gateway): REST API with axum + utoipa, Swagger UI, session management, health/ready/metrics
- [x] Python bindings (spine-python): PyO3 classes for PyClient, PyUnifiedRepresentation, PySpineBinary with maturin build
- [x] TypeScript WASM bindings (spine-js): wasm-bindgen for parseHtml, compileHls with wasm-pack build
- [x] Documentation site: 18-page mdBook covering architecture, SDK, CLI, gateway, internals, contributing
- [x] ~~Container images: Multi-stage Dockerfile + docker-compose for 3-node cluster with gateway~~ **Removed 2026-08-25.** Containers are gone from this repo: no Dockerfile, no compose file, no chart, and no CI jobs for them. `scripts/deploy.sh` runs a 3-node cluster natively.
- [x] 329 tests passing (+8 from Phase 8)

### Phase 9 — GPU & Scale ✅

> **Status, 2026-12-07:** `spine-gpu`, `spine-k8s` and `spine-cluster` (including Raft) are in `research/`; real GPU and RDMA hardware evidence is outstanding (`COMPLETION_PLAN.md`, external items). `spine-storage` and `spine-cache` are in the root workspace.

- [x] **GPU-accelerated neural encoding** (`spine-gpu`): ComputeBackend trait, CpuBackend (SIMD-friendly 8-wide), WgpuBackend (WGSL shaders), GpuAccelerator with auto-backend selection
- [x] **Kubernetes operator** (`spine-k8s`): SpineClusterSpec CRD, CPU/memory/connection-based autoscaling, StatefulSet/Service/HPA manifest generators
- [x] **Raft consensus** (`spine-cluster/raft`): Full Raft with leader election, log replication, heartbeats, KvStateMachine, snapshot/restore, in-process test cluster
- [x] **Persistent storage** (`spine-storage`): StorageBackend trait, InMemoryBackend, SqliteBackend (WAL mode), RocksDbBackend (column families), TypedStorage generic wrapper
- [x] **Tiered caching** (`spine-cache`): L1 in-memory LRU (TTL, byte limits, eviction), L2 file-backed, L3 remote trait, TieredCache with promotion-on-hit and write-through
- [x] **Storage-knowledge integration**: PersistentKnowledge adapter for episode, concept, relation, and entry persistence
- [x] 349 tests passing (+20 from Phase 9)

### Phase 10 — Formal Verification & Audit ✅

> **Status, 2026-12-07:** The TLA+ and Tamarin models cover the Chameleon protocol and an X3DH plus RLWE exchange, which are not deployed. No model of the deployed mesh handshake exists and no execution record exists (Stage 8 of the plan). `CRYPTO_AUDIT.md` is an internal document.

- [x] **TLA+ specification** (`formal/tla/ChameleonProtocol.tla`): State machine model with epoch monotonicity, synchronized evolution, morphology abstraction, decoy messages, and `ChameleonProtocol_MC.tla` model checking config for TLC
- [x] **Tamarin prover model** (`formal/tamarin/SpineKeyExchange.spthy`): Symbolic verification of X3DH + RLWE key exchange with 10 security lemmas (secrecy, PFS, KCI resistance), three security levels (Standard/Hardened/PostQuantum), key evolution rules
- [x] **Kani model checking** (`research/spine-kernel/src/kani_harnesses.rs`): 15 bounded verification harnesses for unsafe code — BumpAllocator (3), SlabAllocator (2), SeqLock (2), LockFreeStack (2), SpscRing (2), MpscRing (1), TaggedPtr (1), AtomicFlags (1), SIMD (1)
- [x] **Cryptographic audit** (`formal/audit/CRYPTO_AUDIT.md`): 13 findings (2 critical, 4 high, 4 medium, 3 low) with remediation priorities, verification coverage matrix, third-party audit scope
- [x] **MISRA compliance** (`formal/misra/MISRA_COMPLIANCE.md`): 16 MISRA C:2012 rules mapped to Rust unsafe, 8 documented deviations with justification/mitigation, verification matrix linked to kani harnesses
- [x] 349 tests passing (0 new — verification artifacts are external tools)


### Phase 11 — Security Remediation ✅

> **Status, 2026-12-07:** The fixes were made in `research/` code (RLWE, key evolution, kernel). That code is not used by the daemon and has had no external review.

- [x] **C1: RLWE KEM correctness**: Store public parameter `a` from keygen; encode random message `m ∈ {0,1}^n` as `⌊q/2⌋·m` in ciphertext; recover via rounding in decapsulate; shared secret = `H(m)` matches on both sides
- [x] **C2: XOR → AES-256-GCM**: Replace insecure XOR encryption with authenticated AEAD; derive AES key from KEM shared secret via HKDF; nonce from message counter; reject tampered ciphertext
- [x] **H2: Key evolution RLWE invariant**: Hash `public_key + secret_key + counter`; derive new seed via HKDF; generate fresh keypair maintaining `b = a·s + e` (no broken mixing)
- [x] **H3: SeqLock CAS writer exclusion**: Replace `fetch_add` with CAS loop (load → check even → CAS odd → write → release); concurrent writers spin instead of causing UB
- [x] **H4: LockFreeStack ABA prevention**: Replace `AtomicPtr` with `TaggedPtr` (16-bit version counter in upper bits); fix bit layout to use high 48-bit pointer / upper 16-bit tag for x86-64 canonical addresses
- [x] **A1: MappedRegion RAII**: Safe mmap wrapper with `Drop` impl calling `munmap`; methods for `as_ptr()`, `as_slice()`, `as_mut_slice()`
- [x] **TaggedPtr bit layout fix**: Moved tag from low 16 bits to high 16 bits (x86-64 canonical addressing uses lower 48 bits for pointers); eliminates heap corruption
- [x] 402 tests passing (+9 security tests: 5 crypto + 3 kernel + 1 doc test)

### Phase 12 — Cryptographic Hardening ✅

> **Status, 2026-12-07:** Morphology and the pre-shared-key AES layer were removed from the native wire; proof of work lives in the research cluster crate. No external review.

- [x] **M1: HMAC morphology evolution**: Replace predictable LCG mixing with HMAC-SHA256 PRF; domain-separated with evolution counter + message hash; all morphology fields derived from keyed HMAC output
- [x] **M3: Argon2id memory-hard PoW**: Replace stub PoW with Argon2id mining (m=4096 KiB, t=3, p=1); `ProofOfWork` struct with `mine()`, `verify()`, `compute_hash()`; `register_node_with_pow()` on consensus
- [x] **M4: RLWE NIST Level 3 parameters**: Upgrade defaults from (n=256, q=3329) to (n=1024, q=12289, σ=3.2) for post-quantum security
- [x] **L1: Session nonce in AES-GCM IV**: Add 4-byte random session nonce to nonce construction preventing cross-session nonce reuse
- [x] **L2: Compression oracle documentation**: Document CRIME/BREACH risk at both adaptive compression sites with mitigation guidance
- [x] **L3: Constant-time key comparison**: Replace `==` with `subtle::ConstantTimeEq` in `verify_evolution()` to prevent timing side-channels
- [x] 402 tests passing (+5 PoW tests), 0 failures, 0 Clippy warnings

### Phase 13 — CI/CD & Workspace Integrity ✅

- [x] **Workspace verification**: All 25 crates compile with `--all-targets -D warnings`
- [x] **Clean Clippy**: Zero warnings across entire workspace
- [x] **Test verification**: Full test suite (402 tests) passing with 0 failures

### Phase 14 — Documentation & Polish ✅

> **Status, 2026-12-07:** The crate counts, test counts and README table recorded here are historical and have been replaced; current figures are in the verification log of `COMPLETION_PLAN.md`.

- [x] **Stale reference fixes**: Updated "17 crates" to "25 crates", "218 tests" to "402 tests" across README, ARCHITECTURE, OPTIMIZATIONS, paper
- [x] **Naming cleanup**: Removed all "Hyperlight" references in examples and docs
- [x] **ARCHITECTURE.md expansion**: Added crate descriptions 15-25
- [x] **README test table**: Expanded from 13 to 17 active crates with verified per-crate test counts
- [x] **Docs site expansion**: Added 5 new internals pages (GPU, storage, caching, Kubernetes, formal verification)
- [x] **Crate map update**: docs/src/architecture/crates.md expanded to 25 crates
- [x] **Paper update**: paper.typ updated to 25 crates, 402 tests, ~68k LOC
- [x] **ROADMAP**: Added Phase 13-14 entries and populated Planned section

### Phase 15 — Workspace Completeness & CI Hardening ✅

> **Status, 2026-12-07:** The 402-test figure is historical.

- [x] **4 missing crates added**: spine-gpu, spine-storage, spine-cache, spine-k8s added to workspace members (were on disk but excluded from CI)
- [x] **Clippy fixes**: Removed unused imports (spine-cache, spine-k8s), converted match→if-let (spine-k8s)
- [x] **402 tests passing**: +39 tests from newly integrated crates, 0 failures, 0 Clippy warnings
- [x] **Stale reference sweep**: Updated all "363 tests" → "402 tests" across README, OPTIMIZATIONS, paper, ROADMAP
- [x] **CI status badge**: Added GitHub Actions CI badge to README
- [x] **README test table**: Added spine-gpu, spine-storage, spine-cache, spine-k8s, spine-parser, spine-core rows

### Phase 16 — Quality Infrastructure ✅

> **Status, 2026-12-07:** The 415-test figure is historical.

- [x] **Accurate test table**: Per-crate counts verified via `cargo test --workspace --list`, sorted by count descending
- [x] **spine-agent tests**: 11 unit tests covering SDK API, protocol types, connection handling, compiler re-exports
- [x] **CI coverage job**: cargo-llvm-cov + Codecov upload with LLVM instrumentation
- [x] **CI cargo-deny job**: License allow-list, advisory database, ban/source rules via deny.toml
- [x] **CI MSRV check**: Rust 1.89.0 minimum supported version verification
- [x] **Dependabot config**: Weekly updates for Cargo dependencies and GitHub Actions
- [x] **Cargo.lock committed**: Removed from .gitignore for reproducible builds
- [x] **415 tests passing**: +13 tests (+11 spine-agent + 2 doc tests), 0 failures, 0 Clippy warnings

### Phase 17 — Certificate-Based Authentication ✅

- [x] **Extended TlsConfig**: 12 new fields (mutual_tls, crl_path, client_cert/key, cert_reload_secs, auto_generate, ACME settings)
- [x] **CRL support**: Certificate Revocation List checking in ``build_server_config``
- [x] **Certificate rotation**: ``RotatingTlsAcceptor`` with file-watcher-based hot-reload
- [x] **Self-signed cert generation**: ``generate_self_signed()`` and ``generate_dev_certs()`` via rcgen (CA + server + client)
- [x] **ACME cert manager**: ``AcmeCertManager`` with Let's Encrypt integration (staging/production, renewal checking)
- [x] **Env var overrides**: 7 new TLS env vars (SPINE_TLS_CERT, _KEY, _CA, _MTLS, _CRL, _AUTO_GENERATE)
- [x] **Agent TLS retry**: ``connect_tls_with_retry()`` with exponential backoff
- [x] **CLI mTLS flags**: ``--client-cert`` and ``--client-key`` for ``spine connect``
- [x] **CLI cert subcommand**: ``spine cert generate`` and ``spine cert info`` commands
- [x] **Gateway TLS config**: Backend TLS config propagated through AppState
- [x] **429 tests passing**: +14 tests (8 TLS + 6 config tests), 0 failures, 0 Clippy warnings

### Phase 18 — Observability Dashboard ✅

- [x] **Grafana dashboard**: Pre-built `deploy/grafana/spine-dashboard.json` with 6 panels (active sessions, commands processed, active connections, command latency, command rate, error rate)
- [x] **Prometheus config**: `deploy/prometheus/prometheus.yml` with spine-core + gateway scrape targets
- [x] **Gateway `/metrics` endpoint**: Prometheus-format exposition (uptime, active sessions, requests, errors counters)
- [x] **Gateway request counting**: `AtomicU64` counters for total requests and errors across all API handlers
- [x] **OpenTelemetry tracing**: `#[instrument]` on key agent methods (navigate, get_ur, search, ping, execute_hls) and gateway handlers (navigate, search, execute_hls)
- [x] **Agent tracing dep**: Added `tracing = "0.1"` to spine-agent
- [x] 458 tests passing (+2 gateway observability tests)

### Phase 19 — HLS Type System ✅

- [x] **Source location tracking**: `Span` type with line/column computation and merge
- [x] **Structured type errors**: `TypeError` with span, expected/found types, source-context formatting
- [x] **Error collection**: `TypeErrors` accumulator — reports ALL errors, not just first
- [x] **Multi-statement type checking**: `check_types_collect` handles Let, State, Assign, FnDef, Call, If, For, Element, Navigate, Search
- [x] **Function signature enforcement**: Param count, arg types, and return type checking
- [x] **Navigate/Search type checking**: Enforces string arguments
- [x] **Public type_check API**: `Compiler::type_check(source)` returns all errors at once
- [x] 458 tests passing (+12 tests)

### Phase 20 — Agent Ontology System ✅

> **Status, 2026-12-07:** The ontology system is in `research/spine-agentic`.

- [x] **OntologyTerm**: URI-based terms with labels, descriptions, parent hierarchy, properties
- [x] **AgentOntology**: Namespace-versioned ontology with term management and whole-ontology hashing
- [x] **Cryptographic hashes**: SHA-256 per-term and whole-ontology hashes for HashOnly visibility
- [x] **Neural hashes**: Locality-sensitive embeddings for NeuralHash visibility (approximate matching)
- [x] **Visibility controls**: Public, HashOnly, NeuralHash, Private per-term visibility
- [x] **DisclosedOntology**: Privacy-preserving views combining cleartext, hashed, and neural terms
- [x] **OntologyAccessControl**: Per-agent permission rules with first-match-wins resolution
- [x] **OntologyRegistry**: Discovery index with term lookup, hash verification, and neural similarity search
- [x] **AgentProfile integration**: `ontology` field with `with_ontology()` builder
- [x] **Compatibility scoring**: Jaccard similarity between agents' public ontology terms
- [x] 462 tests passing (+15 ontology + 1 agentic)

### Phase 21 — Agent Mesh Networking ✅

> **Status, 2026-12-07:** The mesh now lives in `spine-mesh`. The mesh handshake it relies on has had no external review (`HANDSHAKE-REVIEW.md`).

- [x] **Ed25519 signing identity** (`src/spine-mesh/src/identity.rs`): `Ed25519Keypair` (generate, from_seed, sign, verify), `SigningIdentity` (agent UUID + keypair), `PublicIdentity` (shareable identity with fingerprint)
- [x] **Peer-to-peer mesh** (`src/spine-mesh/src/mesh.rs`): `MeshNode` with connection management, peer discovery, multi-hop routing, signed message envelopes
- [x] **Routing table**: `RoutingTable` with shortest-path selection, stale route pruning, route learning from message hops
- [x] **Gossip protocol**: `PeerAnnouncement` propagation, max_peers enforcement, banned peer filtering, self-announcement
- [x] **Message deduplication**: `MessageDedup` ring buffer preventing routing loops, TTL-based message expiry
- [x] **Mesh envelope**: `MeshEnvelope` with `MeshTarget` (Agent/Broadcast/Capability), `MeshPayload` (AgentMessage, PeerAnnounce, Ping/Pong, RouteRequest/Response, KnowledgeSync, SwarmInvite/Response)
- [x] **Signature verification**: Per-envelope Ed25519 verification against trusted key store, tampered message rejection
- [x] **Mesh statistics**: Atomic counters for routed/delivered/dropped/sent messages, peer connections, bytes, gossip rounds
- [x] 493 tests passing (+35 tests: 11 identity + 24 mesh), 0 failures, 0 Clippy warnings

### Phase 22 — Architectural Consolidation ✅

> **Status, 2026-12-07:** `research/spine-agentic` is research code.

- [x] **Ed25519 crypto fix**: Replaced homebrew Ed25519 with `ed25519-dalek` v2 (`rand_core` feature); real `SigningKey` / `VerifyingKey` with CSPRNG keygen, proper signature verification
- [x] **AgentDID real signing**: Swapped stub `[0u8; 64]` signatures for actual Ed25519 signing/verification in `AgentDID`
- [x] **Dead code removal**: Trimmed `research/spine-agentic/src/lib.rs` from 14,105 → ~8,260 lines (−5,845 lines, ~41%); removed unused GraphicalModel infrastructure, NeuralProtocol engine, LearningSubsystem, CognitiveArchitecture, InfrastructureManager
- [x] **Broken example cleanup**: Deleted 8 obsolete examples referencing removed types; retained 5 working examples
- [x] **Message type unification**: Added `From<AgentMessage> ↔ AgentMessageCompact` conversion traits bridging Layer 5 and mesh messaging
- [x] **MeshTransport TCP layer**: `MeshTransport` struct with length-prefixed framing (`[u32 BE][JSON]`, 16 MB max), `listen()`, `send_to()`, `send_to_agent()`, `gossip()` methods over TCP
- [x] **AgentServer framing fix**: Replaced raw `stream.read()` with proper length-prefixed protocol in both `AgentServer` and `AgentClient`; prevents message truncation/concatenation
- [x] **Cross-crate stub repair**: Added minimal `NeuralProtocol`, `ProtocolDomain`, `TransmissionResult`, `Performative`, `SpeechAct` stubs consumed by spine-agent, spine-browser, spine-core
- [x] **Clippy clean**: Auto-fixed 28 clone-on-Copy warnings (mesh.rs, compiler)
- [x] 495 tests passing, 0 failures, 0 Clippy warnings

### Phase 23 — Robustness & Quality ✅

- [x] **deny.toml v0.19 migration**: Complete rewrite for cargo-deny v0.19 format; removed deprecated fields; license exceptions; 13 advisory ignores
- [x] **License field audit**: Added `license.workspace = true` to 16 crates; fixed spine-stream MIT → Apache-2.0
- [x] **Error hardening**: Replaced 69 production `.unwrap()` calls across 5 crates with proper error propagation
- [x] **spine-wasm tests**: 28 tests (was 3) — compiler output, execution pipeline, stack ops, serialization
- [x] **spine-cli tests**: 15 integration tests — init scaffolding, config generation, addr/tag parsing
- [x] 535 tests passing (+40 tests), 0 failures, 0 Clippy warnings

### Phase 24 — Advanced Cryptography ✅

> **Status, 2026-12-07:** ML-KEM, the hybrid KEM and the latent-space AEAD are in `research/spine-crypto`; the latent AEAD was removed from the wire. The deployed mesh handshake uses ML-KEM-768 with Ed25519 signatures and no hybrid (`spine-session`). Certificate Transparency checking is in `spine-core`.

- [x] **ML-KEM (FIPS 203)**: `KemAlgorithm` enum (Rlwe/MlKem512/MlKem768/MlKem1024/Hybrid), `mlkem_ops` module with generate/encapsulate/decapsulate for all 3 security levels, dispatch in `QuantumKeyEvolution` and `QuantumSpeculativeProtocol`
- [x] **Hybrid KEM**: RLWE + ML-KEM-768 defense-in-depth with HKDF-combined shared secrets and length-prefixed concatenated ciphertexts
- [x] **Latent-space AES-GCM (M2)**: Defense-in-depth AEAD on Chameleon latent vectors — HKDF-derived key, nonce from counter+session, chained in `ProtocolHandler`/`ProtocolHandlerState`/`SpineConnection` send/receive paths
- [x] **Certificate Transparency**: RFC 6962 SCT parsing and verification, `CtPolicy`/`CtEnforcement` config, trusted log registry (Google/Cloudflare/Let's Encrypt), SCT age/trust validation, `check_certificate()` policy enforcement
- [x] 561 tests passing (+26 tests: 12 ML-KEM + 15 CT − 1 fix), 0 failures, 0 Clippy warnings

### Phase 25 — Ecosystem Expansion ✅

> **Status, 2026-12-07:** The C FFI crate is in the root workspace. No CI job builds the Go module.

- [x] ~~**Official Helm chart** (`deploy/kubernetes/spine/`): Production Kubernetes deployment with Chart.yaml, configurable values.yaml, StatefulSet (core), Deployment (gateway), headless + client Services, ConfigMap, ServiceAccount + RBAC, HPA autoscaling, Ingress, PodDisruptionBudget, NetworkPolicy, ServiceMonitor, NOTES.txt~~ **Removed 2026-08-25.** Containers are gone from this repo: no Dockerfile, no compose file, no chart, and no CI jobs for them. `scripts/deploy.sh` runs a 3-node cluster natively.
- [x] **C FFI crate** (`spine-ffi`): `cdylib`/`staticlib` with 15 exported functions today (this item originally listed 16 including `search` and `morph`, both since removed) — connect, disconnect, navigate, get_ur, get_raw_html, execute_hls, ping, get_capabilities, store/query_knowledge, parse_html, compile_hls, version, free_string; C header in `include/spine.h`; thread-local error handling
- [x] **Go bindings** (`spine-go`): cgo-based Go package with `Client` type, `UnifiedRepresentation`/`SpineBinary`/`ExecutionResult` structs, offline `ParseHTML`/`CompileHLS`/`Version` functions, 6 Go tests, README with usage examples
- [x] 579 tests passing (+18 FFI tests), 0 failures, 0 Clippy warnings

### Phase 26 — Autonomous Agent Runtime ✅

> **Status, 2026-12-07:** All four items are in `research/spine-agentic` and are not built by default.

- [x] **Persistent agent lifecycle** (`research/spine-agentic/src/lifecycle.rs`): AgentState machine (Spawning→Running→Suspended→Migrating→Stopped→Terminated→Failed), LifecycleManager with DashMap storage, AgentCheckpoint with SHA-256 checksums, migration flow (begin→accept→complete), configurable capacity limits
- [x] **WASM capability sandboxing** (`research/spine-agentic/src/sandbox.rs`): 16 WasmCapability variants, SandboxPolicy with untrusted/trusted presets, URL allow/block with glob matching, SandboxInstance with resource tracking, SandboxRegistry for policy management
- [x] **Distributed task scheduler** (`research/spine-agentic/src/scheduler.rs`): Priority-based WorkQueue with BinaryHeap, work-stealing with peer depth tracking, dependency resolution, retry with exponential backoff, deadline enforcement, configurable overload/steal thresholds
- [x] **Agent-to-agent contracts** (`research/spine-agentic/src/contract.rs`): Contract lifecycle (Proposed→Active→Settled/Breached/Cancelled), multi-party acceptance, obligation fulfillment, SLA enforcement, ResourceBudget tracking, dispute system, SHA-256 terms integrity
- [x] 626 tests passing (+47 tests), 0 failures, 0 Clippy warnings

---

## Planned

### Phase 27: Swarm Intelligence v2 ✅

> **Status, 2026-12-07:** Swarm items are in `research/spine-agentic` and `research/spine-cluster`; not built by default, not reviewed.

- [x] Emergent coordination protocols (stigmergy, pheromone-inspired signaling)
- [x] Collective decision-making with Byzantine fault tolerance
- [x] Adaptive swarm topology (auto-partition, merge, hierarchical clustering)
- [x] Cross-swarm federation with trust boundary enforcement

### Phase 28: Observability & Debugging ✔

> **Status, 2026-12-07:** Research code (`research/spine-agentic`).

- [x] Distributed tracing across mesh hops (OpenTelemetry integration)
- [x] Agent replay debugger (deterministic re-execution from trace logs)
- [x] Live swarm visualizer (topology, message flow, resource heatmaps)
- [x] Anomaly detection on agent behavior (drift, deadlock, livelock)

### Phase 29: Performance & Hardening ✔

> **Status, 2026-12-07:** `spine-nostd` and the chaos framework are in `research/`. The io_uring backend returns explicit unsupported errors (`SECURITY_AUDIT.md`).

- [x] `#![no_std]` core for embedded/WASM targets (spine-nostd crate: Q8.8 fixed-point, FNV hashing, frame codec)
- [x] io_uring transport backend (Linux kernel bypass at scale, UringBackend with batched I/O)
- [x] Formal verification of mesh routing invariants (TLA+ spec: TTL monotonicity, deduplication, no-loop, convergence)
- [x] Chaos engineering framework (FaultInjector, ChaosScenario, CampaignRunner with 10 fault types)

### Phase 30: Embedded Runtime ✔

> **Status, 2026-12-07:** `spine-embedded` is in `research/`, and the plan keeps it on its own 0.2.x line.

- [x] `spine-embedded` crate: minimal agent runtime for ARM Cortex-M, ESP32, RISC-V
- [x] `EmbeddedAgent` with fixed-size inbox/outbox `MessageRing` (no heap)
- [x] `RoutingTable` for multi-hop forwarding with TTL and shortest-path updates
- [x] `SensorBridge` for normalizing raw sensor data into Q8.8 latent vectors
- [x] `WatchdogTimer` for real-time deadline monitoring
- [x] 24 tests passing, all stack-allocated, zero dependencies beyond `spine-nostd`

### Phase 31: Browser Extension ✔

> **Status, 2026-12-07:** `extension/` is built by no CI job and talks to a port that nothing listens on (`THREAT_MODEL.md`, Not covered).

- [x] Chrome/Firefox WebExtension (Manifest V3) in `extension/`
- [x] Background service worker with WebSocket connection to local SPINE node
- [x] Content script for UR extraction (headings, links, text blocks, meta tags)
- [x] Agent command handling: highlight, extract, navigate, annotate, query
- [x] Popup UI with connection status, statistics, UR preview

### Phase 32: Final Polish ✔

- [x] README: badge 561$([char]0x2192)784 tests, crate count 25$([char]0x2192)28, test table updated with per-crate counts
- [x] Architecture section: added Infrastructure, Bindings & Interop layers with all missing crate descriptions
- [x] ROADMAP: Phases 28-32 marked complete, Future Ecosystem items resolved
- [x] 784 tests passing across 28 crates, 0 failures, 0 Clippy warnings

### Phase 33: End-to-End Integration Testing

> **Status, 2026-12-07:** The test file named here still exists, but the wire it first exercised was replaced by spine-wire v1 on 2026-11-21; what it covers now was not re-read for this note.

- [x] **13 E2E tests** (`src/spine-protocol/tests/e2e_protocol.rs`): TCP request/response, ping/pong, concurrent sessions (10x5), encrypted roundtrip, encrypted multi-message, chameleon send path, morph mid-session, nostd frame header, embedded message compat, latent vector compat, rapid reconnect, stress 100 messages, all BrowserCommand variants
- [x] Real TCP transport (`TcpListener::bind("127.0.0.1:0")`) with random port allocation
- [x] Cross-crate interop: spine-protocol + spine-nostd + spine-embedded

### Phase 34: Performance Regression Suite

> **Status, 2026-12-07:** The benchmark targets that exercise the Chameleon AEAD path are research; benchmark history is not tracked in CI.

- [x] **Criterion benchmarks** (`src/spine-protocol/benches/hot_path_bench.rs`): Protocol serde, ping/pong roundtrip, encrypted roundtrip, chameleon AEAD, latent vector serialization (8/64/256/1024 dimensions)
- [x] **Benchmark scripts**: `scripts/bench.ps1` (PowerShell), `scripts/bench.sh` (Bash) with baseline save/compare modes

### Phase 35: Real-World Agent Demos

> **Status, 2026-12-07:** `offline_demo.rs` and `research_swarm.rs` need the `research` feature of `spine-agent`.

- [x] **Offline demo** (`src/spine-agent/examples/offline_demo.rs`): 6 capabilities (parser, compiler, protocol, chameleon, fixed-point, embedded agent) with no server required
- [x] **Research swarm** (`src/spine-agent/examples/research_swarm.rs`): Multi-agent collaborative web research with knowledge aggregation
- [x] **Demo script** (`scripts/demo.ps1`): Full walkthrough (build, init, server, benchmark, research swarm, cleanup)
- [x] 816 tests passing across 28 crates, 0 failures, 0 Clippy warnings

### Phase 36: Complete Agent Discoverability Ontology

> **Status, 2026-12-07:** The vocabulary is in `research/spine-agentic`.

- [x] **ontology_vocab module** (`research/spine-agentic/src/ontology_vocab.rs`): 230+ hierarchical terms across 16 categories
- [x] **Capability taxonomy**: 9 top-level domains (web, NLP, data, compute, security, communication, knowledge, swarm, specialized) with 150+ leaf terms
- [x] **Role vocabulary**: 15 agent roles (coordinator, worker, researcher, validator, monitor, gateway, archivist, sentinel, scout, mediator, specialist, generalist, learner, teacher, auditor)
- [x] **Pre-built ontologies**: 6 role-specific ontologies (web researcher, security sentinel, IoT edge, data pipeline, swarm coordinator, ML inference)
- [x] **QoS/Security/Hardware terms**: 25 descriptors for quality-of-service, security properties, and runtime constraints
- [x] **Protocol + I/O + Domain terms**: 40 terms for interaction protocols, I/O formats, and knowledge domains
- [x] **Criterion benchmarks**: Performance baselines established for protocol hot paths
- [x] 816 tests passing across 28 crates, 0 failures, 0 Clippy warnings


### Phase 37: Structured Data Extraction

- [x] **ExtractionSchema**: Declarative schema definition with CSS selectors, field types, and transforms
- [x] **SchemaRegistry**: Register and manage multiple extraction schemas
- [x] **FieldType system**: Text, Integer, Float, Boolean, Url, List, nested Record types
- [x] **Transform pipeline**: Trim, Lowercase, Uppercase, RegexCapture — applied in sequence
- [x] **Attribute extraction**: Extract element attributes (href, src, data-*) or text content
- [x] **Nested records**: Recursive extraction of sub-documents via Record field type
- [x] **Validation**: Required field enforcement, type coercion errors, warnings for optional misses
- [x] **Serde roundtrip**: Full JSON serialization/deserialization for schemas and extracted data
- [x] 915 tests passing across 28 crates, 0 failures, 0 Clippy warnings

### Phase 38: The Namespace — `spine://`, Resolution, and the Link Graph

> **Status, 2026-12-07:** Phases 38 to 48 are stack code (`spine-name`, `spine-mesh`, `spine-session`; some crate paths below predate the split). They are specified in `docs/spec/02-names.md`. Discovery has no admission cost and no caller-side ranking yet, and the handshake has had no external review.

The layer that turns the stack into a *web*. Until this phase SPINE could carry,
represent, secure, and consume content, but a resource could only be named by
the socket address of the machine currently serving it — so nothing could be
linked to, referred to, or found without already knowing where it lived.

- [x] **`spine://` URI scheme** (`spine-name`): parsing, normalization,
      relative-reference resolution, serde, with four authority kinds
- [x] **Self-certifying names**: a `did:` authority *is* an Ed25519 public key,
      so records verify against the name itself — no certificate authority in
      the resolution path
- [x] **Content addressing**: `blob:<sha-256>` names are immutable by
      construction — cacheable forever, never revalidated
- [x] **Capability addressing**: `cap:<term>` names an ability, not an endpoint,
      and resolves to ranked providers — "who can do X" without a search engine
- [x] **Signed `NameRecord`s**: endpoints, capabilities, content-hash validator,
      typed links, and metadata in one signed object, with `seq`-based
      convergence and canonical signing bytes stable across serializer changes
- [x] **DHT keyspace**: 256-bit XOR metric, Kademlia k-bucket routing table with
      freshness-aware eviction that prefers established contacts
- [x] **Federated resolution** (`spine-agentic::naming`): iterative lookup as a
      pumpable state machine, doubly bounded (query-once + round cap) so it
      terminates even against peers that never return closer nodes, and
      in-flight-aware so a slow peer's answer is never silently discarded
- [x] **Live mesh driver** (`spine-agentic::naming_mesh`): envelope dispatch,
      request/response correlation, timeouts, unreachable-peer fallback, and the
      `NameKey` ↔ `AgentId` bridge between the two routing spaces — with a
      `NameTransport` seam so TCP/WS/QUIC/in-process all reuse one code path
- [x] **Mesh socket layer** (`spine-agentic::mesh_tcp`): the mesh had no
      transport at all until now — length-prefixed framing with a pre-allocation
      size bound, pooled connections with transparent single re-dial, and
      symmetric bidirectional connections so a request is answered on the socket
      it arrived on (works through NAT; no responder needs the asker's address)
- [x] **Encrypted mesh transport** (`spine-crypto::handshake`): ML-KEM-768
      (FIPS 203) + Ed25519 signed-ephemeral handshake, AES-256-GCM frames with
      per-direction keys and counter nonces. Forward-secret (ephemeral KEM
      keypair per connection), mutually authenticated against the *same* Ed25519
      key that places a node in the DHT keyspace and signs its records, so a
      dialer can pin the peer it meant to reach. Plaintext remains available for
      trusted networks. **Not externally reviewed** — see the module docs for the
      threat model and known limits.
- [x] **WebSocket transport** (`spine-agentic::mesh_ws`): the framing,
      encryption, reply plumbing, and pooling are generic over the stream, so
      TCP and WebSocket share one code path and only connection establishment
      differs. WebSocket traverses the proxies and firewalls that drop bare TCP,
      and is the only transport a browser-resident agent can open at all.
- [x] **QUIC transport** (`spine-mesh::mesh_quic`): deliberately *not* the
      byte-pipe path — one connection per peer, one bidirectional stream per
      exchange, so concurrent lookups cannot head-of-line block one another.
      Confidentiality from QUIC's TLS 1.3; mesh-identity authentication from a
      handshake run once per connection (QUIC guarantees all streams share it),
      since the self-signed endpoint certs authenticate nothing on their own.
- [x] **Concurrent α-waves**: `dispatch` issued a lookup wave's requests
      sequentially, serializing the very parallelism Kademlia's α parameter
      exists to provide — and letting one unreachable peer's connect timeout
      consume the whole lookup budget. Now issued together.
- [x] **Typed link graph** (`Rel`): `requires`/`provides`/`child`/`snapshot`/…,
      so traversal order is a property of the data, not of prose
- [x] **Crawl frontier**: routing-key dedup, depth and visit budgets, and an
      explicit skipped-with-reason list so a bounded crawl never reads as
      exhaustive
- [x] **Resolver cache**: stale-while-revalidate, negative caching to absorb
      swarm fan-out, immutable entries exempt from expiry and eviction
- [x] **Native linking in the UR** (`Element::AgentLink`): `spine://` hrefs
      become typed edges, distinct from HTTP links
- [x] **Protocol + origin**: `ResolveName`/`ResolveNames`/`FindProviders`/
      `PublishName`/`FetchName`/`CrawlNames`, with content-hash validators as a
      verifiable ETag, served by `spine-core`
- [x] Runnable example: `cargo run -p spine-name --example agent_web`
- [x] 1,355 tests passing across 30 crates, 0 failures, 0 Clippy warnings

### Phase 39: Bootstrap — Acquiring the First Contact

Phase 38 left the DHT able to converge from any contact and unable to get one.
Peer registration required a `PublicIdentity`, which a node reading a config
file does not have; and referrals carried only a keyspace position, with no way
to address the peer they named — so a lookup could reach only the peers an
operator had introduced by hand, and a "walk" was one hop deep on every real
transport.

- [x] **Addressable referrals** (`KeyspacePeer`): a referral now carries the
      mesh identity alongside the keyspace position. Without it a referred peer
      entered the shortlist, failed to dispatch, and was marked unreachable —
      progress that produced none.
- [x] **Transport address learning** (`NameTransport::learn`): the resolver
      discovers endpoints, but each transport keeps its own address book, so
      knowing a peer and being able to dial it were separate facts. Now the same
      one.
- [x] **Bootstrap handshake** (`NameHello`/`NameHelloAck`): dial an address, and
      let whoever answers prove which identity is listening. The envelope
      signature verifies against the key the message carries — which is also the
      sender's keyspace position, so a node cannot claim a place in the keyspace
      it is unable to sign for.
- [x] **Address-based dialing** (`NameTransport::send_to`) across TCP, WebSocket,
      and QUIC — the one send that cannot be addressed to an `AgentId`, because
      establishing the `AgentId` is its purpose
- [x] **Seeded startup**: `[namespace]` in `spine.toml` (or `SPINE_SEEDS`), a
      self-lookup to fill the nearest buckets, and concurrent seed dials where
      one dead seed costs a failed dial rather than a refusal to start
- [x] **Persistent node identity**: the key is the node's keyspace position and
      the authority behind every name it publishes, so it is kept on disk — a
      node that regenerated it would relocate in the DHT and orphan its names
      on every restart
- [x] **`host:` authority resolution**: `spine://host:h:p/` resolves with no
      network and no publisher, reported with a distinct `Address` provenance
      because nothing attested it — the one binding in the namespace that is
      nobody's word
- [x] **`spine-core` joins the mesh**: resolution and capability lookup fall
      through to the DHT and cache what they find; a node with no reachable seed
      degrades to serving local names rather than failing to start
- [x] 1,378 tests passing across 30 crates, 0 failures, 0 Clippy warnings

### Phase 40: Replication — Making a Name Outlive Its Publisher

Bootstrap made the DHT reachable; a record still lived in exactly one place.
Publishing broadcast an announcement to whatever peers the publisher happened to
be connected to, which has nothing to do with where the record belongs, so the
publisher going down took its names with it.

- [x] **Node lookup** (`ResolveQuery::Node`, Kademlia's FIND_NODE): the walk that
      converges on a neighbourhood rather than stopping at an answer. Storing
      needs it — a name lookup ends the moment any node hands back the record,
      long before it has found where the record belongs.
- [x] **Directed store** (`MeshNode::announce_name_to`): copies go to the K
      nodes closest to the record's key, found by walking, not to whoever
      happens to be connected
- [x] **Honest reporting** (`ReplicationReport`): a publisher learns how many
      copies landed. A node with no keyspace peers still broadcasts to warm
      caches, and the report says plainly that nothing durable happened rather
      than letting a broadcast pass for a replica.
- [x] **Maintenance** (`MeshNameResolver::maintain`): re-offer held records to
      whoever is closest *now* and drop the expired. The K closest nodes to a key
      change as peers join and leave; without this, copies drift away from the
      position lookups converge on while the record is still perfectly valid.
- [x] **Lapse reporting, not renewal**: a record's expiry is signed into it, so
      re-announcing cannot extend it. Names near expiry come back in the report
      for whoever holds the key, which is the only party that can renew one.
- [x] **Background task in `spine-core`**: `maintain_secs` (default 3600, for
      Kademlia's reason — short against neighbourhood churn, long against the
      cost of a walk) and `lapse_window_secs`
- [x] 1,390 tests passing across 30 crates, 0 failures, 0 Clippy warnings

### Phase 41: Interop — The Namespace Over Plain HTTP

Resolution worked over SPINE's own protocol, which most of the world cannot
speak. Interop is the self-assessed weakest axis, and this is its cheapest win:
a client with nothing but an HTTP stack can now resolve a name, find who
provides a capability, and publish a record — without trusting the gateway,
because records are signed and verify against the name.

- [x] **Namespace methods on `AgentClient`**: `resolve_name`, `resolve_names`,
      `find_providers`, `publish_name`, `fetch_name`, `crawl_names`. The
      protocol carried these commands and `spine-core` served them, but the SDK
      client had no way to send one.
- [x] **`/v1/names/*` on the gateway**: resolve (single and batch), providers,
      publish, endpoints, crawl — with OpenAPI schemas and Swagger UI, and no
      session, because resolution is stateless
- [x] **Namespace outcomes mapped onto HTTP status codes**: resolved is `200`,
      unchanged is `304` carrying its TTL in `Cache-Control`, unpublished is
      `404`, malformed is `400`. An HTTP client's existing cache and retry logic
      then does the right thing knowing nothing about SPINE.
- [x] **Provenance survives the translation**: every resolution reports where it
      came from, in the body and in `X-Spine-Provenance`, with an explicit
      `attested` flag. A `host:` name's address was read out of the name and
      nobody signed it; handing that to an HTTP client in the same shape as a
      signed binding would launder the one thing in the namespace that is
      nobody's word.
- [x] **Fixed: `PublishName` never left the node.** It stored to the local
      resolver only, so a record published over the protocol was resolvable on
      one machine and findable nowhere. It now replicates and reports how many
      copies landed.
- [x] 1,398 tests passing across 30 crates, 0 failures, 0 Clippy warnings

### Phase 42: The Handshake's Randomness

Preparing the handshake for external review found a defect in it. The ephemeral
ML-KEM keypair — the only secret standing between a recorded connection and its
plaintext — was generated from `StdRng::seed_from_u64(seed)`, and the seed was a
counter: listeners passed 0, 1, 2, … per accepted connection, dialers a constant
plus the connection-pool size. The Nth connection a node accepted after start-up
always used the same keypair, so anyone who could count connections could
reconstruct the session key. Forward secrecy was nominal — the keypair was
ephemeral in lifetime, not in value.

- [x] **Ephemeral keys come from the OS CSPRNG** (`OsRng`), on both the
      initiator and responder sides
- [x] **`start_with_rng` / `accept_with_rng`** as the deterministic seam for
      tests, bounded on `CryptoRng` so it cannot quietly become the production
      path
- [x] **Seed plumbing deleted** from all three transports — `EncryptionConfig`,
      `TcpNameTransport::encrypted`, `WsNameTransport::encrypted`, and
      `QuicNameTransport::authenticated` no longer take or store one
- [x] **Tests that assert unpredictability, not difference.** The existing
      `separate_connections_derive_independent_keys` passed two different
      constants and so only proved different seeds give different keys — which
      is why it never failed.
- [x] **`HANDSHAKE-REVIEW.md`**: a self-contained protocol description, threat
      model, claimed properties, and the specific questions an external reviewer
      should answer
- [x] 1,401 tests passing across 30 crates, 0 failures, 0 Clippy warnings

### Phase 43: Bounding What Maintenance Costs

Phase 40's maintenance pass re-offered *every* record a node held, and each
re-offer runs its own keyspace walk. A node with a large store therefore ran one
walk per record on every tick — and did it for records it was merely holding a
stale copy of, telling the rightful holders something they already knew. Every
node doing that multiplies mesh traffic by however many drifted copies exist.
`is_responsible_for` had been written for exactly this and was never called.

- [x] **Responsibility filter** (`NameService::records_to_maintain`): only
      records this node is among the K closest to, and only unexpired ones
- [x] **Bounded, resumable passes** (`MaintenancePolicy::max_records`, default
      64): passes resume after the last key handled, so a store larger than the
      budget is covered across ticks instead of having its tail starved
- [x] **`deferred` and `not_ours` in the report**, and logged: a bounded pass
      must never read as an exhaustive one, and `not_ours` climbing is the signal
      that a node is carrying copies no lookup will route to
- [x] 1,404 tests passing across 30 crates, 0 failures, 0 Clippy warnings

### Phase 44: A Store That Says No

Auditing for siblings of the Phase 42 defect turned up three more. This phase
fixes the one that needed no wire-format change; the other two are recorded in
`SECURITY_AUDIT.md` for a decision rather than fixed quietly.

The record store had no size cap and no eviction beyond the TTL sweep, and
admitted any record whose signature verified — for any key, however far from
this node's position. Verification is a weak bound: a `did:` name is a fresh
Ed25519 key, so an attacker mints unlimited valid names at one keygen each.
Phase 40 made it worse by a factor of K, since a publish is now pushed to the K
closest nodes rather than broadcast to whoever happened to be connected.

- [x] **Bounded store** with `DEFAULT_CAPACITY`, evicting the key furthest from
      this node's own keyspace position
- [x] **Refusal rather than displacement**: a record further away than everything
      held is declined, because otherwise a flood of distant names would evict
      precisely the records this node is responsible for
- [x] **Locality admission** (`accept_announcement`) for records arriving from
      the network, while `publish` stays unconditional so a node can serve the
      names it publishes itself
- [x] **`announcements_declined`** as its own counter — a declined record is not
      a forgery, and counting them together would make ordinary keyspace
      pressure look like an attack
- [x] 1,408 tests passing across 30 crates, 0 failures, 0 Clippy warnings

### Phase 45: A Nonce That Never Repeats

The most serious of the four findings from the Phase 42 audit. The latent-AEAD
nonce was `counter(8) || session_nonce(4)` with the counter restarting at zero
each session, while the key is `HKDF(secret)` with no per-session input and so
identical in every session between the same pair. Thirty-two bits of session
nonce were the only thing keeping two sessions from reusing `(key, nonce)` —
about a 39% chance after 65,536 sessions — and AES-GCM answers nonce reuse with
both plaintext disclosure and recovery of its authentication subkey.

- [x] **96-bit nonces from the OS CSPRNG**, at all five encrypt sites
- [x] **Dead nonce state removed** rather than left in place, since a spare
      counter and session value invite the broken pattern to be rebuilt
- [x] **Not a wire-format change**, contrary to how it was first recorded: the
      receiver has always read the whole nonce off the frame, so the sender's
      choice of those bytes was never part of the format. The correction is
      documented in `SECURITY_AUDIT.md` rather than quietly dropped.
- [x] 1,410 tests passing across 30 crates, 0 failures, 0 Clippy warnings

### Phase 46: Keeping the Origin Connection

The namespace endpoints take no session, because resolution is stateless and
making a caller open one, resolve, and tear it down is three round trips for a
one-round-trip question. That left a TCP connect in front of every request.

- [x] **`OriginPool`**: a free-list of idle origin connections, not a fair pool
      with permits — there is no fixed connection count to queue behind, so
      nothing can starve and nothing needs to wait its turn
- [x] **One transparent re-dial**: the origin reaps idle sessions on its own
      schedule, so a pooled connection can be dead through no fault of the
      caller. Without the retry, pooling would turn "we held this too long" into
      a 502 — a latency win paid for with a correctness regression.
- [x] **Failed connections are dropped, never pooled**: one that stopped
      mid-frame would spread a single failure across two requests
- [x] **`spine_gateway_idle_origin_connections`** in `/metrics`, which is the
      number to look at when deciding whether the gateway is thrashing
      connections
- [x] 1,413 tests passing across 30 crates, 0 failures, 0 Clippy warnings

### Phase 47: A Seed From a KDF

The last of the four findings from the Phase 42 audit, and it turned out to have
a second defect underneath the security one.

`ChameleonKey::new` derived its seed by running the 256-bit shared secret through
`DefaultHasher`. That is SipHash keyed with zeros — a hash built for HashMap
collision resistance, offering none of the guarantees a key derivation needs. But
the standard library also declines to specify which algorithm `DefaultHasher`
uses, and reserves the right to change it between releases: two peers built with
different compilers could derive different seeds from the same secret and fail to
understand one another, with nothing in the protocol to explain why.

- [x] **HKDF-SHA-256 with a distinct info string**, separating this seed from the
      AEAD key derived from the same secret
- [x] **Only the two secret-derived sites changed.** The remaining `DefaultHasher`
      uses hash non-secret payload data for change detection, where a fast
      non-cryptographic hash is the right tool.
- [x] **Breaking change to the Chameleon layer**: the derived seed differs, so a
      peer on this code cannot interoperate with one on the old code
- [x] **The 64-bit ceiling remains**, and this derivation cannot lift it —
      `NeuralLatentEncoder` and `TransformerConfig` are seeded by a `u64`, so
      widening it is a change to those crates. Recorded in `SECURITY_AUDIT.md`.
- [x] 1,416 tests passing across 30 crates, 0 failures, 0 Clippy warnings

### Phase 48: Lifting the Ceiling

Phase 47 fixed how the Chameleon seed was *derived* and could not fix how much of
it survived. `NeuralLatentEncoder::new` takes `seed: u64`, so 64 bits was all
that ever reached the weights — and when this encoder is used for obfuscation the
weights are the key. The ceiling was in a function signature, one layer below the
derivation everyone was looking at.

- [x] **`NeuralLatentEncoder::new_keyed`** seeds the generator from all 32 bytes.
      `StdRng` is ChaCha12 and accepts a `[u8; 32]` seed, so this needed no new
      dependency.
- [x] **Additive, not breaking, for `spine-neural`.** `new` stays and is still
      right for what it is actually for — reproducible model initialisation,
      tests, fixtures — where a short readable seed is a feature. Two
      constructors now say which job each is for.
- [x] **Per-message morph seeds stay `u64`**, correctly: they are diversifiers
      derived from message hashes, not key material, and widening them would be
      cargo-culting the fix rather than applying it
- [x] **Tested with keys differing only in the last byte** — keys that collide
      under any `u64` derivation — asserting the encoders differ. The property
      the change exists for, and one the old code fails by construction.
- [x] 1,418 tests passing across 30 crates, 0 failures, 0 Clippy warnings

------

## Performance Benchmarks

| Component                 | Throughput   |
| ------------------------- | ------------ |
| Latent Serialize (1024-d) | 22.3 GiB/s   |
| Cosine Similarity         | 9.0 GiB/s    |
| Frame Encode (8 KB)       | 80 GiB/s     |
| Frame Decode (8 KB)       | 90 GiB/s     |
| BBR Pacing Decision       | 335 ps       |
| Kernel Dot Product (256)  | 57 GiB/s     |
| Kernel MatVec (256×256)   | 15.5 Gelem/s |
| Bump Allocator            | 505 ps       |
| SPSC Ring Push/Pop        | 1.36 ns      |
| RDTSC Read                | 9.3 ns       |

---

## Workspace (historical list of 30 crates)

Current layout: 20 crates in the root workspace and 15 in `research/` (`COMPLETION_PLAN.md`, Stage 4). In this table the research workspace holds `spine-kernel`, `spine-agentic`, `spine-cluster`, `spine-neural`, `spine-crypto`, `spine-human`, `spine-browser`, `spine-recursive`, `spine-knowledge`, `spine-gpu` and `spine-k8s`. `spine-mesh`, `spine-session`, `spine-cbor`, `spine-authority`, `spine-grpc` and `spine-web` are root-workspace crates that this table predates.

| Crate             | Purpose                                                         |
| ----------------- | --------------------------------------------------------------- |
| `spine-kernel`    | SIMD, allocators, atomics, ring buffers, RDTSC timing           |
| `spine-core`      | Multi-session orchestration engine (TCP + WS + QUIC server)     |
| `spine-parser`    | Recursive semantic HTML → Unified Representation                |
| `spine-protocol`  | spine-wire v1: frames, HELLO, CBOR bodies, compression (no encryption; TLS provides it) |
| `spine-agent`     | High-level SDK: `AgentClient` (TCP/TLS/WS)                      |
| `spine-name`      | The `spine://` namespace: URIs, signed records, DHT keyspace, resolution |
| `spine-agentic`   | Swarm intelligence, game theory, social networks                |
| `spine-compiler`  | HLS → HLB compiler                                              |
| `spine-wasm`      | WebAssembly runtime with host function interop                  |
| `spine-cluster`   | Distributed coordination, Sybil resistance, marketplace         |
| `spine-neural`    | VAE + Titans Memory + MIRAS encoder variants                    |
| `spine-crypto`    | Titans prediction, quantum crypto, X3DH key exchange            |
| `spine-human`     | Legacy web bridge for bot-detection bypass                      |
| `spine-browser`   | Cross-platform GUI browser (egui)                               |
| `spine-transport` | Zero-copy I/O, BBR congestion, WebSocket bridge, plugin system  |
| `spine-stream`    | Reactive streams, multiplexing, flow control, priority queuing  |
| `spine-recursive` | Recursive Language Model (10M+ chars, arXiv:2512.24601)         |
| `spine-knowledge` | Bioinspired memory (episodic/semantic/working/collective, CRDT) |
| `spine-cli`       | CLI tool: init, connect, query, deploy, benchmark, status       |
| `spine-gateway`   | REST API gateway with OpenAPI/Swagger UI (axum + utoipa)        |
| `spine-gpu`       | GPU compute: CpuBackend (SIMD), WgpuBackend (WGSL shaders)      |
| `spine-storage`   | Persistent storage: InMemory, SQLite (WAL), RocksDB (LSM)       |
| `spine-cache`     | Tiered caching: L1 LRU, L2 file-backed, L3 remote               |
| `spine-k8s`       | Kubernetes operator: CRD, autoscaler, manifest generators       |
| `spine-ffi`       | C FFI bindings for Go/Java/Kotlin/etc. language interop         |
| `spine-python`*   | Python bindings via PyO3 + maturin                              |
| `spine-js`*       | TypeScript/WASM bindings via wasm-bindgen + wasm-pack           |

\* Excluded from default workspace build (requires Python/wasm32 toolchains)

**Non-Rust packages:**

| Package    | Purpose                         |
| ---------- | ------------------------------- |
| `spine-go` | Go bindings via cgo + spine-ffi |
