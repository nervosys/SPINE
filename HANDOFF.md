# Handoff

Rewritten 2026-12-18 for the `3.0.0` release-candidate state of branch `completion/agent-web` at verified commit `0a38144` (all in-repo items across Stages 0–13 closed and verified, including CBOR byte-string envelope signatures, `wasmtime 36.0.25` security patch, machine-checked Tamarin Prover verification, and recorded owner policy/scope/`CC-BY-4.0` decisions; only external account-holder and post-audit items remain open). Every claim about test results and release-archive smoke checks below is backed by CI workflow run `50363094019` on pull request #49, local Windows verification, and the dated verification log in [`COMPLETION_PLAN.md`](COMPLETION_PLAN.md). Where this file and the log disagree, the latest log entry and the source win.

## What SPINE is now

SPINE is a Rust web stack for AI agents built as a clean-slate seven-layer design: session, names, authority, objects, interaction, discovery, and execution. The design rationale is in [`docs/FIRST_PRINCIPLES.md`](docs/FIRST_PRINCIPLES.md); normative specifications and conformance vectors are in `docs/spec/` (`00-wire` through `07-execution`). "Complete" is defined at the top of [`COMPLETION_PLAN.md`](COMPLETION_PLAN.md).

The work lives on branch `completion/agent-web`, draft pull request #49 against `master`. All 20 root workspace crates and 14 `research/` crates are versioned **`3.0.0`** (`research/spine-embedded` remains on `0.2.0`); `CHANGELOG.md` is prepared under `## [3.0.0] - 2026-12-18` with `2.0.x -> 3.0.0` upgrade and rollback notes. By owner decision (2026-12-18), `3.0.0` ships via **GitHub Release archives first** (keeping optional `research/` dependencies intact in the 5 optional-research root crates and leaving the 29 historical `2.0.1` crates untouched on crates.io). Nothing has been merged, tagged, or published yet (`v2.0.2` is the latest tagged GitHub release).

The project was earlier called Hyperlight, and the old `HANDOFF.md` describes work through Phase 48 under that history. See History below.

## How work is verified

CI on pull request #49 plus local `python scripts/release_gate.py` (unpiped `scripts/verify.sh` on Rust 1.100.0 with >87 GB free on the build drive) are the verification of record. Do not write "passes" in a document unless a CI or local gate result for that commit says so, and put the commit hash beside it.

Jobs in `.github/workflows/ci.yml`:

- `lint`: `cargo fmt --check`; clippy with `-D warnings` on the whole workspace and on `spine-protocol` without default features; clippy with `--features research` on `spine-web`, `spine-core`, `spine-agent` and `spine-gateway`; clippy on `spine-mesh`.
- `research-feature-tests`: `cargo test --features research` for `spine-gateway`, `spine-core`, `spine-agent` and `spine-web`.
- `research`: format, clippy and `cargo test --lib --tests` for the separate `research/` workspace, excluding `spine-browser`.
- `wire-vectors`: the Python reference checks and regeneration diffs for `docs/spec/00-wire.vectors.json`, `02-names.vectors.json`, `03-authority.vectors.json` and `04-objects.vectors.json`.
- `formal-tamarin`: installs `maude` and SHA-256-verified `tamarin-prover 1.12.0` and machine-checks all 8 lemmas of `formal/tamarin/SpineKeyExchange.spthy` (`0` warnings, `0` incomplete/falsified).
- `audit` (`rustsec/audit-check`) and `deny` (`cargo deny check advisories licenses sources`, for both workspaces).
- `test`: build, `cargo test --workspace --lib --tests` and doc tests on Linux x86_64, Windows x86_64 and macOS aarch64, with `SPINE_E2E_REQUIRE_DAEMON=1` so the gateway end-to-end test cannot skip.
- `coverage` (`cargo llvm-cov`, uploaded to Codecov), `msrv` (`cargo check --workspace --locked` on Rust 1.89.0) and `docs` (`cargo doc --workspace --no-deps`).
- `build`: `--locked --release` builds of `spine-core`, `spine-cli` and `spine-gateway` for Linux x86_64, Windows x86_64 and macOS aarch64, packaged via `scripts/package_candidate.py` (deterministic ZIP + `.sha256`, `SHA256SUMS`, `dependencies.json`, `provenance.json`, config examples, and docs) and verified on each platform by all 19 checks of `scripts/smoke_candidate.py`.
- `bench`: runs benchmarks and uploads the output; `scripts/bench_regression.py` checks regression thresholds locally; benchmark history is not tracked publicly (no `gh-pages` branch).
- `release` and `version-guard`: only on a GitHub release event.

Latest verified CI result (`0a38144`, workflow run `50363094019`, 2026-12-18): all **17** active CI jobs passed on the first run:
- `formal-tamarin`: **Tamarin Prover 1.12.0 + Maude 3.4**, `All wellformedness checks were successful.`, **8/8 lemmas verified** (`executable`, `initiator_agreement_on_responder`, `responder_injective_agreement`, `session_key_pfs`, `hybrid_classical_compromise_secrecy`, `hybrid_pq_compromise_secrecy`, `ratchet_origin`, `ratchet_key_secrecy`).
- Linux `test`: **71 suites, 2,332 passed, 0 failed, 0 ignored** (includes `#[cfg(unix)]` 0600 key-creation test).
- macOS `test`: **71 suites, 2,332 passed, 0 failed, 0 ignored**.
- Windows `test`: **71 suites, 2,331 passed, 0 failed, 0 ignored**.
- `research` (`spine-browser` excluded): **19 suites, 616 passed, 0 failed, 0 ignored**.
- `research-feature-tests`: **13 suites, 628 passed, 0 failed, 0 ignored**.
- `lint`, `wire-vectors`, `coverage`, `docs`, `audit` (0 vulnerabilities, 0 yanked, 0 unsound, 3 documented unmaintained after updating `wasmtime` to `36.0.25` for `RUSTSEC-2026-0691` and `RUSTSEC-2026-0693`), `deny` (root + `research/`), `msrv` (Rust 1.89.0 `--locked`), `bench`, and all three `build` + 19-check `smoke_candidate.py` release-archive jobs (`spine-linux-x64`, `spine-macos-arm64`, `spine-windows-x64`) all passed.
- Local Windows / Rust 1.100.0 verification confirmed `cargo fmt`, `cargo test` + `cargo clippy -D warnings` on `spine-name`/`spine-mesh`/`spine-protocol`, all 129 `spine-wasm` tests on `wasmtime 36.0.25`, `cargo audit` (0 vulnerabilities), `cargo deny` (root + `research/`), exact byte-for-byte match across all four Python reference vector suites (`wire_v1.py`, `names_v1.py`, `authority_v1.py`, `objects_v1.py`), `scan_secrets.py` (0 flagged), and refreshed local Windows candidate archive passing all 19 `smoke_candidate.py` checks. Dynamic `cargo +nightly miri` passed across `spine-cbor` (31/31), `spine-ffi` (21/21 non-scraper/non-IOCP), `spine-stream` (6/6), `spine-transport` (9/9), and `research/spine-kernel` (18/18 after fixing `SeqLock<T>` UB). Full path-independent `cargo package --locked` passed on all 14 research-free root crates; 80 Criterion benchmarks + Stage 8 headline metrics are recorded in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) and [`docs/benchmarks_baseline.json`](docs/benchmarks_baseline.json).

Known gaps in what CI shows: no job builds the Go (`spine-go` requires CGO + `libspine_ffi`), Python (`src/spine-python` standalone `cargo check` green), JavaScript/WASM (`src/spine-js` standalone `cargo check` green), browser extension, or `fuzz/` code; `spine-browser` GUI is excluded from CI and fails MSRV 1.89 in upstream `ab_glyph 0.2.32`; hardware GPU/RDMA backends remain experimental and unverified on real hardware.

## Repository layout

Root workspace (`Cargo.toml`, 20 members under `src/`):

- `spine-core`: the daemon (`spine-core` binary). Native spine-wire v1 listener, sessions, namespace service, resource store, authority gate and durable ledger, tasks, metrics and readiness.
- `spine-cli`: the `spine` command: `init`, `connect`, `query`, `deploy`, `benchmark`, `status`, `cert`, `name`, `task`, `mcp` and `authority`.
- `spine-gateway`: the `spine-gateway` binary. OpenAPI REST gateway, OpenAI-compatible `/v1/chat/completions`, `/v1/names/*`, `/v1/resources`, and `/api/sessions/*`.
- `spine-agent`: the SDK (`AgentClient`, `Compiler`, resource and name clients, authorised requests) and examples; some examples need the `research` feature.
- `spine-protocol`: spine-wire v1, the native client to daemon wire (15-byte frames, `HELLO`/`HELLO_ACK`, deterministic CBOR bodies, optional zstd). No encryption of its own.
- `spine-cbor`: deterministic CBOR, the one canonical encoding for the wire and for signed structures.
- `spine-session`: the mesh handshake (ML-KEM-768, Ed25519, AES-256-GCM). No workspace dependencies.
- `spine-mesh`: Ed25519 agent identities, signed mesh envelopes, the name mesh RPC, and the TCP, WebSocket and QUIC mesh transports.
- `spine-name`: the `spine://` scheme, self-certifying names, signed records, the DHT keyspace, the resolver, succession logs.
- `spine-authority`: layer 3 as a pure library: grants, chains, attenuation, the eleven-step verification, revocation and receipts.
- `spine-transport`, `spine-stream`: zero-copy transport and a streaming layer. The daemon does not use `spine-stream` flow control (Stage 8).
- `spine-storage`, `spine-cache`: persistent storage backends (SQLite) and tiered caching.
- `spine-parser`: HTML to the unified representation (UR), with a parse time budget.
- `spine-compiler`, `spine-wasm`: HLS to HLB, and the WebAssembly executor.
- `spine-grpc`: gRPC bridge. `spine-ffi`: C bindings. `spine-web`: umbrella facade over the component crates by feature.

Not in the root workspace: `src/spine-python` and `src/spine-js` (excluded; bindings), `src/spine-go` (a Go module over the C interface).

Elsewhere:

- `research/`: a second, independent workspace with its own lockfile: 15 crates (`spine-agentic`, `spine-browser`, `spine-cluster`, `spine-crypto`, `spine-embedded`, `spine-gpu`, `spine-human`, `spine-k8s`, `spine-kernel`, `spine-knowledge`, `spine-mechgen`, `spine-neural`, `spine-nostd`, `spine-protocol-research`, `spine-recursive`). Stack crates reach it only through opt-in `research` features. Its `[workspace.package]` and profiles are copies of the root's and must be kept in step by hand.
- `docs/spec/`: the normative specifications (`00-wire`, `00-wire-revision`, `01-session`, `02-names`, `03-authority`, `04-objects`, `05-interaction`, `06-discovery`, `07-execution`), conformance vectors (`00-wire`, `01-session`, `02-names`, `03-authority`, `04-objects`), and `workspace-inventory.md`. `docs/src/` is the mdBook; `docs/NATIVE_OPERATIONS.md`, `docs/SEED_RUNBOOK.md`, `docs/UNSAFE_AUDIT.md`, and `docs/AGENT_WEB_QUICKSTART.md` are the operational, safety, and quickstart documents.
- `fuzz/`: fuzz targets. `formal/`: Tamarin (`SpineKeyExchange.spthy`, machine-checked by Tamarin Prover 1.12.0 + Maude 3.4 with 8/8 lemmas verified and gated in CI `formal-tamarin`) and historical TLA+ models (unexecuted).
- `scripts/`: `verify.sh`, `release_gate.py`, `publish.sh`, `scan_secrets.py`, `bench_regression.py`, the vector generators `wire_v1.py`, `names_v1.py`, `authority_v1.py`, `objects_v1.py`, and release packaging/smoke scripts (`package_candidate.py`, `smoke_candidate.py`).

## State of the seven layers

The native client wire is spine-wire v1 with 21 commands (single native codec). Authority is enforced in `[authority] mode = "required"`; the default stays `off` until independent external cryptographic review completes.

1. Session. Specified in `docs/spec/01-session.md` with golden vectors in `docs/spec/01-session.vectors.json`. Mesh sessions run a 3-message Noise XX-style hybrid X25519 + ML-KEM-768 + Ed25519 handshake (`spine-mesh-noise-v2\0`) with identity hiding, Msg 3 key confirmation, `2^20`-frame HKDF rekeying, 11 NUL-terminated domain labels in `domains.rs`, `connect_to_key` + RFC 5705 QUIC channel binding (`EXPORTER-spine-mesh-v2`), encrypted key-pinned WebSocket RPC, O14 pin eviction, `QuicEndpointBuilder::build_server_with_cert_chain` wired in `spine-core`, and `NativeStreamController` + `StreamResumeToken` (verified over live dual-socket endpoint migration in `1b657d9`). Native `IDENTIFY` carries RFC 5705 TLS channel binding (`EXPORTER-spine-wire-v1`). `formal/tamarin/SpineKeyExchange.spthy` is machine-checked by Tamarin Prover 1.12.0 + Maude 3.4 (8/8 lemmas verified, 0 warnings, gated in CI `formal-tamarin`). Open: independent external cryptographic review of the Rust implementation and deciding whether to sign `HELLO_ACK`.
2. Names. Self-certifying `spine://` records with 7-day max lifetime, quorum resolution, persisted replica records and tombstones, signed succession logs (rotate, retire, equivocation proofs propagated over mesh), `LabelAttestation`, `StaleCache` mesh revalidation, rotated-key `delete_authorized`, outbound post-date rejection, `/v1/resources` optional `succession_log`, and 3-node lifecycle/replica-loss acceptance (`agent_web.rs`). Remote durability is explicitly not promised.
3. Authority. `spine-authority` plus the node gate in `spine-core`. Supports `off` (default), `audit`, and `required` modes, opt-in `self_root_path`, `TaskAuth` + authority-mediated `TaskService`, server-measured `cost` and `bytes` floors, per-effect revocation staleness bounds (`read`/`reversible`/`irreversible`), Layer 2 `RevocationFeedBundle` sync, bounded durable `ReceiptStore`, and CLI subcommands (`issue-root`, `issue-self-root`, `delegate`, `revoke`, `publish-feed`, `verify-feed`, `verify-receipt`, `list-receipts`). In `required` mode, task and knowledge ownership and fair-share quotas are tied to `Authorized::root_principal` (`chain[0].body.aud`) so sub-delegates share tenant ownership while distinct principals stay isolated (`a9cd2d2`).
4. Objects. Content-addressed raw-byte resources with content-type-bound hashes, `TypedObject`, `SignedProvenance`, `ChunkedObjectManifest`/`ChunkedObjectVerifier` (signed total bytes and chunk hashes for streaming beyond 8 MiB), `blob:` resolution (`read_blob`/`fetch_blob`/`fetch_best_alternate`), parser `SourceSpan`, and 27 Layer 4 conformance vectors (`docs/spec/04-objects.vectors.json`, `scripts/objects_v1.py`).
5. Interaction. All 21 commands classified by action, effect, and node area; optional `EffectClass`, `idempotency_key`, `dry_run`, and `ToolIdempotencyCache`; `gate_model_tool_call` (no auto-execution without matching grant); SSE `tool_calls` decoding; live gateway `/v1/capabilities` and `/v1/tools` routes; gRPC (`grpc_e2e.rs`) and MCP (`mcp_e2e.rs`) end-to-end acceptance covering errors and cancellation.
6. Discovery. Normatively specified in `docs/spec/06-discovery.md`. Kademlia-style mesh discovery with verified peer exchange, capability index, `ProviderAttestation`, `TrustPolicy::rank_with_attestations`, succession log forwarding in `FindProviders`, optional Argon2id PoW (`namespace.capability_admission_bits`, off by default) with `details.required_bits` advertisement, and `AdmissionPolicy::with_voucher_exemptions`.
7. Execution. Normatively specified in `docs/spec/07-execution.md`. `WasmRuntime::execute_confined`, `deterministic_copy`, `"spine.wasm/execute"` wired into `spine-core`, `ReplayVerifier::verify_deterministic_execution`, fuel/memory/instruction/epoch-deadline metering, and four concurrent execution permits. Compile time and a single blocking host call remain outside the epoch deadline; remote event dispatch stays deferred.

Operability & safety (Stages 11–12): `spine-meta-v1` schema v2 migration with downgrade refusal, AES-256-GCM authenticated backup/verify/restore across all 15 node namespaces (`src/spine-core/src/backup.rs`), bounded-cardinality resource publisher gauges, optional 1 s `/ready` probes (`SPINE_MODEL_PROBE_URL`, `SPINE_BRIDGE_PROBE_URL`), W3C `traceparent` end-to-end propagation without payload logging, `operability.rs` (120-op load, SIGKILL crash recovery, malformed/interrupted/cancel edge cases, 2.0.x upgrade test), `docs/SEED_RUNBOOK.md`, and `docs/UNSAFE_AUDIT.md` (8 `unsafe` blocks removed and 4 soundness/UB bugs fixed across `spine-ffi`, `spine-stream`, and `spine-transport`).

## The HLS language and the executor

HLS compiles with `spine-compiler` and runs in `spine-wasm`. The language reference is [`docs/src/sdk/hls.md`](docs/src/sdk/hls.md), and it is current. In short: programs have no `;` and are refused if text remains after the last statement that parses; `state` and top-level `let` are global, while parameters, `let` and `for` variables inside a function are local to one call; values include lists, objects, access (`a.b`, `a[i]`), `+` and `++`, `else if` and the conditional `COND ? A : B`; `for` unrolls over a list literal; a top-level `return EXPR` is the program result (`WasmExecutionResult.value`, returned as `value` in the daemon's `execute_binary` reply); `render` runs after the top level; an element may name a handler with `on EVENT HANDLER`, and `WasmRuntime::execute_event(binary, handler, payload)` runs the top level, the handler, then `render`. Nothing persists between runs. There is no daemon command or gateway route for event dispatch, so a remote client cannot dispatch an event. Limits and known quirks are listed in the log entries from `0954f98` to `b31b86d`.

## Security caveats a newcomer must not miss

- The `spine-mesh-noise-v2\0` hybrid X25519 + ML-KEM-768 + Ed25519 handshake has identity hiding, Msg 3 key confirmation, `2^20`-frame HKDF rekeying, and a machine-checked Tamarin Prover 1.12.0 symbolic proof (8/8 lemmas verified, gated in CI `formal-tamarin`), but **the Rust implementation has not yet undergone independent external cryptographic review**: [`HANDSHAKE-REVIEW.md`](HANDSHAKE-REVIEW.md), [`docs/CRYPTO_REVIEW_PACKET.md`](docs/CRYPTO_REVIEW_PACKET.md).
- `HELLO_ACK` remains unsigned pending external review (native `IDENTIFY` now carries RFC 5705 TLS channel binding `EXPORTER-spine-wire-v1` when TLS is enabled).
- `[authority] mode = "off"` remains the default until independent external cryptographic review completes; with `off`, any client that can reach the native port has operator-level access to all 21 commands. Under `required`, server-measured `cost` and `bytes` floors are enforced, though ledger verification/charging still share one lock.
- A `research` build binds a cluster listener with no authentication, loopback only by default; a non-loopback `server.host` in that build is refused unless `server.allow_unauthenticated_remote = true`. A `research` build cannot run `required`.
- Publisher keys are free to mint, so quotas bound a key, not a party. Capability proof of work is off by default. First contact with an unconfigured seed is trust on first use.
- Whatever else [`THREAT_MODEL.md`](THREAT_MODEL.md) and [`docs/UNSAFE_AUDIT.md`](docs/UNSAFE_AUDIT.md) list as open (dynamic `cargo +nightly miri` verified across `spine-cbor`, `spine-ffi`, `spine-stream`, `spine-transport`, and `research/spine-kernel`; external `scraper` UB and Windows IOCP limitations documented in `docs/UNSAFE_AUDIT.md`). [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) is the project's own internal review, not an independent audit. No FIPS, CMMC or similar claim is made anywhere.
- Dependency advisories move under the branch: `audit` (0 vulnerabilities, 0 yanked, 0 unsound) and `deny` passed locally and in CI at `0a38144` (with `wasmtime 36.0.25` resolving `RUSTSEC-2026-0691` and `RUSTSEC-2026-0693`), with 3 documented unmaintained allowances (`bincode 1.3.3`, `chrono 0.4.45`, `fxhash 0.2.1`). Twelve open Dependabot PRs (`#27`–`#38`, `#53`) are triaged in [`COMPLETION_PLAN.md`](COMPLETION_PLAN.md) awaiting account-holder closure/merge decisions.

## Recorded owner policy decisions (2026-12-18)

- **Release scope:** Supported `3.0.0` scope is the portable 7-layer Rust stack (`src/`) and the three native release binaries (`spine-core`, `spine-cli`, `spine-gateway`). Python, JavaScript/WASM, Go, C FFI, `spine-browser` GUI, browser extension, `spine-embedded`, GPU, Kubernetes, RDMA, `io_uring`, and `spine-human` remain experimental/deferred for `3.0.0`. Arbitrary host execution stays out of scope (confined WASM in Layer 7 only) and model-issued tool calls never auto-execute without a matching authority grant.
- **Distribution & crates.io:** Ship `3.0.0` via **GitHub Release archives first**; keep optional `research/` dependencies intact in the 5 optional-research root crates (`spine-agent`, `spine-core`, `spine-cli`, `spine-gateway`, `spine-web`); leave the 29 historical `2.0.1` crates untouched on crates.io.
- **Specification & vector licence:** **`CC-BY-4.0`** (`docs/spec/LICENSE.md`, `docs/spec/README.md`); reference implementation and scripts stay `AGPL-3.0-or-later`.
- **Benchmarks:** Keep `gh-pages` disabled; benchmark history stays in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md), [`docs/benchmarks_baseline.json`](docs/benchmarks_baseline.json), and CI workflow artifacts.
- **Default security posture:** Keep `[authority] mode = "off"` and `HELLO_ACK` unsigned until independent external cryptographic review completes.

## Open external actions that belong to the account holder

These cannot be closed from inside the repository:

- **Revoke the crates.io publish token** pasted into a 2026-08-24 release transcript and record confirmation without copying its value. No token value is stored in this repository.
- **Commission independent external cryptographic review** of the Rust `spine-mesh-noise-v2\0` implementation (`HANDSHAKE-REVIEW.md`, `docs/CRYPTO_REVIEW_PACKET.md`; symbolic Tamarin 1.12.0 verification is already machine-checked and gated in CI `formal-tamarin`). Once closed, decide when to flip the default `[authority] mode` from `off` to `required` and whether to sign `HELLO_ACK`.
- **GitHub / release actions:** mark PR #49 ready and merge to `master`, close/merge the 12 triaged Dependabot PRs (`#27`–`#38`, `#53`), and cut/push the `v3.0.0` git tag to publish GitHub Release archives (and, if ever publishing to crates.io later, run `cargo owner --list spine-protocol` and decide optional `research/` publication order).
- **Live external LLM evaluation** of budgeted representations and provenance tags before freezing the Layer 4 object model, and **organization "CNSA first" scope** (TLS-only vs signed SPINE messages/names).
- **Review provisional decisions** recorded across `docs/spec/*.md` and `CHANGELOG.md` (every one is marked provisional and reversible).

## Provisional decisions

Many design choices were made without an owner answer and are recorded as "Provisional: the owner's to overturn". They appear in `CHANGELOG.md` under Unreleased, in the dated entries of the plan's verification log, and as the numbered decisions P1 to P67 in the table in `docs/spec/03-authority.md` (with the rationale and what was rejected). `docs/spec/02-names.md` and `docs/spec/00-wire.md` number theirs too. The owner's instruction of 2026-12-06 ("Proceed. You decide.") covered the open design questions of that date; the three exceptions, which were not decided, are in the log entry for `7459240`. Treat each provisional item as reversible and say so in new entries.

## Conventions on this branch

- Commits use a conventional prefix with a scope (`feat(hls):`, `fix(wasm):`, `test(gateway):`, `docs:`, `chore(deps):`). Messages carry a `Co-Authored-By` trailer for the agent that wrote the change. Documentation-only changes are separate commits from code.
- `CHANGELOG.md` has one `Unreleased` section; behaviour, wire, configuration and security changes go there with the reason. Mark design choices taken without an answer as provisional.
- `COMPLETION_PLAN.md` checkboxes are ticked only when the stated result has been demonstrated on the commit in question. After a push, read the CI jobs and add a dated verification-log entry: the commit, the Linux suite and test totals, which jobs passed, what failed and why, and what was not checked. Do not tick an item from a local run.
- Code written by a helper that built nothing is read before it is pushed; CI is the first build.
- Never put a token, key, personal name, email address or local path in a document. `python scripts/scan_secrets.py` is the existing check.
- Keep each file's line endings as they are (several top-level documents use CRLF).

## History

The previous `HANDOFF.md` described Phase 38 (the namespace) and the 2.0.1 and 2.0.2 releases, with sections for Phases 39 to 48, and predates the October work, the research split and the spine-wire v1 migration. Its text is in Git history; the last commit that has it is `b029b52` (`git show b029b52:HANDOFF.md`). The plan's own "Where the project stands" section summarises how the October work came about.
