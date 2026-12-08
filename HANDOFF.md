# Handoff

Rewritten 2026-12-07 for the state of branch `completion/agent-web` at `fcc434b`. It is for a developer or agent picking the work up cold. Nothing here was built or run by its author: every claim about behaviour comes from the source, the specifications, `THREAT_MODEL.md`, `CHANGELOG.md` or the dated verification log at the end of `COMPLETION_PLAN.md`, and every claim about test results is a recorded CI result. Where this file and the log disagree, the latest log entry and the source win.

## What SPINE is now

SPINE is a Rust web stack for AI agents, being rebuilt from the ground up as a clean-slate design without regard to the existing install base. The design has seven layers: session, names, authority, objects, interaction, discovery and execution. The argument for it is in [`docs/FIRST_PRINCIPLES.md`](docs/FIRST_PRINCIPLES.md); the as-built and normative specifications are in `docs/spec/`. "Complete" is defined at the top of [`COMPLETION_PLAN.md`](COMPLETION_PLAN.md).

The work lives on branch `completion/agent-web`, draft pull request #49 against `master`. It is unreleased. `v2.0.2` is already tagged and released on GitHub, from a different commit than this branch; the manifests on this branch also say 2.0.2, and the plan states that this work cannot ship under that number (Stage 13). The 29 crates on crates.io are at 2.0.1.

The project was earlier called Hyperlight, and the old `HANDOFF.md` describes work through Phase 48 under that history. See History below.

## How work is verified

CI on pull request #49 is the verification of record. Full workspace builds on the development machine have been stopped for low memory since 2026-11-19, so local runs are limited to single crates (the plan's "Local verification is constrained"). Do not write "passes" in a document unless a CI result for that commit says so, and put the commit hash beside it.

Jobs in `.github/workflows/ci.yml`:

- `lint`: `cargo fmt --check`; clippy with `-D warnings` on the whole workspace and on `spine-protocol` without default features; clippy with `--features research` on `spine-web`, `spine-core`, `spine-agent` and `spine-gateway`; clippy on `spine-mesh`.
- `research-feature-tests`: `cargo test --features research` for `spine-gateway`, `spine-core`, `spine-agent` and `spine-web`.
- `research`: format, clippy and `cargo test --lib --tests` for the separate `research/` workspace, excluding `spine-browser`.
- `wire-vectors`: the Python reference checks and regeneration diffs for `docs/spec/00-wire.vectors.json`, `02-names.vectors.json` and `03-authority.vectors.json`.
- `audit` (`rustsec/audit-check`) and `deny` (`cargo deny check advisories licenses sources`, for both workspaces).
- `test`: build, `cargo test --workspace --lib --tests` and doc tests on Linux x86_64, Windows x86_64 and macOS aarch64, with `SPINE_E2E_REQUIRE_DAEMON=1` so the gateway end-to-end test cannot skip.
- `coverage` (`cargo llvm-cov`, uploaded to Codecov), `msrv` (`cargo check --workspace --locked` on Rust 1.89.0) and `docs` (`cargo doc --workspace --no-deps`).
- `build`: release builds of `spine-core`, `spine-cli` and `spine-gateway` for the three targets, packaged as artifacts.
- `bench`: runs benchmarks and uploads the output; benchmark history is not tracked (no `gh-pages` branch).
- `release` and `version-guard`: only on a GitHub release event.

Latest recorded result, from the verification log: at `b31b86d` (2026-12-07), Linux, root workspace, 68 suites, 2,169 passed, 0 failed, 3 ignored. macOS and Windows passed, as did `lint`, `docs`, `msrv`, `coverage`, `research`, `research-feature-tests`, `wire-vectors`, `audit` and `deny`. Commit `fcc434b` after it is documentation only and has no recorded result in the log. The `research/` workspace counts are not stated in the log's latest entries.

Known gaps in what CI shows: no job builds the Go, Python, JavaScript/WASM, browser extension or `fuzz/` code; `spine-browser` is excluded from CI; the QUIC feature of the daemon has no job; Unix 0600 key creation is not recorded as checked on a real Unix host (plan, Stage 1). A skipped test counts as a pass, so a suite that finishes implausibly fast deserves a look (this hid the gateway end-to-end test once, in `197d279`).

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
- `docs/spec/`: the specifications (`00-wire`, `00-wire-revision`, `01-session`, `02-names`, `03-authority`, `04-objects`, `05-interaction`), test vectors, and `workspace-inventory.md`. `docs/src/` is the mdBook; `docs/NATIVE_OPERATIONS.md` and `docs/AGENT_WEB_QUICKSTART.md` are the operator and quickstart documents.
- `fuzz/`: fuzz targets. `formal/`: Tamarin, TLA+ and other models; written, not executed as proofs (the plan says no execution record exists for the deployed handshake).
- `scripts/`: `verify.sh`, `release_gate.py`, `publish.sh`, `scan_secrets.py`, the vector generators `wire_v1.py`, `names_v1.py`, `authority_v1.py`, and candidate packaging and smoke scripts.

## State of the seven layers

The native client wire is spine-wire v1 with 21 commands. Authority is enforced only in `[authority] mode = "required"`; the default is `off`.

1. Session. Specified in `docs/spec/01-session.md`. The mesh runs over the `spine-session` handshake. The native client wire does not; its confidentiality is TLS, off by default, and a non-loopback bind is refused unless mutual TLS or `server.allow_unauthenticated_remote` is set. A client can prove an Ed25519 key with `IDENTIFY`, and `HELLO_ACK` carries a connection binding. Not built (Stage 8): a Noise-style replacement for the handshake, connect-to-a-key dialling, sessions over QUIC with SPINE authentication, wired flow control and resumption, a Tamarin model of the deployed handshake. The daemon uses only the TCP mesh transport.
2. Names. Signed records verify against the name itself. Lookups use a quorum and prefer the highest sequence; records have a 7-day maximum lifetime and revocation by tombstone. Key succession (signed log, rotate, retire, equivocation proofs) is wired through storage, the mesh, the CLI (`spine name rotate`, `retire`, `verify`) and the daemon, and a resolve answer carries the log and name outcomes. CI tests cover a rotated name through a running daemon and a second node. Open: replica records are memory-only, an evicted tombstone allows resurrection, a node that is behind holds a shorter log than exists, and no recorded run covers the whole multi-node sequence including replica failure.
3. Authority. `spine-authority` plus the node gate in `spine-core`. Modes: `off` (default), `audit` (log and count the verdict) and `required`. Under `required` a plain request is refused `authority_required`, an `AUTH_REQUEST` runs only the command the gate authorised, and the node refuses to start in a `research` build, with `tasks_enabled`, without a node key, a records path or a readable revocation source. A durable ledger holds nonces and limits; revocations are read from local files; there is no network revocation feed. The CLI issues, delegates, inspects and revokes (`spine authority`). The gateway may hold credentials of its own, opt-in through three environment variables (decision P67); this was run end to end against a node in `required` in CI at `197d279`. The mesh name protocol and the metrics listener are not mediated. Receipts exist and are not distributed. Library vectors: `docs/spec/03-authority.vectors.json` (checked by a Python reference written by the same agent that wrote the Rust).
4. Objects. Resources are content-addressed with a signed content hash that covers the content type; the store is quota-limited per publisher and an owner can delete over the wire. The SDK labels content it returns (`Provenance`, `Labelled`: signed record, unsigned third party, or derived, with size and a token estimate) and can fetch at a byte or token budget; the label is computed by the client and is not on the wire. Not built (Stage 9): schema-typed objects, labels carried between nodes, source-tagged spans, streaming past the 8 MiB representation limit. No vectors for chunk hashes.
5. Interaction. The gate classifies each command by action, effect class and resource. Not built: declared cost and idempotency for every operation, idempotency keys, dry-run, resume after disconnect, authority-gated model tool calls. Tasks (`namespace.tasks_enabled`) are off by default and read-only.
6. Discovery. Kademlia-style lookup over the mesh with a capability index and bootstrap from seeds. Peers learned by referral are unverified until they answer with their proven key and are not passed on before that. Nodes order providers by name only; ranking is the caller's (`TrustPolicy`, `find_providers_ranked`). A node can require a proof of work for capability records (`namespace.capability_admission_bits`, off by default). The design study is `docs/design/discovery-study.md`. Not built (Stage 10): provider attestations, vouching or stake, agreement on an admission difficulty, a log that can prove a name absent.
7. Execution. `execute_binary` runs HLB in `spine-wasm` confined and metered: fuel, host budgets, a memory limit, an instruction cap of 65,536, a 2 s deadline (host calls and wasmtime epoch interruption at function entries and loop headers), four concurrent permits. One host call is not interruptible and compile time is outside the deadline. Not done: connecting `spine-wasm` to tasks, deterministic replay for audit.

Operability (Stage 11) is partly done: `/metrics` and `/ready` exist with the families listed in the log; sustained-load tests and an operator runbook are not.

## The HLS language and the executor

HLS compiles with `spine-compiler` and runs in `spine-wasm`. The language reference is [`docs/src/sdk/hls.md`](docs/src/sdk/hls.md), and it is current. In short: programs have no `;` and are refused if text remains after the last statement that parses; `state` and top-level `let` are global, while parameters, `let` and `for` variables inside a function are local to one call; values include lists, objects, access (`a.b`, `a[i]`), `+` and `++`, `else if` and the conditional `COND ? A : B`; `for` unrolls over a list literal; a top-level `return EXPR` is the program result (`WasmExecutionResult.value`, returned as `value` in the daemon's `execute_binary` reply); `render` runs after the top level; an element may name a handler with `on EVENT HANDLER`, and `WasmRuntime::execute_event(binary, handler, payload)` runs the top level, the handler, then `render`. Nothing persists between runs. There is no daemon command or gateway route for event dispatch, so a remote client cannot dispatch an event. Limits and known quirks are listed in the log entries from `0954f98` to `b31b86d`.

## Security caveats a newcomer must not miss

- The mesh handshake is custom and has had no independent cryptographic review: [`HANDSHAKE-REVIEW.md`](HANDSHAKE-REVIEW.md), [`docs/CRYPTO_REVIEW_PACKET.md`](docs/CRYPTO_REVIEW_PACKET.md). It has no key confirmation, no identity hiding, no rekeying, and its initiator signature does not cover the responder.
- `HELLO_ACK` is unsigned and there is no channel binding between a grant and the transport, so `authority`, `extensions`, `max_frame`, `time` and `binding` can be altered in transit until the first receipt (log, `8fd0335`; `THREAT_MODEL.md`).
- Authority `required` mode exists but should not be relied on until the handshake work and outside review are done. Invocation `cost` and `bytes` are declared by the invoker, verification of the ledger runs under one lock, and a holder can starve its own subtree of nonces.
- With the default `off`, any client that can reach the native port has operator-level access to all 21 commands, including `navigate`, `execute_binary` and `mesh_call`.
- A `research` build binds a cluster listener with no authentication, loopback only by default; a non-loopback `server.host` in that build is refused unless `server.allow_unauthenticated_remote = true`. A `research` build cannot run `required`.
- Publisher keys are free to mint, so quotas bound a key, not a party. The capability proof of work is off by default and, when on, prices a key per day on that node only. First contact with an unconfigured seed is trust on first use.
- Whatever else `THREAT_MODEL.md` lists as open: its "largest residual risks" section, the stage 6 review remainders, and "Not covered". [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md) is the project's own internal review, not an independent audit. No FIPS, CMMC or similar claim is made anywhere.
- Dependency advisories move under the branch: the log records `audit` and `deny` failing at `8d55895` on advisories published that day, fixed by a dependency bump.

## Open decisions that belong to the owner

- Revoke the crates.io publish token. A publish-scoped token was pasted into a session transcript during the 2026-08-24 release run and has no recorded revocation. Only the account holder can revoke it at the registry's token settings page; record the confirmation without copying the value. No token value is stored in this repository's documents.
- Commission the independent handshake review (`HANDSHAKE-REVIEW.md`, the review packet), and decide whether to replace the handshake (Stage 8).
- Licences: the specification and vectors are undecided and block publishing them.
- Release scope (which of Python, JavaScript/WASM, Go, C, GUI, browser extension, embedded, GPU, Kubernetes, RDMA and io_uring are supported, experimental or deferred), the release version (not 2.0.2; at least 2.1.0, 3.0.0 if existing peers break), and whether to publish to crates.io. Also what happens to the 29 crates already there at 2.0.1.
- The default authority mode (`off` today) and when `required` may be called supported.
- The scope of the organisation's "CNSA first" rule: whether it covers SPINE's signed messages and names or only TLS. Algorithm identifiers and length-prefixed keys in the signed layouts wait on this.
- Signed `HELLO_ACK`: a change to the handshake, awaiting outside review.
- Remote event dispatch: a daemon command, gateway route or wire change, which is a protocol addition.
- Removal of the registered agent worktrees (deletion needs the owner's explicit word).
- Also listed in the plan: `spine-human` (edge feature or removed), real GPU/RDMA hardware evidence, and whether benchmark history may be served from a public `gh-pages` branch.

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
