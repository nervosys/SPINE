# Security Policy

> **Status, 2026-12-18 (`3.0.0` release candidate).** With the default `[authority] mode = "off"`, any client that can connect to the native port has operator-level access to all 21 commands. With `mode = "audit"` the authority gate runs for an `AUTH_REQUEST` and enforces nothing. With `mode = "required"` a command runs only with a grant chain and invocation the gate accepts, enforcing server-measured `cost`/`bytes` floors, `TaskAuth` with `root_principal` ownership, Layer 2 `RevocationFeedBundle` sync with per-effect staleness bounds, durable `ReceiptStore`, opt-in gateway credentials (`SPINE_GATEWAY_AUTH_*`), and RFC 5705 `EXPORTER-spine-wire-v1` TLS/QUIC channel binding on `IDENTIFY`. By owner decision (2026-12-18), default `[authority] mode = "off"` and unsigned `HELLO_ACK` remain in place until independent external cryptographic review of the Rust `spine-mesh-noise-v2\0` implementation completes (its symbolic model is machine-checked by Tamarin Prover 1.12.0 with 8/8 verified lemmas in CI `formal-tamarin`). See [`THREAT_MODEL.md`](THREAT_MODEL.md), [`HANDSHAKE-REVIEW.md`](HANDSHAKE-REVIEW.md), [`docs/CRYPTO_REVIEW_PACKET.md`](docs/CRYPTO_REVIEW_PACKET.md), and [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md).

## Local implementation verification

The 2026-10-02 continuation patches Rustls and Wasmtime advisories, refuses missing certificates when native TCP TLS is enabled, redacts model-routing tokens and native request payloads, bounds resource transfer, and reports replica sends separately from acknowledged durability. Native and WASM HTTP navigation now share DNS-pinned public-address checks, exact internal-origin exceptions, redirect refusal, and response/concurrency/deadline limits; see [native operations](docs/NATIVE_OPERATIONS.md). See [the evidence report](docs/COMPLETION_STATUS.md). These checks do not establish an independent review of the custom handshake, multi-tenant isolation, cryptographic module certification, or verified hardware erasure. The quickstart uses trusted local clients; public multi-user deployment remains gated on authorization and policy across the remaining bridge/mesh paths.

The development task service additionally requires encrypted TCP, pins the recipient's key in the handshake before sending task data, checks pooled connection identity, and matches the signed caller key to the authenticated connection. Workers authorize explicit coordinator keys before accessing owner-scoped tasks or immutable knowledge. Unpinned bootstrap and other application transport modes are refused. Native clients of a coordinator share its identity; these controls do not provide multi-user origin tenancy. Application requests are never transparently replayed after an uncertain write. Read-only task recovery and duplicate semantics are documented in [native operations](docs/NATIVE_OPERATIONS.md).

## Supported Versions

| Version | Status        | Receives security fixes |
|---------|---------------|-------------------------|
| 3.0.x   | Release candidate (`completion/agent-web`) | Yes (active branch; GitHub Release archives first) |
| 2.0.x   | Historical    | Critical security fixes only (`2.0.1` crates.io / `v2.0.2` GitHub tag) |
| < 2.0   | EOL           | No (please upgrade)     |

2.0.0 carries fixes for four cryptographic defects found during an internal
audit — see [`SECURITY_AUDIT.md`](SECURITY_AUDIT.md). Three of them (ephemeral
key generation, AES-GCM nonce reuse, and record-store admission) affect anyone
running a 1.x mesh. **Upgrading is a wire-breaking change:** 2.0.0 peers cannot
speak to 1.x peers over the Chameleon layer, so a deployment upgrades together
or not at all. (Historical: the Chameleon layer is no longer on the native wire; as of
2026-11-21 the native wire is spine-wire v1 and has no such layer.)

The native origin TLS configuration now applies to TCP and WSS, including explicitly required client certificates and revocation lists. Transport admission, complete-message deadlines, bounded decompression, and cancelled mesh-write retirement reduce resource growth; they do not establish a process-wide memory budget. The legacy cluster and diagnostics remain trusted-network interfaces. Native origin clients have operator access; neither mTLS nor the HTTP gateway token defines per-user roles. See [the connection policy](docs/NATIVE_OPERATIONS.md#connection-and-tls-policy) for concrete limits and unsupported modes.

Mesh authentication (updated 2026-12-18): `AgentId` is derived from the public key (`SHA-256("spine-agent-id-v1\0" || pk)[..16]`), and every handler that learns or uses an `(id, key)` pair refuses non-derived pairs. The sender of a mesh envelope (`spine-mesh-envelope-v3\0` over deterministic CBOR with CBOR `bstr` for `[u8; 32]` fields) is verified against a recorded key and the connection's authenticated session key. Every authenticated dial expects the pinned key (`PinBook` / `[namespace.seed_keys]`, failing closed with `PinMismatch`); only a bare unconfigured seed uses first-contact TOFU once per process. Over QUIC, `QuicNameTransport` binds the `spine-mesh-noise-v2\0` handshake prologue to TLS 1.3 via RFC 5705 exporter `EXPORTER-spine-mesh-v2`, keeps the authenticated key across all streams, supports CA-free `connect_to_key`, and evicts pooled connections on `set_identity` (as does `WsNameTransport` for encrypted key-pinned `Application` RPC). The full table is in [the `spine-mesh` README](src/spine-mesh/README.md#trust-model).

## Reporting a Vulnerability

If you believe you've found a security vulnerability in SPINE, please **do
not open a public GitHub issue**. Instead, report it privately via one of
the following channels:

1. **GitHub Security Advisories** (preferred):
   <https://github.com/nervosys/SPINE/security/advisories/new>
2. **Email**: `opensource@nervosys.ai` with the subject prefix
   `[SPINE-SECURITY]`.

When reporting, include:

- A short description of the issue and its impact.
- Steps to reproduce (a minimal Rust snippet or HTTP request is ideal).
- The version(s) of SPINE affected (`git rev-parse HEAD` or a tag).
- Your assessment of severity (low / medium / high / critical).
- Whether you'd like public credit in the advisory.

We aim to acknowledge the report within **72 hours** and to ship a fix
or mitigation within **30 days** for high/critical issues. For dual-use
findings (e.g. a side channel in the Chameleon protocol or a fingerprint
issue in the RDMA scaffold) we will coordinate disclosure with you.

## Threat Model

SPINE is designed for **agent-to-agent** traffic that may carry private
content (prompts, embeddings, tool arguments, cached model state). The
shipped components target these properties:

| Asset                            | Property protected             | Mechanism                                  |
|----------------------------------|--------------------------------|--------------------------------------------|
| Message payloads on the wire     | Confidentiality                | Native wire: rustls 0.23 TLS 1.3, off by default; optional native QUIC (`--features quic`) presents configured server-auth TLS cert chains and refuses `mutual_tls`. Mesh: AES-256-GCM over `spine-mesh-noise-v2\0` hybrid X25519 + ML-KEM-768 handshake with `2^20`-frame HKDF rekeying, always. The native frame itself does no sealing |
| Long-lived agent identity        | Authenticity                   | Ed25519 in `spine-mesh` (`identity.rs`) and `spine-name` |
| Cross-tenant embeddings          | Isolation                      | Only in a gateway `research` build: stateless `TitansLatentCodec`. The default gateway answers `/v1/embeddings` with 503 |
| Certificate Transparency proofs  | Integrity                      | None. `spine-core/src/ct.rs` is compiled but unused (`#[allow(dead_code)]`); no connection is checked against it |
| Protocol fingerprint             | Resistance to passive analysis | None on the native wire. The Chameleon key (research, `research/spine-protocol-research`, unreviewed) is not a mitigation |
| Tool calls and their results     | Correlation                    | Frame request id (spine-wire v1) + W3C `traceparent` |

### What is **not** in scope

- **Confidentiality of metadata**: IP addresses, timing, and message sizes
  remain visible to network observers. Under `spine-mesh-noise-v2\0`, peer
  Ed25519 identities and signatures are encrypted against passive wire
  observers (not against active initiators); SPINE is not a traffic-analysis-
  resistant or anonymous overlay.
- **GPU memory side channels**: `spine-gpu` shaders use the standard
  wgpu/Vulkan/DX12 path; we assume the GPU and its driver are trusted.
- **Hardware backends with HardwareUnavailable stubs**
  (`IbVerbsRdma`, `GpuDirectRdma`): the typed surface exists but no
  signed-release binary speaks to real InfiniBand hardware. If you wire
  these to production NICs you are responsible for the resulting
  privilege boundary.
- **Third-party LLM providers** plugged behind the gateway's
  `/v1/chat/completions` or `/v1/embeddings` endpoint: their privacy
  policy applies once a request leaves SPINE.

## Cryptographic Choices

- **TLS**: rustls 0.23 with the ring backend; `rustls-webpki` 0.103.17.
- **Mesh key exchange**: hybrid ephemeral X25519 (`curve25519-dalek` 5,
  rejecting small-order zero outputs) + ephemeral ML-KEM-768 (`ml-kem` 0.2
  with `zeroize` enabled) in `spine-session` (`spine-mesh-noise-v2\0`).
- **AEAD**: AES-256-GCM via `aes-gcm = "0.10"`. Mesh frames use directional
  keys with strict sequential 96-bit counter nonces (`0^32 || u64_be(counter)`)
  and `2^20`-frame HKDF ratcheting; encrypted storage backups
  (`spine-storage-backup-v1\0`) use fresh 96-bit `OsRng` nonces.
- **Signing**: Ed25519 via `ed25519-dalek = "3"` with `verify_strict` and
  RFC 8032 §5.1.3 canonical `y < 2^255 - 19` checks.
- **Hashing**: SHA-256 via `sha2 = "0.10"`.
- **Post-quantum research code**: RLWE lattice primitives in
  `research/spine-crypto` are experimental, not compiled into default `3.0.0`
  builds, and make no security claims.

## Known Hardening Boundaries

- **Audit warnings (unmaintained transitive crates)**: as of 2026-12-18
  (`0a38144`, `wasmtime 36.0.25`), `cargo audit` reports **0 vulnerabilities**,
  `0` yanked, `0` unsound, and 3 documented lockfile unmaintained warnings
  (`bincode 1.3.3`, `chrono 0.4.45`, and transitive `fxhash 0.2.1`); see
  [`docs/DEPENDENCY_EXCEPTIONS.md`](docs/DEPENDENCY_EXCEPTIONS.md).
- **Certificate Transparency**: `CtPolicy` exists in `spine-core/src/ct.rs`
  and nothing calls it; no connection is checked against CT logs.
- **Stateful Titans codec**: `spine_protocol_research::TitansLatentCodec::stateful(...)` is
  context-aware by design — it leaks request history into subsequent
  encodings. Use only for a single-tenant session you control end to
  end. Never register in a shared `CodecRegistry`.
- **Echo `/v1/chat/completions`**: the gateway does not select the echo
  handler by default; without `SPINE_MODEL_URL` or `IRONGATE_URL` it
  answers that no model is configured, and echo needs
  `SPINE_GATEWAY_DEMO=1` (`spine-gateway/src/model.rs`).

## Gateway authentication (an explicit choice is required)

The `spine-gateway` binary will **refuse to start** unless the
deployer makes an explicit authentication choice via env vars:

| Variable                          | Effect                                                          |
|-----------------------------------|-----------------------------------------------------------------|
| `SPINE_GATEWAY_BEARER_TOKEN=<secret>` | Auth ON — every route (except `/health`, `/ready`, `/swagger-ui`, `/api-docs`) requires `Authorization: Bearer <secret>`. Constant-time compare via `subtle`. |
| `SPINE_GATEWAY_ALLOW_UNAUTH=1`    | Auth OFF — explicit opt-out. Use only for local dev or behind an authenticating proxy. Startup logs a `WARN`. |
| neither set                       | Gateway exits with code 2 and prints both options to stderr.    |
| both set                          | Same — ambiguous intent is rejected.                            |

This closes the v1.2.1 residual where bearer auth was opt-in by
default. It is one shared secret with no per-user roles, and the gateway
reaches the daemon as a single client; it does not create tenancy.

## FIPS 140-3 build

The `spine-gateway` crate exposes an opt-in `fips` cargo feature for
federal deployments. Enabling it:

```bash
cargo build -p spine-gateway --release --features fips
```

1. Pulls in `aws-lc-rs` as the rustls `CryptoProvider`.
2. At startup, installs `aws-lc-rs` as the process-wide rustls
   default of the gateway process (`install_fips_provider`,
   `spine-gateway/src/main.rs`). The daemon (`spine-core`) has no such
   feature and selects the Ring provider explicitly.

For an end-to-end FIPS-validated module (required by CMMC L2 / IRAP /
FedRAMP), the deployer must **also** rebuild `aws-lc-rs` itself in
FIPS mode (`AWS_LC_FIPS=1` plus the upstream toolchain instructions).
The cargo feature alone wires SPINE's integration point; AWS-LC's
validated module is a deployer-toolchain decision.

## Cryptographic key memory hygiene

Corrected 2026-11-23. Handshake state and ephemeral secrets in
`spine-session` derive `Zeroize` and `ZeroizeOnDrop`, and
`ed25519_dalek::SigningKey` zeroizes on drop (`spine-mesh/src/identity.rs`).
The daemon's node key is stored in a plain file, created with mode 0600 on
Unix (on Windows it takes the access list of its directory); an existing file
open to other users draws a start-up warning. It is held as an
`ed25519_dalek::SigningKey`, which wipes itself on drop. The hex text read from
the file, the decoded and the freshly generated seed array, the hex text
written to a new file and the `to_bytes()` copy made for
`SigningIdentity::from_seed` are held in `zeroize::Zeroizing` and wiped on
drop. This is best effort: copies made by the operating system (page cache,
swap, core dumps), the allocator (a string buffer that grew) or the compiler
(registers, stack slots), and the seed copy `spine-mesh` makes inside its own
identity type, are out of reach, and the key file is plain text on disk.
The earlier list of `spine_crypto` and `spine_agentic` structs that
zeroize on drop concerns research crates that the daemon does not use,
and is not repeated. Zeroization does not protect against a reader of the
state directory.

## Coordinated Disclosure

We will credit reporters in the security advisory by name or pseudonym
(your choice). Embargo windows are negotiated; the default is **public
disclosure 30 days after a fix ships**, sooner if mutual agreement.
