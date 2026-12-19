# SPINE cryptographic review packet (`spine-mesh-noise-v2\0`)

Updated 2026-12-18 against the `3.0.0` release candidate on branch
`completion/agent-web` (`babffca`, verified across 17/17 CI jobs including
`formal-tamarin`).

This document prepares an independent external cryptographic review of the
deployed `3.0.0` stack. It is not an audit certificate. Every candidate archive
carries `provenance.json` (source commit, toolchain, dirty state, checksums);
match that commit to the reviewed source checkout before recording findings.
Implementation evidence is in [the completion status](COMPLETION_STATUS.md) and
the verification log of [COMPLETION_PLAN.md](../COMPLETION_PLAN.md).

## 1. Deployed cryptographic paths in scope

### Mesh session channel (`spine-session` + `spine-mesh`)

- **Protocol (`spine-mesh-noise-v2\0`):** 3-message hybrid ephemeral X25519 +
  ephemeral ML-KEM-768 (FIPS 203, `ml-kem 0.2` with `zeroize`) handshake in
  [handshake.rs](../src/spine-session/src/handshake.rs) (the fullest
  description is [HANDSHAKE-REVIEW.md](../HANDSHAKE-REVIEW.md) section 3;
  [01-session.md](spec/01-session.md) is a v1 as-built description plus a short
  v2 section, and a normative v2 specification is not written). Legacy
  `spine-mesh-hs-v1` peers are rejected with `WrongProtocol`.
  **Naming (note of 2026-12-18):** this is not the Noise XX pattern. There is no
  static Diffie-Hellman key and no `s`, `es` or `se` token. Authentication is an
  Ed25519 signature over the transcript hash, carried inside an AEAD payload,
  over a hybrid ephemeral exchange and a Noise-like symmetric state: a SIGMA-I
  style signed exchange. Published analyses of Noise XX do not transfer to it.
- **Properties implemented:** peer identity hiding (both `id_R` and `id_I` plus
  signatures encrypted under the hybrid ephemeral secret; a design claim, not
  proved by the Tamarin model), RFC 8032 §5.1.3
  canonical Ed25519 public-key checks and `verify_strict`, constant-time
  small-order X25519 rejection (`WeakKey`), Msg 3 32-byte HKDF key confirmation
  tag from the initiator (the responder's confirmation to the initiator is
  implicit, through the encrypted responder payload), directional AES-256-GCM
  record layer with `u64` counter AAD and
  overflow refusal (`CounterExhausted`), deterministic one-way HKDF key
  ratcheting every `2^20` frames (`rekey_tx`/`rekey_rx`), and session key
  exporter (`export_keying_material`).
- **Symbolic formal proof:** [SpineKeyExchange.spthy](../formal/tamarin/SpineKeyExchange.spthy)
  is machine-checked by **Tamarin Prover 1.12.0 + Maude 3.4** (`0` warnings,
  `8/8` lemmas verified for the model), gated on every PR in CI job
  `formal-tamarin`. Note of 2026-12-18 on what the lemmas state: executability;
  initiator agreement on the responder (non-injective, over the transcript hash
  and channel, not the keys); responder injective agreement (over the channel,
  final hash and keys); session-key secrecy after later signing-key compromise
  (`session_key_pfs`), and under X25519 or ML-KEM compromise (the two hybrid
  lemmas), each with the reveal exclusions in `formal/tamarin/README.md`; and a
  ratchet helper plus `ratchet_key_secrecy`, which states that knowing an active
  key of a pair implies knowing an initial session key of that pair. It does not
  state ratchet forward secrecy. **Not proven:** identity hiding, exporter
  secrecy, key independence (no session-key reveal rule), and the QUIC
  composition. The CI job checks that the 8 lemmas verify for the model; the
  model differs from the code in the ways tabulated in
  `formal/tamarin/README.md` and `HANDSHAKE-REVIEW.md` section 4, and nothing
  machine-checks the link between them.
- **Vectors:** [01-session.vectors.json](spec/01-session.vectors.json) is a
  regression pin written and checked by the same test
  (`deterministic_handshake_matches_pinned_vector`). It holds digests, not
  message bytes, has no negative cases, and has no independent checker under
  `scripts/`, unlike the wire, names, authority and objects vectors.
- **Transport integration:** [mesh_tcp.rs](../src/spine-mesh/src/mesh_tcp.rs),
  [mesh_ws.rs](../src/spine-mesh/src/mesh_ws.rs),
  [mesh_quic.rs](../src/spine-mesh/src/mesh_quic.rs), and
  [namespace.rs](../src/spine-core/src/namespace.rs).
  - Every authenticated DHT dial pins the expected key via `PinBook`
    (`pin_if_absent`, first claim stands; `[namespace.seed_keys]` pins seeds
    from the first dial; only a bare unconfigured seed uses first-contact TOFU
    once per process). Key mismatches fail closed with
    `NameMeshError::PinMismatch`.
  - Over QUIC, `QuicNameTransport` binds the handshake prologue to the outer
    TLS 1.3 session via RFC 5705 exporter `EXPORTER-spine-mesh-v2` and supports
    CA-free connect-to-a-key (`connect_to_key`). Scope (note of 2026-12-18): on
    QUIC the handshake's session keys are dropped and traffic is protected by
    QUIC's TLS 1.3 alone, so the hybrid (X25519 + ML-KEM-768) and
    harvest-now-decrypt-later confidentiality claim applies to the TCP and
    WebSocket paths, not to QUIC. The mesh QUIC code selects the `ring` rustls
    provider; whether the locked rustls offers any post-quantum group is not
    established here. `KeyPinnedQuicVerifier` accepts any certificate, so peer
    authentication on that path rests on the exporter binding inside the
    handshake; that composition is not modelled and has no relay test. The
    daemon uses only the TCP mesh transport (`namespace.rs`). Over WebSocket,
    `WsNameTransport` enforces encrypted key-pinned `Application` RPC and
    evicts pooled connections on pin changes (`set_identity`).

### Signed mesh envelopes, name layer, and authority

- **Mesh envelopes (`spine-mesh-envelope-v3\0`):** deterministic CBOR
  (`spine-cbor`) over `[id, from, to, timestamp_secs, timestamp_nanos, payload]`
  in [mesh.rs](../src/spine-mesh/src/mesh.rs) (`MeshNode::signature_data`),
  with all fixed `[u8; 32]` payload fields (`NameHello::public_key`,
  `NameHelloAck::public_key`, `ApplicationMessage::{public_key, recipient_key}`,
  `NameRecord::content_hash`) encoded as 32-byte CBOR `bstr` items. Replay
  guard bounds `Application` RPCs to a 120 s window and 4,096 live entries.
- **Native client wire (`spine-wire v1`):** deterministic CBOR frames over
  Rustls TLS 1.3 ([tls.rs](../src/spine-core/src/tls.rs), explicit Ring
  provider, optional mTLS + CRL; optional QUIC listener loads server-auth TLS
  certificate chains via `QuicEndpointBuilder::build_server_with_cert_chain` and
  refuses QUIC under `mutual_tls`). Native `IDENTIFY` carries RFC 5705 TLS
  channel binding (`EXPORTER-spine-wire-v1`). `HELLO_ACK` remains unsigned and
  `[authority] mode = "off"` remains the default until external cryptographic
  review completes.
- **Layer 3 authority & encrypted backups:** [spine-authority](../src/spine-authority)
  (grants, delegation attenuation, 11-step verifier, revocations, receipts,
  checked by `scripts/authority_v1.py`), node enforcement in
  [authority.rs](../src/spine-core/src/authority.rs), and AES-256-GCM storage
  backups (`spine-storage-backup-v1\0`) in [backup.rs](../src/spine-core/src/backup.rs).

### Out of scope (not deployed in default `3.0.0`)

`research/spine-protocol-research` (Chameleon, latent codecs) and
`research/spine-crypto` (RLWE lattice, X3DH) are compiled out of default builds
and make no security claims for `3.0.0`.

## 2. Trust and lifecycle boundaries

- Bootstrap seed addresses supply reachability, not operator trust anchors,
  unless pinned in `[namespace.seed_keys]`. Self-signed peer identity does not
  establish publisher reputation, honest routing, or Sybil resistance (optional
  Argon2id PoW `namespace.capability_admission_bits` is off by default).
- Key rotation for `did:` names is supported via pre-rotation succession logs
  (`spine-name/src/succession.rs`, `logbook.rs`, persisted across restarts with
  equivocation fail-closed detection); rotating the node's own transport key
  still requires updating peer pins.
- [NATIVE_OPERATIONS.md](NATIVE_OPERATIONS.md) documents socket, frame, queue,
  and codec bounds; [UNSAFE_AUDIT.md](UNSAFE_AUDIT.md) documents the workspace
  `unsafe`/FFI audit and dynamic Miri verification.

## 3. Independent review checklist

- [ ] Audit `spine-mesh-noise-v2\0` hybrid X25519 + ML-KEM-768 key schedule,
  transcript hashing (`MixHash`/`MixKey`), domain separation, identity hiding,
  and classical Ed25519 authentication boundaries against
  [HANDSHAKE-REVIEW.md](../HANDSHAKE-REVIEW.md) and
  [handshake.rs](../src/spine-session/src/handshake.rs).
- [ ] Cross-check the Rust implementation against the machine-checked Tamarin
  Prover 1.12.0 model ([SpineKeyExchange.spthy](../formal/tamarin/SpineKeyExchange.spthy))
  for model-to-code fidelity gaps.
- [ ] Assess responder Msg 1 pre-authentication work (X25519 + ML-KEM +
  Ed25519), error-oracle distinction in Msg 3, `MAX_CHANNEL_CONTEXT_BYTES`
  enforcement, counter exhaustion, and `2^20`-frame HKDF ratcheting.
- [ ] Assess randomness (`OsRng` in `spine-session`, `spine-mesh`, and
  `spine-core/src/backup.rs`), `subtle::ConstantTimeEq` checks,
  `ZeroizeOnDrop`/`Zeroizing` coverage (`Initiator`, `ResponderPending`,
  `Session`, `DecapsulationKey`, `SigningKey`, `Ed25519Keypair`, `mlkem_ss`,
  `init_plain`, backup plaintext), key file permissions (`0600` on Unix), and
  single-key domain reuse across records, envelopes, and handshake transcripts.
- [ ] Assess RFC 5705 channel binding (`EXPORTER-spine-mesh-v2` on QUIC mesh,
  `EXPORTER-spine-wire-v1` on native `IDENTIFY`; the QUIC composition is
  unmodelled and untested with a relay), `PinBook` TOFU bounds, pooled
  pin eviction, and downgrade/version-mismatch handling (`WrongProtocol`).
- [ ] Assess readiness to flip default `[authority] mode` from `"off"` to
  `"required"` and whether to sign `HELLO_ACK` (including transcript binding
  and client trust-anchor ergonomics).
- [ ] Record reviewer, exact reviewed commit digest, methodology, findings,
  regression tests added, residual risk, and permitted deployment scope.

Automated tests (`2,332` Linux/macOS, `2,331` Windows), conformance vector
suites (`wire_v1.py`, `names_v1.py`, `authority_v1.py`, `objects_v1.py`),
dynamic Miri checks, and symbolic Tamarin verification provide engineering
evidence and do not replace independent external cryptographic review.
