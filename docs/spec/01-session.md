# SPINE layer 1: Session

Channel security, framing and streams, as built.

Status (corrected 2026-12-18): **a description of the v1 handshake (`spine-mesh-hs-v1`) as built, plus a short section 12 that records provisional decisions about `spine-mesh-noise-v2\0`. This file is not a normative specification of v2: section 12 gives no wire format and no key schedule. The fullest description of v2 is `HANDSHAKE-REVIEW.md` section 3. A normative v2 specification is not written.** Sections 2–11 describe `spine-mesh-hs-v1`; several statements in them are no longer true of the deployed v2 code, and dated notes mark the ones that were checked. The v2 construction is provisional pending the independent cryptographic review tracked in `HANDSHAKE-REVIEW.md`.

Source paths are relative to the repository root. `path:line` citations in sections 1–10 refer to the baseline checkout; Section 12 records decisions about the Stage 8 construction; it does not specify it (see the status line).

## 1. Scope and terminology

Layer 1 in `docs/FIRST_PRINCIPLES.md` is "Session": connect to a key, multiplexed streams, credit-based backpressure, cancel with reason, resumption and migration, and channel security from a published construction. This document describes four separate things that the repository places under that heading, because they are not one design:

| Name used here | What it is | Where |
| --- | --- | --- |
| **Mesh channel** | The encrypted, key-authenticated TCP channel that carries DHT name-resolution traffic and application RPC between mesh nodes. Uses the custom `spine-mesh-hs-v1` handshake. This is the only SPINE-specific channel security that is wired into a production binary. | `src/spine-session/src/handshake.rs`, `src/spine-mesh/src/mesh_tcp.rs`, wired by `src/spine-core/src/namespace.rs:56-83` |
| **Mesh alternates** | The same handshake over WebSocket and QUIC, used only by tests and library users. | `src/spine-mesh/src/mesh_ws.rs`, `mesh_quic.rs` |
| **Native wire** | The client-facing protocol served by `spine-core` on TCP, WebSocket and optional QUIC: a length-prefixed frame carrying a CBOR message body. Security is rustls TLS or nothing. | `src/spine-protocol/src/lib.rs`, `wire.rs`; served by `src/spine-core/src/main.rs:2152-2415` |
| **Transport crate and stream crate** | `Frame` with a 12-byte header, `FrameCodec`, congestion and pooling in `spine-transport`; a stream multiplexer, flow controller and priority queues in `spine-stream`. | `src/spine-transport/`, `src/spine-stream/` |

Terms:

- **Initiator (I)**, **Responder (R)**: the dialing and accepting side of the mesh handshake.
- **Identity**: a 32-byte Ed25519 public key. The same key is the node's DHT keyspace position and the authority of the name records it signs (`HANDSHAKE-REVIEW.md:30-34`).
- **Pin**: an expected 32-byte responder identity supplied to the dialer before the handshake.
- **Envelope**: `MeshEnvelope`, a JSON object carrying a payload and an Ed25519 signature by the originator (`src/spine-mesh/src/mesh.rs`, `MeshEnvelope`). Envelopes are the plaintext that the mesh channel protects.
- **Record**: one AEAD-sealed unit on the mesh channel (section 2.9).
- **Frame**: used in two senses. "Mesh frame" is the u32-length-prefixed unit in `mesh_tcp.rs`. "Native frame" is the unit in `spine-protocol`. "Transport `Frame`" is the 12-byte-header struct in `spine-transport`. Section 4 keeps them apart.
- **`‖`**: byte concatenation.

## 2. The mesh handshake as deployed

### 2.1 Where it runs

`spine-core` joins the namespace in `join_with_application` (`src/spine-core/src/namespace.rs:46-83`). It reads or creates a 32-byte seed from `cfg.key_path`, derives one Ed25519 `SigningKey` from it, and builds `TcpNameTransport` with `Security::Encrypted` using that key (`namespace.rs:59-64`). The same key is passed to the listener (`namespace.rs:75-83`). Every mesh connection, dialed or accepted, therefore performs the handshake below, over TCP. Plaintext mode exists (`Security::Plaintext`, `mesh_tcp.rs`, `Security::Plaintext`) but `namespace.rs` does not select it.

`mesh_ws.rs` and `mesh_quic.rs` are not constructed by any non-test code outside their own files (searched `src/` for `WsNameTransport::`, `QuicNameTransport::`; no caller). Section 3 and 6 describe them.

### 2.2 Keys

| Key | Type | Lifetime | Generation | Role |
| --- | --- | --- | --- | --- |
| Identity key `sk`, `id = pk` | Ed25519 | Long-term; file-backed seed | Seed read or created by `load_or_create_key` (`namespace.rs`, see lines near 287-326) | In the mesh handshake it signs handshake messages only and is never used for key agreement. The node key is also the root of authority of its node (`docs/spec/03-authority.md`): it signs the root grants and the receipts the node issues. |
| Initiator KEM key pair `(ek, dk)` | ML-KEM-768 | One connection | `MlKem768::generate(rng)` with `OsRng` by default (`handshake.rs`, `Initiator::start`, `Initiator::start_with_rng`) | `ek` (1184 bytes) is sent in clear. `dk` is held as bytes in `Initiator` and zeroed on drop (`handshake.rs`, `Initiator`). |
| Encapsulation result `(ct, ss)` | ML-KEM-768 ciphertext 1088 bytes, shared secret 32 bytes | One connection | `ek.encapsulate(rng)` with `OsRng` (`handshake.rs`, `Responder::accept`, `Responder::accept_with_rng`) | `ss` is the only input keying material. |
| Direction keys `k_i2r`, `k_r2i` | 32 bytes each | One connection | HKDF-Expand (`handshake.rs`, `Session::derive`) | AES-256-GCM keys. Held in `Session`, zeroed on drop (`handshake.rs`, `Session`). |

There is no static key-agreement key. There is no pre-shared key. There is no resumption ticket.

The RNG seam `start_with_rng` / `accept_with_rng` is bounded on `CryptoRng + RngCore` (`handshake.rs`, `Initiator::start_with_rng`, `Responder::accept_with_rng`). The production entry points `start` and `accept` call it with `OsRng`. An earlier defect, where the ephemeral key was seeded from a connection counter, is described in `HANDSHAKE-REVIEW.md:152-177`; the current code has no seeded path in `mesh_tcp.rs`.

### 2.3 Primitives and parameters

| Role | Primitive | Crate and version | Parameters |
| --- | --- | --- | --- |
| KEM | ML-KEM-768 (FIPS 203) | `ml-kem` 0.2.3 (`Cargo.lock`) | ek 1184 B, ct 1088 B, ss 32 B (`handshake.rs`, `EK_LEN`, `CT_LEN`) |
| Signature | Ed25519, `Verifier::verify` (as built at 2026-12-07: `verify_strict`, `check_signature`) | `ed25519-dalek` 2.2.0 | pk 32 B, sig 64 B (`handshake.rs`, `ED25519_PUB`, `ED25519_SIG`) |
| Hash | SHA-256 | `sha2` 0.10 | transcript and message hash (`handshake.rs`, `transcript_hash`) |
| KDF | HKDF-SHA-256 | `hkdf` 0.12 | salt = transcript hash, ikm = `ss`, two Expand calls of 32 B (`handshake.rs`, `Session::derive`) |
| AEAD | AES-256-GCM | `aes-gcm` 0.10.3 | 96-bit nonce, 128-bit tag, 8-byte AAD (`handshake.rs`, `Session::seal`, `Session::open`, `Session::nonce`) |
| Randomness | OS CSPRNG | `rand::rngs::OsRng` | (`handshake.rs`, `OsRng`) |

There is one suite. There is no suite identifier on the wire beyond the protocol label.

### 2.4 Framing around the handshake

The handshake messages are carried in the mesh frame format of `mesh_tcp.rs`, before any encryption:

```
mesh frame  = len (u32, big-endian) ‖ body[len]
              accepted range for handshake frames: 1 ..= 4096   (mesh_tcp.rs read_frame; MAX_HANDSHAKE_BYTES, handshake.rs MAX_HANDSHAKE_BYTES)
```

Inside the body, `handshake.rs` uses its own field encoding: each field is `u16 big-endian length ‖ bytes` (`handshake.rs`, `put_field`, `take_field`). The whole message is capped at 4096 bytes before parsing (`handshake.rs`, `Initiator::finish`, `Responder::accept_with_rng`). A length that overruns the buffer yields `Malformed`.

There are two length prefixes, one from `mesh_tcp.rs` (u32) and one per field from `handshake.rs` (u16). Both are significant for an implementer.

The handshake has a 10 s deadline by default, enforced around the whole exchange on both sides (`mesh_tcp.rs`, `ConnectionLimits::default`, `client_handshake`, `server_handshake`, `MeshListener::serve_with`).

### 2.5 Message flow

Constants (`handshake.rs`, `PROTOCOL_LABEL`, `LABEL_INITIATOR`, `LABEL_RESPONDER`, `INFO_I2R`, `INFO_R2I`):

```
PROTOCOL_LABEL  = "spine-mesh-hs-v1"
LABEL_INITIATOR = "spine-mesh-hs-v1/initiator"
LABEL_RESPONDER = "spine-mesh-hs-v1/responder"
INFO_I2R        = "spine-mesh-i2r"
INFO_R2I        = "spine-mesh-r2i"
```

Wire format of each message (field-framed as above):

```
msg1 (I -> R) = field(PROTOCOL_LABEL) ‖ field(ek: 1184) ‖ field(id_I: 32) ‖ field(sig_I: 64)
msg2 (R -> I) = field(PROTOCOL_LABEL) ‖ field(ct: 1088) ‖ field(id_R: 32) ‖ field(sig_R: 64)
```

Total sizes: msg1 = 4 × 2 + 16 + 1184 + 32 + 64 = 1304 bytes; msg2 = 4 × 2 + 16 + 1088 + 32 + 64 = 1208 bytes. Both are inside the 4096 cap.

| Step | Actor | Action | Cite |
| --- | --- | --- | --- |
| 1 | I | Generate `(dk, ek)` with ML-KEM-768 using `OsRng`. | `handshake.rs`, `Initiator::start_with_rng` |
| 2 | I | `sig_I = Ed25519.Sign(sk_I, LABEL_INITIATOR ‖ ek ‖ id_I)`. | `handshake.rs`, `Initiator::start_with_rng` |
| 3 | I | Build `msg1`; keep `dk` bytes, `msg1` bytes and a clone of the signing key in the `Initiator`. | `handshake.rs`, `Initiator::start_with_rng` |
| 4 | I | Send `msg1` as one mesh frame. | `mesh_tcp.rs`, `client_handshake_inner`, `write_frame` |
| 5 | R | Read one mesh frame, 1..=4096 bytes. | `mesh_tcp.rs`, `server_handshake_inner`, `read_frame` |
| 6 | R | Reject if length > 4096, label differs from `PROTOCOL_LABEL` (`WrongProtocol`), any field is the wrong size (`Malformed`). | `handshake.rs`, `Responder::accept_with_rng` |
| 7 | R | Parse `id_I` as an Ed25519 verifying key; verify `sig_I` over `LABEL_INITIATOR ‖ ek ‖ id_I`. No check of `id_I` against any list at this layer. | `handshake.rs`, `Responder::accept_with_rng` |
| 8 | R | `(ct, ss) = ML-KEM-768.Encapsulate(ek)` using `OsRng`. | `handshake.rs`, `Responder::accept_with_rng` |
| 9 | R | `sig_R = Ed25519.Sign(sk_R, LABEL_RESPONDER ‖ SHA-256(msg1) ‖ ct ‖ id_R)`. | `handshake.rs`, `Responder::accept_with_rng` |
| 10 | R | Build `msg2`; derive the session from `(ss, msg1, msg2)` with role Responder. | `handshake.rs`, `Responder::accept_with_rng` |
| 11 | R | Send `msg2` as one mesh frame. The listener then calls `attach_secure_bounded`. | `mesh_tcp.rs`, `server_handshake_inner`, `MeshListener::serve_with` |
| 12 | I | Read one mesh frame, 1..=4096 bytes. Reject on size, label, field sizes. | `handshake.rs`, `Initiator::finish`, `mesh_tcp.rs`, `client_handshake_inner` |
| 13 | I | If a pin was supplied, require `id_R == pin` before verifying the signature. | `handshake.rs`, `Initiator::finish` |
| 14 | I | Verify `sig_R` under `id_R` over `LABEL_RESPONDER ‖ SHA-256(msg1) ‖ ct ‖ id_R`. | `handshake.rs`, `Initiator::finish` |
| 15 | I | `ss = ML-KEM-768.Decapsulate(dk, ct)`. | `handshake.rs`, `Initiator::finish` |
| 16 | I | Derive the session from `(ss, msg1, msg2)` with role Initiator. | `handshake.rs`, `Initiator::finish` |
| 17 | I | Attach the session; the first sealed record may be sent immediately. | `mesh_tcp.rs`, `TcpNameTransport::connection`, `attach_secure_bounded` |

There is no third message. There is no explicit key-confirmation value. The first record that opens successfully in each direction is the only evidence that the peer derived the same keys.

> Note 2026-12-18: this is true of v1 only. In `spine-mesh-noise-v2\0` there is a third message, which carries the initiator's identity, signature and a 32-byte key-confirmation tag, encrypted. The initiator's confirmation is explicit. The responder's is implicit: the initiator can open the encrypted responder payload only with the hybrid secret. See section 12 and `HANDSHAKE-REVIEW.md` sections 3 and 4.

### 2.6 Key schedule

`Session::derive(ss, msg1, msg2, peer, role)` (`handshake.rs`, `Session::derive`):

```
transcript = SHA-256( msg1 ‖ msg2 )          // msg1, msg2 exactly as sent, including field length prefixes and labels
PRK        = HKDF-Extract( salt = transcript, ikm = ss )
k_i2r      = HKDF-Expand( PRK, info = "spine-mesh-i2r", L = 32 )
k_r2i      = HKDF-Expand( PRK, info = "spine-mesh-r2i", L = 32 )
Initiator: tx = k_i2r, rx = k_r2i
Responder: tx = k_r2i, rx = k_i2r
tx_counter = rx_counter = 0
```

The info strings do not include the transcript, the identities or the role beyond the direction name. The identities enter the key schedule only through the transcript hash, because both `id_I` and `id_R` are fields of `msg1` and `msg2`. No handshake state other than `ss` is mixed into the IKM.

### 2.7 Transcript binding

| Value | Signed or hashed over | Not covered |
| --- | --- | --- |
| `sig_I` | `LABEL_INITIATOR ‖ ek ‖ id_I` (`handshake.rs`, `Initiator::start_with_rng`) | `ct`, `id_R`, any responder-supplied value, any nonce chosen by R. The initiator signature is not bound to the intended responder. |
| `sig_R` | `LABEL_RESPONDER ‖ SHA-256(msg1) ‖ ct ‖ id_R` (`handshake.rs`, `Responder::accept_with_rng`) | `PROTOCOL_LABEL` field of `msg2` as sent (the label is covered through `LABEL_RESPONDER`, which contains the protocol string, and through `msg1` hash). Covers all of `msg1`, `ct` and `id_R`. |
| Session keys | `SHA-256(msg1 ‖ msg2)` as HKDF salt (`handshake.rs`, `Session::derive`) | Not the MAC input; there is no handshake MAC. A disagreement about the transcript makes the keys differ, so the first record fails. |

The signed buffers are unambiguous without length prefixes because every variable component has a fixed length enforced before signing or verifying: label is a constant, `ek` is 1184, `id` is 32, `ct` is 1088, the hash is 32.

### 2.8 Authentication and identity pinning

How each side authenticates the other:

- **Responder to initiator.** The initiator verifies `sig_R`, which covers `H(msg1)` (and so the fresh `ek`), `ct` and `id_R`. Because `ct` is bound by the signature and only the holder of `dk` can decapsulate it, the initiator knows `msg2` was produced for this `msg1` by the holder of `sk_R`. Whether the initiator then *accepts* that identity depends on the pin (below).
- **Initiator to responder.** The responder verifies `sig_I` over `ek ‖ id_I`. This shows that the holder of `sk_I` signed this `ek` at some time. It does not show that the sender of `msg1` is live or that it holds `dk`. The responder learns `id_I` and exposes it as `Session::peer_identity()` (`handshake.rs`, `Session::peer_identity`). No acceptance decision is made at this layer. Allowlisting happens in `spine-core` tasks (`CRYPTO_REVIEW_PACKET.md:11`).
- **Possession of `dk`.** Proven to R only when an AEAD record from I opens.

What is pinned, and when:

| Situation | Pin supplied to handshake | Source | Cite |
| --- | --- | --- | --- |
| Outgoing dial for a non-application envelope | `self.identities.get(agent)` | `set_identity`. **No caller of `set_identity` exists outside tests and the three `mesh_*.rs` files** (searched `src/`). In `spine-core` the map is therefore empty and this dial is unpinned. | `mesh_tcp.rs`, `TcpNameTransport::set_identity`, `TcpNameTransport::connection`, `TcpNameTransport::expected_identity`; callers: none outside `#[cfg(test)]` |
| Outgoing dial for an `Application` envelope | `message.recipient_key`, taken from the signed application payload | The caller of the RPC | `mesh_tcp.rs`, `TcpNameTransport::deliver`, `TcpNameTransport::connection(.., required)` |
| Reuse of a pooled connection | A pooled connection is reused only if it is open and, when a key is required, `authenticated_peer() == required` | | `mesh_tcp.rs`, `TcpNameTransport::connection` |
| Bootstrap dial (`send_to`) | None | By design: identity is the purpose of the dial | `mesh_tcp.rs`, `TcpNameTransport::send_to`, `TcpNameTransport::provisional` |
| Inbound connection | Not applicable; no responder-side acceptance list in the handshake | | `mesh_tcp.rs`, `MeshListener::serve_with` |

After the handshake, for `Application` payloads only, `pump` drops an inbound envelope unless `reply.authenticated_peer() == Some(message.public_key)` (`mesh_tcp.rs`, `pump`). A changed pin closes the pooled connection (`mesh_tcp.rs`, `TcpNameTransport::set_identity`). `deliver` never retries an `Application` envelope after a failed write (`mesh_tcp.rs`, `TcpNameTransport::deliver`).

For non-application mesh traffic there is no comparison between `session.peer_identity()` and the key carried in the envelope or `NameHelloAck`. The ack's key is checked only by the envelope signature (`naming_mesh.rs:1011-1013`, `mesh.rs`, `MeshNode::verify_carried_key`, `MeshNode::verify_envelope`).

> Update 2026-11-21: a comparison now exists. `pump` passes `ReplyPath::authenticated_peer()` to `MeshNameResolver::handle_envelope_from_peer`, which drops a `NameHello` or `NameHelloAck` whose carried key differs from it and requires a `NameResolveResponse` to be signed by it (counters `greetings_rejected` and `envelopes_unauthenticated`). Pins and bootstrap trust on first use are unchanged.

The mapping from a dialed target to a key goes through `AgentId`, a UUID. `AgentId::from_public_key` (`src/spine-mesh/src/lib.rs`) derives it from the public key, as the first 16 bytes of a SHA-256 over a domain string and the key, and `SigningIdentity::new` and `SigningIdentity::from_seed` (`src/spine-mesh/src/identity.rs`) both set it that way, as the update below records. See observation O2.

### 2.9 AEAD record format after the handshake

Per-direction state: key (32 B) and a u64 counter, starting at 0 (`handshake.rs`, `Session`, `Session::derive`).

```
record on the mesh channel =
    len        u32 big-endian          // mesh frame length (mesh_tcp.rs read_frame, write_frame)
    counter    u64 big-endian          // sent in clear, handshake.rs Session::seal
    ciphertext ‖ tag(16 bytes)         // AES-256-GCM output

nonce (12 B) = 0x00000000 ‖ counter (u64, big-endian)       // handshake.rs Session::nonce
AAD          = counter (8 bytes, big-endian)                 // handshake.rs Session::seal, Session::open
plaintext    = JSON-serialised MeshEnvelope                  // mesh_tcp.rs encode_envelope, decode_envelope
```

| Property | Value | Cite |
| --- | --- | --- |
| Record header | 8-byte counter, then ciphertext and tag | `handshake.rs`, `Session::seal` |
| Minimum record | 8 + 16 = 24 bytes; shorter is `BadFrame` | `handshake.rs`, `Session::open` |
| Maximum plaintext | `MAX_FRAME_BYTES` = 4 MiB (4 194 304) envelope JSON | `mesh_tcp.rs`, `MAX_FRAME_BYTES`, `encode_envelope` |
| Maximum JSON items in an envelope | `MAX_ENVELOPE_ITEMS` = 262 144 values and object keys, counted before decoding | `mesh_tcp.rs` `json_items_within`, `decode_envelope` |
| Maximum mesh frame accepted for a record | `MAX_FRAME_BYTES + 1024` | `mesh_tcp.rs`, `secure_read_loop` |
| Records per envelope | exactly one; there is no fragmentation | `mesh_tcp.rs`, `SecureSocketTransport::send` |
| Receive order | strict: counter must equal `rx_counter`, otherwise `BadFrame`; `rx_counter` advances only after a successful decrypt | `handshake.rs`, `Session::open` |
| Behaviour on failure | `secure_read_loop` returns, the connection closes; nothing is recoverable | `mesh_tcp.rs`, `secure_read_loop` |
| Send serialisation | sealing and the socket write happen under one lock so counters leave in order | `mesh_tcp.rs`, `SecureSocketTransport::send` |
| Partial write | a `WriteGuard` marks the connection closed unless the write completed, because the counter has advanced | `mesh_tcp.rs`, `WriteGuard`, `SecureSocketTransport::send` |
| Direction separation | independent keys per direction; the unit test shows a client cannot open its own record | `handshake.rs`, `tests`, `the_two_directions_use_different_keys` |

Limits not present: no maximum number of records per key, no check for counter exhaustion (as built at 2026-12-07: `checked_add` returning `HandshakeError::CounterExhausted`, `Session::seal`) (`tx_counter += 1`, `handshake.rs`, `Session::seal`), no rekey (section 2.11).

### 2.10 Replay and downgrade

Replay of handshake messages:

- A recorded `msg2` cannot complete a different handshake: `sig_R` covers `SHA-256(msg1)` and `ct`. Test: `a_responder_reply_cannot_be_replayed_into_another_session` (`handshake.rs`, `tests`).
- A recorded `msg1` can be replayed to a responder. R verifies one Ed25519 signature, runs ML-KEM encapsulation, signs, and attaches a session that holds an admission permit until the 60 s frame timeout or close (`mesh_tcp.rs`, `MeshListener::serve_with`, `ConnectionLimits::frame_timeout`). The attacker cannot read or send records. This is acknowledged in `handshake.rs`, module documentation, section "What this is not" and `HANDSHAKE-REVIEW.md:119-125`. There is no timestamp, nonce or cookie in `msg1`.

Replay of records: rejected by the strict counter and the AAD (`handshake.rs`, `Session::open`; tests `a_replayed_frame_is_rejected`, `frames_delivered_out_of_order_are_rejected`).

Downgrade:

- One suite, no negotiation. The label is compared for exact equality in both directions (`handshake.rs`, `Initiator::finish`, `Responder::accept_with_rng`). A different label yields `WrongProtocol` and the connection fails.
- There is no version field outside the label string `...-v1`. A later version must change the label and will not interoperate.
- Plaintext versus encrypted is a local configuration of each transport object, not a negotiated property. An encrypted listener will fail to parse a plaintext client's first frame as a handshake (test `a_plaintext_client_cannot_talk_to_an_encrypted_node`, `mesh_tcp.rs`, `tests`). A plaintext listener will fail to parse an encrypted client's `msg1` as an envelope. Neither side falls back automatically.
- For `Application` payloads, `deliver` refuses to send on a non-encrypted transport (`mesh_tcp.rs`, `TcpNameTransport::deliver`).

### 2.11 Rekeying and lifetime

Undetermined whether any caller closes and re-dials connections on a schedule: searched `src/spine-mesh/src/mesh_tcp.rs` and `src/spine-core/src/namespace.rs`; found idle and frame timeouts only (`ConnectionLimits`, `mesh_tcp.rs`). The session itself has no rekey operation and no key update message. A connection ends on an error, an idle `frame_timeout` of 60 s without a complete frame (`mesh_tcp.rs`, `ConnectionLimits::frame_timeout`), eviction, or process exit. Session keys are zeroed when `Session` drops (`handshake.rs`, `Session`).

> Resolved 2026-12-08: No. Nothing re-dials or recycles a mesh connection on a schedule. A pooled connection is dropped only by `TcpNameTransport::evict`, which `set_address` and `set_identity` call when the address or pinned key changes, `deliver` calls after a failed send (one retry on a fresh connection, except for `Application` envelopes, which are not retried), `connection` calls when the pooled path is closed or its authenticated peer is not the required key, and `forget_peer` calls after a dial met a node proving another key; the one periodic task in `namespace.rs`, `spawn_maintenance`, runs `MeshNameResolver::maintain` over name records and touches no connection. Tests: `an_evicted_connection_is_re_dialed_transparently`, `re_announcing_the_same_address_keeps_the_connection`. (`src/spine-mesh/src/mesh_tcp.rs` `TcpNameTransport::evict`, `src/spine-core/src/namespace.rs` `spawn_maintenance`.)

### 2.12 Concurrency and bounds around the channel

| Item | Value | Cite |
| --- | --- | --- |
| Max concurrent connections, each direction | 64 default, validated 1..=1024 | `mesh_tcp.rs`, `ConnectionLimits::default`, `ConnectionLimits::validate` |
| Handshake timeout | 10 s | `mesh_tcp.rs`, `ConnectionLimits::default` |
| Frame timeout (time to receive a complete frame) | 60 s | `mesh_tcp.rs`, `ConnectionLimits::default` |
| Inbound queue depth, then queue timeout | 64 items, 5 s | `mesh_tcp.rs`, `INBOUND_QUEUE`, `ConnectionLimits::default` |
| Write timeout | 10 s | `mesh_tcp.rs`, `ConnectionLimits::default` |
| Registries (addresses, identities) | 1024 entries each | `mesh_tcp.rs`, `MAX_KNOWN_PEERS`, `TcpNameTransport::set_identity`, `TcpNameTransport::set_address` |
| Zero-length frame | refused | `mesh_tcp.rs`, `read_envelope`, `read_frame` |

Backpressure on the mesh channel is TCP backpressure plus the bounded inbound queue: when the queue stays full for `queue_timeout`, the reader closes the connection (`mesh_tcp.rs`, `secure_read_loop`).

### 2.13 Tests that exercise the handshake

`handshake.rs` contains 25 (as built at 2026-12-07: 26, `tests`) `#[test]` functions (`handshake.rs`, `tests`). They cover round trip, tamper, replay, reorder, truncation, wrong pin, unpinned dial, forged signature, swapped ephemeral key, reply replay, wrong label, malformed input, independent keys, and fresh randomness. `mesh_tcp.rs` has encrypted-connection tests including `the_query_is_not_readable_on_the_wire`, `a_dialer_refuses_a_peer_with_the_wrong_identity`, `a_tampered_frame_drops_the_connection`, `application_delivery_pins_the_handshake_even_with_a_pooled_socket` (`mesh_tcp.rs`, `tests`). There are no known-answer test vectors. There is no fuzz target for the handshake (`fuzz/fuzz_targets/` lists frame, header, message, negotiation and parser targets only).

## 3. Where standard TLS is used, and how it relates

| Path | TLS | Mesh handshake | Relationship |
| --- | --- | --- | --- |
| Mesh TCP (production) | None. Raw TCP. | Yes, mandatory in `spine-core` | The handshake is the whole channel security. |
| Mesh WebSocket | `ws://` or `wss://` accepted by `tokio_tungstenite::connect_async` with the `native-tls` feature (`src/spine-transport/Cargo.toml:90`, `websocket.rs:96-103`). Server side in tests is plain `ws://` on a `TcpListener` (`mesh_ws.rs`, `tests`, `spawn_ws`). | Optional (`WsNameTransport::encrypted`), runs inside the WebSocket byte stream with the same u32 framing (`mesh_ws.rs`, module documentation) | Intended to be layered: TLS authenticates the server operator, the handshake authenticates the mesh identity (`mesh_ws.rs` (no longer present as of 2026-12-07)). No test uses `wss://`. |
| Mesh QUIC | TLS 1.3 inside QUIC, self-signed server certificate generated per endpoint, client verifier accepts any certificate [as of 2026-11-21 the client verifies the certificate against an explicit trusted set, empty by default] (`src/spine-protocol/src/lib.rs:2229-2284, 2307-2342`); server uses `with_no_client_auth` (`lib.rs:2246`). SNI is the constant `"localhost"` (`mesh_quic.rs`, `QuicNameTransport::connect_verified`). | Optional (`QuicNameTransport::authenticated`). Runs once on the first bidirectional stream. The derived session keys are discarded (`mesh_quic.rs`, `QuicNameTransport::connection`, `serve_connection`). | The handshake provides identity only; QUIC's TLS provides record protection. The handshake is not bound to the TLS session. See O1. |
| Native TCP and WebSocket (`spine-core`) | rustls via `tokio-rustls`, Ring provider, `with_safe_default_protocol_versions` (`src/spine-core/src/tls.rs:75-120`). Off by default (`TlsConfig::default`, `config.rs:230-233`; bind host defaults to `127.0.0.1`, `config.rs:213`). When `tls.enabled`, the same acceptor wraps TCP and the WS port (`main.rs:2227, 2339-2358, 2375-2385`). `mutual_tls` requires an explicit CA, `WebPkiClientVerifier`, optional CRL (`tls.rs:75-115`, `docs/NATIVE_OPERATIONS.md:25`). | Not used | Native clients are authenticated, if at all, by X.509 client certificates. There is no SPINE identity binding on this path. |
| Native QUIC (`spine-core`, `--features quic`) | Server endpoint from `QuicEndpointBuilder::build_server`: self-signed, TLS 1.3, no client auth (`main.rs:2176-2212`, `lib.rs:2238-2263`). Startup is refused when `tls.enabled` (`main.rs:2163-2167`). | Not used | Unauthenticated and not covered by the configured TLS policy. |
| `spine-protocol` `SpineConnection::from_quic` / `connect_auto` | Same permissive client verifier [as of 2026-11-21 it verifies against the web PKI roots, so a self-signed server is refused and `Auto` falls back to TCP] (`lib.rs:2266-2284`). `TransportMode::Auto` tries QUIC for 2 s and then falls back to the TCP future (`lib.rs:2768-2805`). | Not used | Silent fallback from QUIC to TCP. |
| Native symmetric layer in `ProtocolHandler` | Not TLS | Not the mesh handshake | Pre-shared-key AES-256-GCM, section 4.7. Not enabled by any production caller. |

Summary of the relationship: the mesh handshake and TLS are independent. The mesh handshake exists because the mesh is meant to work without certificates and to bind a connection to the Ed25519 identity that signs records. TLS is used on the native client-facing listeners and, in QUIC, as an unauthenticated record layer. Nothing in the repository derives one from the other (no exporter, no channel binding, no certificate carrying the mesh key).

> Note 2026-12-18: "no exporter, no channel binding" and "the handshake is not bound to the TLS session" describe v1. In v2 `spine-session` takes a channel context as the handshake prologue, and mesh QUIC passes a 32-byte TLS 1.3 exporter value (`EXPORTER-spine-mesh-v2`, `src/spine-mesh/src/mesh_quic.rs`). On QUIC the handshake's session keys are then dropped and traffic is protected by TLS 1.3 alone, so the hybrid key exchange does not protect QUIC traffic. The composition is not modelled in Tamarin and has no relay test (`HANDSHAKE-REVIEW.md` section 4). Separately, the native wire's `IDENTIFY` carries its own exporter binding on TLS, WSS and QUIC accepts (`docs/spec/00-wire.md` 6.6); that is not the mesh handshake.

## 4. Native framing

> As of 2026-11-21 the native wire is spine-wire v1, see 00-wire.md (normative, sections 2 to 14; the earlier wire is its Appendix A); the following describes the earlier wire.
>
> Correction: the native wire has no morphology, padding, speculative frames, Chameleon latent encoding or pre-shared-key AES-GCM any more; confidentiality on it comes from TLS only. The mesh handshake in sections 2 and 3 is a different protocol and is unchanged.

There are three layers of "framing" in the repository. The first two are used by the native server; the third is not.

### 4.1 Layers

| Layer | Header | Used by | Cite |
| --- | --- | --- | --- |
| A. Native frame | 5 to 16 bytes, shape chosen by a "morphology" state (section 4.3) | `ProtocolHandler` and `SpineConnection` in `spine-protocol`; the `spine-core` TCP, WS and QUIC listeners | `lib.rs:1893-1956`, `2646-2695` |
| B. Wire body | 8-byte `SP` header, then CBOR (or JSON, or CBOR+zstd) | The inside of layer A | `wire.rs:15-39, 142-195` |
| C. Transport `Frame` | 12-byte header | `FrameCodec`, `TcpConnection`, `WebSocketBridge::send_frame`, benches and tests | `spine-transport/src/lib.rs:346-383, 458-466` |

`spine-core` does not use layer C. It wraps TCP, WebSocket and QUIC streams as byte streams (`spine_transport::WebSocketStream`, `QuicStream`) and hands them to `ProtocolHandler` (`main.rs:2204-2205, 2339-2358, 2399-2415`). Layer C is exercised by `spine-transport` tests and benches (`tests/e2e_websocket.rs`, `tests/proptest_transport.rs`).

### 4.2 Layer B: wire body header (`wire.rs`)

```
offset  size  field
0       1     'S' (0x53)
1       1     'P' (0x50)
2       1     version     (WIRE_VERSION = 1)
3       1     format      0x01 JSON, 0x02 CBOR, 0x03 CBOR+zstd
4       4     payload_len (u32 big-endian)
8       N     payload
```

Behaviour of `decode` (`wire.rs:261-296`):

1. Reject if `buf.len() > MAX_MESSAGE_BYTES + 8` (16 MiB + 8).
2. If the first two bytes are not `SP`, treat the whole buffer as a headerless JSON `Message` (legacy v1.3.x fallback), after the same size check.
3. If the version byte is not 1, return `UnsupportedVersion(v)`. There is no negotiation and no list of supported versions.
4. Require `payload.len() == payload_len`, else `LengthMismatch`.
5. Dispatch on `format`; an unknown value is `UnknownFormat`. A peer can therefore always force the JSON path, either with format `0x01` or by omitting the header.
6. For `0x03`, decompress with a bounded decoder: output limit `MAX_MESSAGE_BYTES`, `window_log_max(23)` (`wire.rs:68-78`).

`encode` always emits `0x02`. `encode_compressed` emits `0x03` only when the CBOR is at least 128 bytes and the compressed form is smaller (`wire.rs:207-235, 96-105`). zstd level 3.

Body serialisation: serde through `ciborium` (CBOR, RFC 8949) for `Message`. `Message` is an externally tagged serde enum; the type tag on the wire is the variant name as a CBOR text string, not a number (`lib.rs:798-854`, no `#[serde(tag)]`). There is no numeric type registry.

### 4.3 Layer A: native frame

Written by `write_morphed_frame` and `write_frame`; read by `read_morphed_frame` and `read_frame`:

```
offset  size                       field
0       4                          length (u32), byte order chosen by morphology.big_endian
4       1                          frame_version byte (morphology.frame_version), not validated on read
5       header_size - 5            filler, every byte = morphology.checksum_variant (0..3), not validated on read
H       length                     body
        H = morphology.header_size, 5..=16
```

(`lib.rs:1893-1923, 1927-1956, 2646-2695, 697-714`.)

The morphology starts from `ProtocolMorphology::new(0)`: `frame_version` 0, `header_size` 5, big-endian, `checksum_variant` 0, padding `None` (`lib.rs:739-754, 1378`). So an unconfigured native connection uses a 5-byte header: u32 big-endian length and a zero byte. With `enable_chameleon*`, the morphology is re-seeded from a 32-byte secret and `evolve` is called after every message with an HMAC-SHA-256 PRF keyed by that secret, changing `header_size`, endianness, padding mode and version (`lib.rs:766-791`; used in `send_message` at 1636-1639 and `recv` at 2507-2513). Both ends must apply the same evolution in the same order.

Size limits: the length is checked against `MAX_TRANSPORT_FRAME_BYTES` = 16 MiB before allocation on read, and on write (`wire.rs:64`; `lib.rs:1894-1897, 1941-1949, 2651-2654, 2688-2691`). The exception is the QUIC branch of `SpineConnection::recv`, which reads a u32 little-endian length and allocates `vec![0u8; len]` with no limit check (`lib.rs:2494-2500`). See O11.

Body of a native frame, `ProtocolHandler::send_message` (the path `spine-core` uses, `main.rs:2418-2430`) in order (`lib.rs:1514-1641`):

1. `wire::encode(msg)` gives an `SP` body (layer B).
2. Wrap in a `SpeculativeFrame` and serialise as JSON, with the layer-B bytes as a JSON array of numbers when the payload is `Full`. Fields: `payload`, `next_prediction_hash`, `confidence`, `speculation_depth`.
3. Apply padding per morphology (`None`, `Pkcs7`, `Random`, `Chaotic`; `lib.rs:1959-2003`).
4. Compression flag byte: `0x01` followed by zstd level 3 if the data is at least 64 bytes, else `0x00` followed by raw data (`lib.rs:1577-1588`).
5. Optional Chameleon latent encoding, optional AES-GCM (section 4.7).
6. Write the layer-A frame.

`receive_message` reverses this and falls back to treating the data as a bare layer-B body when it does not parse as a `SpeculativeFrame` (`lib.rs:1760-1866`). Decompression is bounded to `MAX_DECODED_FRAME_BYTES` = 64 MiB with a window limit (`lib.rs:1751-1752`, `wire.rs:62`).

`SpineConnection` uses a second implementation, `ProtocolHandlerState::encode_message`, that does not apply the `SpeculativeFrame` wrapper (`lib.rs:2543-2644`). A `SpineConnection` receiver therefore cannot read frames produced by `ProtocolHandler::send_message`, because `decode_message` calls `wire::decode` directly on the JSON wrapper. The reverse direction works through the legacy fallback. There are two non-identical codecs for layer A in one crate.

### 4.4 Message type registry

`Message` has 24 variants (`lib.rs:798-854`), identified by variant name:

| Group | Variants |
| --- | --- |
| Core request path | `Request`, `Response`, `Event`, `BinaryProgram`, `LatentMessage`, `Sync`, `Speculative`, `PreComputed`, `MorphRequest`, `Ping`, `Pong` |
| Agentic | `ToolCall`, `ToolResult`, `StreamStart`, `StreamToken`, `StreamEnd`, `StreamCancel`, `CapabilityQuery`, `CapabilityAd` |
| Neural codec | `Encoded`, `CodecAd`, `CodecNegotiation`, `EmbeddingRequest`, `EmbeddingResponse` |

Name-resolution requests travel inside `Request` commands (`main.rs:424-505`), not as their own variants.

The `spine-core` session loop handles `CapabilityQuery`, `ToolCall`, `Ping` and the `Request` commands (`main.rs:2418-2492`). Searched `src/` for `StreamCancel` outside `spine-protocol`; no handler. The stream messages exist as types and round-trip tests (`tests/wire_encoding.rs:130`) but no server in the repository acts on them.

### 4.5 Layer C: transport `Frame` (12 bytes, not used by the native server)

```
offset  size  field
0       4     length    u32 LITTLE-endian
4       1     flags     bit0 COMPRESSED, bit1 ENCRYPTED, bit2 BATCHED, bit3 ACK_REQUIRED,
                        bit4 CONTROL, bit5 FIN, bit6 ZERO_COPY, bit7 PRIORITY
5       3     sequence  u24 little-endian (the in-memory field is u32; the top byte is dropped on encode)
8       2     stream_id u16 little-endian
10      2     reserved  u16, written and read back, never checked
12      N     payload
```

(`spine-transport/src/lib.rs:346-383, 458-466, 529-540`.) Facts:

- No magic and no version field. An unsupported-version outcome does not exist at this layer.
- `parse_header` uses `from_bits_truncate`, so unknown flag bits are silently ignored on the wire path (`lib.rs:535`); the serde path rejects them (`lib.rs:394-403`).
- `COMPRESSED` payloads are zstd or LZ4 (size-prepended). `Frame::decompress` calls `zstd::decode_all` and `lz4_flex::decompress_size_prepended` with no output limit (`lib.rs:441-455`). See O12.
- `ENCRYPTED` is a flag only. Searched `src/spine-transport/src` for code that sets it other than a test tagger (`plugin.rs:721`); there is no encryption behind it.
- Size limits: `FrameCodec::new(max_frame_size)` is caller-set (`frame.rs:28`); `TcpConnection` and the QUIC backend hard-code 16 MiB (`connection.rs:214, 361`); the WebSocket server bridge sets 16 MiB for message and frame (`websocket.rs:238-239`). `WebSocketBridge::recv_frame` takes everything after the 12 header bytes as payload and does not compare it with `header.length` (`websocket.rs:168-179`).
- `FrameCodec::write_frame` does a single `write_vectored` and discards the count (`frame.rs:161-174`); `write_frames` has a comment that partial writes are not tracked (`frame.rs:210`). Callers on layer C should not assume complete writes.

### 4.6 Mesh framing

Described in sections 2.4 and 2.9. For plaintext mesh connections, a mesh frame is `u32 BE length ‖ JSON MeshEnvelope`, length 1..=4 MiB (`mesh_tcp.rs`, `write_envelope`, `read_envelope`). For encrypted connections, the body is the sealed record. The QUIC mesh transport uses the plaintext envelope framing on each stream with no SPINE encryption (`mesh_quic.rs`, `QuicNameTransport::exchange`, `serve_connection`).

### 4.7 Native encryption in `ProtocolHandler`

| Mode | Construction | Cite |
| --- | --- | --- |
| `enable_encryption(key)` | AES-256-GCM, key supplied by the caller; per-message random 96-bit nonce from `OsRng`, prepended to the ciphertext; no AAD; no counter | `lib.rs:77-81, 1396-1399, 1620-1631, 1689-1700, 2583-2592` |
| `enable_chameleon(secret)` | A latent-vector encoding of the body (`ChameleonKey`), with key evolution. Obfuscation, not authenticated encryption. | `lib.rs:1402-1409` |
| `enable_chameleon_aead(secret)` | HKDF-SHA-256 (salt none, info `spine-latent-aead-key`) derives an AES key; the latent bytes are then AES-GCM sealed with a random nonce | `lib.rs:1417-1436, 1597-1611` |

All three take a 32-byte secret from the caller. There is no key exchange. Searched `src/` for callers of `enable_encryption`, `enable_chameleon`, `enable_chameleon_aead` outside `spine-protocol`'s own tests and examples: none. `spine-core` constructs `ProtocolHandler::new(stream)` and never enables any of them (`main.rs:2204, 2348, 2352, 2406`). In a production deployment the native wire is therefore plaintext unless TLS is enabled.

## 5. Streams

### 5.1 What exists on the native wire

Stream-shaped messages are `StreamStart`, `StreamToken`, `StreamEnd`, `StreamCancel` (`src/spine-protocol/src/agentic.rs`). They identify a stream by a string `id` shared by all frames of that stream. `StreamStart.id` "must be unique within a single transport connection lifetime" (`agentic.rs:104-107`). `StreamCancel` carries the id and an optional free-text `reason` (`agentic.rs:158-164`); the doc comment says the producer should stop and send a final `StreamEnd` with reason `Cancelled`. There is no numeric reason code. Multiplexing at this level is by interleaving messages with different `id` on one ordered byte stream; there is no per-stream flow control on the native wire and no handler in `spine-core` (section 4.4).

### 5.2 `spine-stream` crate

`spine-stream` implements a multiplexer, flow controller, priority queues and chunked transfer. It is not connected to any wire in this repository: the only dependent is `spine-web`, which re-exports it behind a feature (`src/spine-web/Cargo.toml:30,68`, `src/spine-web/src/lib.rs:84`). It has about 35 unit tests (`#[test]` count over `src/spine-stream/src/*.rs`). Its message type, `StreamMessage`, is serde-serialised with `Uuid` ids and a u64 sequence (`lib.rs:237-252`) and has no defined byte format of its own.

| Aspect | As implemented | Cite |
| --- | --- | --- |
| Stream identifiers | `u32`, allocated by `AtomicU32::fetch_add` from 1; 0 is the control stream. No wrap handling and no parity rule for who opens. | `multiplex.rs:110, 126` |
| Open | Registers the stream, queues a `Control(Open{stream_id, config: None})` on stream 0. The receive side does not create a stream on `Open`: `handle_control` ignores it (`_ => {}`). | `multiplex.rs:121-178, 237-282` |
| Close | Removes the stream and queues `Close{stream_id, reason: None}` | `multiplex.rs:181-209` |
| Reset | `Reset{stream_id, error_code: u32}` exists as a control message; on receipt the stream is removed. Nothing in the multiplexer sends it. | `lib.rs:331-333`, `multiplex.rs:270-278` |
| Cancel with reason code | Not present as a distinct operation. `Reset.error_code` is the nearest, unused for sending. | as above |
| Flow control state per stream | `FlowState{send_window, recv_window, paused, in_flight}` initialised from `window_size` (256 KiB default). `WindowUpdate` does `send_window += increment` on a `u32` with no bound check. The send path never reads `send_window` or `paused`: the forwarder task copies from the stream channel to the outbound channel without consulting them. | `multiplex.rs:53-75, 134-139, 166-175, 239-256` |
| Separate `FlowController` | Sliding window plus AIMD congestion window, RTT estimator, token and leaky buckets. `try_acquire` and `release` are not called by the multiplexer. | `flow.rs:25-337` |
| Credits | The `WindowUpdate` message and `FlowController::free_recv` are the credit mechanism. Not enforced in `StreamMultiplexer`. | `flow.rs:253-283` |
| Priority | `StreamMessage.priority: u8`, 0 highest, 8 levels by default; `PriorityQueue`, `MultiLevelQueue`, `WeightedFairQueue`, `DeadlineQueue`; `StreamScheduler` with per-stream weights and pause. The multiplexer sends one FIFO outbound channel and does not use them. | `lib.rs:157-192`, `priority.rs`, `multiplex.rs:374-484` |
| Backpressure | Bounded `mpsc` channels of `max_pending_items` (1024 default); `send().await` blocks when full. `try_acquire` returns false when `in_flight + bytes > min(send_window, cwnd)`. | `multiplex.rs:97, 127`, `flow.rs:131-150` |
| Chunked transfer | `ChunkMeta` with transfer id, index, total, CRC32. | `lib.rs:287-303`, `chunk.rs` |
| Head-of-line blocking | One ordered underlying connection; a large message blocks later ones on the same connection. | by construction |

### 5.3 Streams on QUIC in the mesh

`mesh_quic.rs` maps one request and response exchange to one QUIC bidirectional stream, so QUIC provides stream independence, flow control, and cancellation (stream reset) that SPINE code does not itself implement. The client opens a stream, writes one envelope with the `u32` length prefix, and reads the reply on the same stream in a background task (`mesh_quic.rs`, `QuicNameTransport::exchange`). The server spawns a task per accepted stream (`mesh_quic.rs`, `serve_connection`). `max_concurrent_bidi_streams` is set from `TransportConfig.max_streams` (100) on the native server endpoint (`lib.rs:2259`). The mesh QUIC test `concurrent_lookups_do_not_block_one_another` runs on loopback.

### 5.4 Session identity, resumption and migration

- Native `spine-core` keeps a persistent "session" map of browser sessions with leases and a watchdog that reaps detached sessions (`main.rs:92-98, 142-200, 2418-2425`). This is application state keyed by a session id, not transport resumption. Undetermined whether a client can present a session id to re-attach after a new connection: searched `src/spine-core/src/main.rs` for `resume`/`attach` in message handling and found none.

> Resolved 2026-12-08: No. A native connection creates a fresh session with a new random UUID (`AppState::create_session`) when its first session command arrives, and no native command carries a session id, so a client cannot present one. The only code that installs a session under a given id is `AppState::import_session`, compiled only with the `research` feature and driven by the cluster, not by a client command. (`src/spine-core/src/main.rs` `AppState::create_session`, `AppState::import_session`, `answer_job`; `src/spine-protocol/src/native.rs` has no session field.)

- QUIC connection migration and 0-RTT: `TransportConfig.enable_0rtt` defaults to true but is read nowhere (searched `src/` for `enable_0rtt`); no 0-RTT configuration is applied to the quinn endpoints (`lib.rs:2238-2284`). Migration is whatever quinn does by default and is untested.

## 6. Transports: tested versus compiled

Evidence used: source tests, and the log `build_completion_final_tests.log` in the repository root (shows `test ... ok` lines for the tests named below; its file modification time is 2 Oct and predates the HEAD commit of 20 Nov, so it may not reflect HEAD). Also `build_completion_hardening_quic.log` (a `cargo check` of the `quic` feature) and `docs/COMPLETION_STATUS.md:48`, which says native QUIC "compilation" passed and "no runtime or TLS-policy equivalence claimed".

| Path | Compiled | Exercised by tests | Notes |
| --- | --- | --- | --- |
| Mesh TCP, plaintext | yes | yes: framing, resolution, bootstrap, reuse, eviction, malformed frame, oversized frame (`mesh_tcp.rs`, `tests`) | |
| Mesh TCP, encrypted | yes | yes: resolution, capability lookup, confidentiality on the wire, wrong-identity refusal, plaintext client refused, tampered record, pooling, application pin with pooled socket (`mesh_tcp.rs`, `tests`); present in the log | Admission, deadlines and cancelled-write tests: `mesh_tcp.rs`, `tests`, `listener_bounds_handshakes_and_recovers_admission_after_timeout`, `frame_and_queue_deadlines_release_connection_admission`, `cancelling_a_partial_write_retires_plain_and_secure_sockets` |
| Mesh WebSocket, plaintext | yes | yes, loopback `ws://` (`mesh_ws.rs`, `tests`) | |
| Mesh WebSocket, encrypted | yes | one test, `a_name_resolves_over_an_encrypted_websocket` (`mesh_ws.rs`, `tests`); no wrong-pin, tamper or `wss://` test | |
| Mesh QUIC, unauthenticated | yes | yes, UDP loopback: resolution, capability, connection sharing, concurrent lookups, announcement (`mesh_quic.rs`, `tests`); present in the log | |
| Mesh QUIC, authenticated | yes | `a_name_resolves_over_an_authenticated_quic_connection` (`mesh_quic.rs`, `tests`); as of 2026-11-21 also: a connection that skips the handshake is not processed, a client refuses a server proving another key, a configured seed key refuses a wrong key, and an `Application` call over QUIC succeeds and is dropped when the signing key differs from the connection's. No MITM or channel-binding test (none is possible without the binding). | |
| Native TCP, plaintext | yes | yes (`spine-protocol/tests/e2e_protocol.rs`, `integration.rs`, `spine-core/tests/agent_web.rs`) | |
| Native TCP and WS, rustls and mTLS | yes | `configured_mutual_tls_protects_tcp_and_websocket_origins` (`spine-core/tests/agent_web.rs:617`); not found in the log | |
| Native PSK AES-GCM, Chameleon | yes | yes at protocol level (`e2e_encrypted_tcp_roundtrip`, `e2e_chameleon_tcp_send_path`, `e2e_morph_mid_session`), not wired into `spine-core` | |
| Native QUIC (`spine-protocol` `QuicTransport`, `spine-core --features quic`) | only with the feature; `spine-core`'s `quic` feature is an empty feature gate (`spine-core/Cargo.toml:60-61`) and `spine-protocol` enables `quic` by default | No test found. Searched `src/spine-protocol/tests/` and `spine-core/tests/` for QUIC. | `docs/COMPLETION_STATUS.md:48` states compile-only |
| Transport `Frame` over TCP / WebSocket | yes | WebSocket e2e (`spine-transport/tests/e2e_websocket.rs`: round trip, empty, large, flags preserved, concurrent, reconnect) and proptests of `FrameCodec` | TCP `TcpConnection`: unit test of the health monitor only (`connection.rs:615`) |
| `spine-stream` | yes | unit tests only | Not on any wire |
| io_uring, RDMA backends | Linux feature / compiled | not examined | outside layer 1 as used |

`docs/FIRST_PRINCIPLES.md` says "QUIC is compiled but not exercised". More precisely: mesh QUIC is exercised on loopback; native QUIC is compile-checked only.

## 7. Formal models

Contents of `formal/`:

| File | Tool | What it models | Relation to the deployed handshake |
| --- | --- | --- | --- |
| `formal/tamarin/SpineKeyExchange.spthy` | Tamarin | An X3DH-style exchange with Diffie-Hellman built-in, a symbolic "RLWE" KEM (`rlwe_keygen`, `rlwe_encaps`, `rlwe_decaps`, `rlwe_ss`), three levels (Standard X25519, Hardened X25519+RLWE, PostQuantum RLWE-only), a key-evolution hash chain, and compromise rules for identity, RLWE and session keys | None of the three levels is the deployed protocol. The deployed handshake uses ML-KEM-768 with Ed25519 signatures and no DH, no signed prekeys, no ratchet. |
| `formal/tla/ChameleonProtocol.tla` + `_MC.tla` | TLC | Two peers with an epoch, morphology and key-hash state, bounded channels, morph requests, decoys | Models the Chameleon moving-target state synchronisation, not the mesh handshake or the AEAD record layer |
| `formal/tla/MeshRouting.tla` + `_MC.tla` | TLC | Routing tables, TTL forwarding, deduplication, gossip over 3 nodes | Mesh routing, not channel security |
| `formal/audit/CRYPTO_AUDIT.md` | manual | A 13-finding audit of older primitives (RLWE KEM, XOR cipher, key evolution) | Predates `handshake.rs`; its P0 items concern code that is not the mesh channel |
| `formal/misra/MISRA_COMPLIANCE.md` | manual | MISRA mapping for unsafe code | Not layer 1 |

Properties stated:

- Tamarin (`SpineKeyExchange.spthy:297-399`), 7 trace lemmas and 3 `exists-trace` sanity lemmas: `session_key_secrecy_standard`, `session_key_secrecy_hardened`, `session_key_secrecy_postquantum`, `perfect_forward_secrecy` (stated over the hash-chain key evolution, not over ephemeral keys), `kci_resistance_hardened`, `key_agreement_standard`, `key_agreement_hardened`, `sanity_standard`, `sanity_hardened`, `sanity_postquantum`. The docs describe "10 lemmas"; that count includes the three sanity lemmas. The header comment lists an unknown-key-share property (`:15`) for which no lemma exists. The initiator rule `X3DH_Initiator_Standard` contains a comment that the signature check is "simplified here" (`:132-133`).
- `ChameleonProtocol.tla` (`:225-272`): `EpochMonotonicity` (as written, `epoch >= 0` for both peers), `SynchronizedEvolution` (equal state when both channels are empty), `BoundedMessages`, `WellFormedChannel`, `KeyEvolved` (the file notes it is a weak check), liveness `EventualDelivery` and `Progress`.
- `MeshRouting.tla` (`:146-188`): `TTLMonotonicity` (as written, a bound `0 <= ttl <= MaxTTL`), `DeduplicationInvariant`, `PathBounded`, `NoRoutingLoops`, `ValidRoutes`, `SelfRouteZero`, `DeliveryCorrectness`; temporal `EventualResolution`, `GossipConvergence`.

Evidence of execution: none found.

- `formal/audit/CRYPTO_AUDIT.md:223-226` lists the status of the TLA+ and Tamarin artifacts as "Ready", not as verified.
- `docs/src/internals/formal.md` says "Verified with TLC model checker" without a run record.
- `COMPLETION_PLAN.md:168` has an unchecked item to "distinguish formal models that were written ... from models executed and properties proved".
- The repository contains no TLC configuration (`.cfg`) file, no TLC or Tamarin output, no proof file (`.spthy` `.proof`), no mention of `tamarin-prover` or `tlc` in `.github/workflows/ci.yml` or `scripts/`, and no versions or dates of tool runs. The `_MC.tla` files give constants and list invariants in comments; TLC normally also needs a `.cfg` that names them, and none exists.

Conclusion: the models were written. There is no repository evidence that they were executed, and the Tamarin model does not describe the deployed construction.

> Note 2026-12-18: this section describes the formal files of the baseline checkout and is out of date for Tamarin. `formal/tamarin/SpineKeyExchange.spthy` is now a model of `spine-mesh-noise-v2\0` with 8 lemmas, not the X3DH-style model described in the table and the lemma list above. CI job `formal-tamarin` (`.github/workflows/ci.yml`) runs it on every PR, and `formal/tamarin/README.md` records a run on 2026-12-17 with Tamarin Prover 1.12.0 and Maude 3.4. So "does not describe the deployed construction", "no mention of `tamarin-prover` in `ci.yml`" and "no Tamarin output" no longer hold. The model still differs from the code (for example it hashes plaintext where the code hashes ciphertext), and it does not prove identity hiding, exporter secrecy or the QUIC composition; `formal/tamarin/README.md` lists the differences and what each lemma states. The TLA+ statements in this section were not rechecked.

## 8. Comparison with a Noise-based design

This section is analysis, not a recommendation to rewrite.

### 8.1 Closest pattern

The deployed handshake is a two-message, signature-authenticated, ephemeral-KEM exchange. It does not correspond exactly to a Noise pattern because Noise authenticates with static Diffie-Hellman keys (tokens `es`, `se`, `ss`) and mixes every token into a running chaining key and hash, and here the static keys only sign.

Mapping by message shape:

```
Deployed          Noise XX                       Noise IK
-> ek, id_I, sig  -> e                           -> e, es, s, ss
<- ct, id_R, sig  <- e, ee, s, es                <- e, ee, se
                  -> s, se
```

- By number of messages and by the option to pin the responder, it is nearest to **IK**: two messages, the initiator may know the responder key in advance, and a pinned dial fails if the responder key differs.
- By what is exposed and by the unpinned bootstrap case, it is nearest to **XX**: neither side's static key is needed in advance and both static keys are transmitted. Unlike XX, they are transmitted in clear and there is no third message.
- With the ML-KEM extension, the nearest published formulation is a Noise pattern with a KEM token pair for the ephemeral (for example the Noise "hybrid forward secrecy" extension tokens or PQNoise-style patterns). Here the KEM is used alone (no X25519 in the exchange), so it would be "ephemeral ML-KEM instead of ephemeral DH", with Ed25519 signatures carried in the handshake payload as the authentication step. Undetermined which exact published extension a reviewer would prefer; no document in the repository names one.

> Not a fact to establish (2026-12-08): this is a decision. The repository names no Noise hybrid or KEM extension, and the code implements a bespoke pattern (ephemeral ML-KEM with Ed25519 signatures in the handshake) rather than a published one; which published formulation to target is for the owner and the reviewer.

### 8.2 Where the deployed handshake differs

| Aspect | Deployed | Noise (XX or IK) |
| --- | --- | --- |
| Static key use | Ed25519 signs; never used for key agreement | X25519 static key in DH tokens |
| Authentication of initiator | Signature over `ek ‖ id_I` only; no binding to R or to a value from R | Bound through DH (`es`, `se`, `ss`) and the handshake hash |
| Message count | 2; no initiator confirmation | XX: 3 messages; IK: 2 with `es`/`ss` in message 1 |
| Key confirmation | None explicit; implicit at first record | Implicit via AEAD on later handshake payloads and transport |
| Identity hiding | `id_I` and `id_R` in clear | XX hides `s` after the first DH; IK hides initiator `s` in message 1 |
| Handshake hash and chaining key | None running. Only `SHA-256(msg1 ‖ msg2)` used as HKDF salt after the exchange | `h` and `ck` updated with every token and every message |
| Handshake payload | None; no space for attestations | Encrypted payloads allowed in every message after the first DH |
| Key derivation | HKDF salt = transcript hash, ikm = `ss`, two Expand labels | HKDF over `ck`, `Split()` yields two keys |
| AEAD and nonce | AES-256-GCM; nonce = 4 zero bytes ‖ u64 BE counter (the same nonce layout as Noise `AESGCM`); **AAD = counter** | Same nonce layout; transport AAD is empty |
| Rekey | None | `Rekey()` defined; counter `2^64-1` reserved |
| Message size | Records up to 4 MiB | Noise messages are limited to 65 535 bytes, so large envelopes need a chunking layer |
| Suite negotiation | Label equality only | Protocol name hashed into `h`; no negotiation within a pattern |
| Prologue | None | Available for binding context (for example a TLS or QUIC exporter) |
| Replay of first message | Possible | IK: possible without extra measures; XX: not replayable into a completed session because both sides contribute ephemerals |
| Transcript binding of the signature | `sig_R` covers `H(msg1)`; `sig_I` does not cover R | Every authenticator is bound to the full handshake hash |
| Formal analysis | None for this construction | Pattern-level published analyses exist (for the DH patterns); the KEM variants have separate analyses |

### 8.3 What would have to change to adopt the pattern

Listed for an XX-style hybrid pattern with a pinned-responder option; IK-style would drop the third message.

1. Add a symmetric state `(ck, h, k, n)` with `MixHash`, `MixKey`, `EncryptAndHash`, `Split`, and initialise `h` from a protocol name that names the KEM, signature and AEAD.
2. Choose how Ed25519 identity authenticates a Noise static key: either carry an Ed25519 signature over the static DH public key and the handshake hash in an encrypted handshake payload, or derive and certify an X25519 static key from the identity. The deployed design has no DH static key, so this is a new key type and a new binding.
3. Replace the clear-text `id_I`, `id_R`, `sig_*` fields by encrypted payloads, which changes message sizes and the 4096 cap check.
4. Carry the ML-KEM-768 `ek` and `ct` through tokens that `MixKey` their shared secrets. Check that all messages stay under 65 535 bytes (they do: 1184 and 1088 byte fields).
5. Add the initiator's third message (XX) or move the initiator static key into message 1 (IK). The unpinned bootstrap dial maps to XX; the pinned dial maps to IK. The code currently has one flow for both.
6. Decide the transport-record rules: keep the 4-byte zero prefix and 8-byte counter nonce; decide whether to keep AAD = counter or follow Noise's empty AAD (the counter is already implied by the nonce); add `Rekey` and enforce a counter limit; limit message size to 65 535 or add a chunking layer under the envelope.
7. Provide a prologue that binds the transport context. For QUIC, this is where a TLS exporter value would go (see O1).
8. Replace the Tamarin model with one of the chosen pattern, and generate known-answer vectors.
9. Change the protocol label to a new name; there is no migration path from the current label because mismatch is a refusal (section 2.10).

Not required by the pattern but required by the target design: a way to carry a capability chain in an encrypted handshake payload (section 9).

## 9. Gaps against the target design

Status values: **No** means not present; **Partial** means some of the property exists; **Yes** means present and exercised.

| Target item | Status | What exists | What is missing | Evidence |
| --- | --- | --- | --- | --- |
| Connect-to-key addressing | Partial | The handshake carries and verifies the Ed25519 identity; the dialer can supply a pin; `Application` RPC pins `recipient_key` from signed payload and re-checks pooled connections. | No dial API takes a key. Dial target is an `AgentId` UUID mapped to a socket address from peer self-advertisement. `set_identity` has no production caller, so DHT dials are unpinned. `AgentId` is not derived from the public key. | `mesh_tcp.rs`, `TcpNameTransport::set_identity`, `TcpNameTransport::connection`, `TcpNameTransport::deliver`; `naming_mesh.rs:461-467`; `identity.rs`, `SigningIdentity::new`, `SigningIdentity::from_seed` |
| Stream cancel with reason code | No | `StreamCancel` with optional free-text `reason`; `Reset{error_code}` in `spine-stream` (receive side only). QUIC provides stream reset in the mesh QUIC transport. | No numeric reason registry, no handler in any server, no cancel on mesh channel. | `agentic.rs:158-164`; `multiplex.rs:270-278` |
| Session resumption | No | Application-level browser session leases in `spine-core`. | No resumption ticket, no PSK or 0-RTT path in the handshake, QUIC 0-RTT flag unused. | `main.rs:92-200`; `lib.rs:2101, 2116` |
| Connection migration | No | Whatever quinn does by default on QUIC. | The mesh channel is tied to one TCP connection and its counters; no connection identifier independent of the address tuple; untested. | section 5.4 |
| Capability chain carried in frames | No | `ApplicationMessage` carries the sender key, recipient and recipient key, signed. Worker allowlists apply in `spine-core` tasks. | No chain, no delegation, no capability field in any frame header or handshake payload. `FIRST_PRINCIPLES.md:41` says "Absent". (On the native client wire an `AUTH_REQUEST` frame carries a chain since 2026-11-24, `docs/spec/00-wire.md` 8.5; the mesh carries none.) | `mesh.rs`, `ApplicationMessage`; `namespace.rs:123-140` |
| Formal model executed | No | Models exist for a different construction. | No run record; no model of `spine-mesh-hs-v1`; no known-answer vectors; no fuzz target. | section 7 |
| Standard construction reviewed | No | Independent review is listed as a release blocker. | `HANDSHAKE-REVIEW.md:191-195`, `CRYPTO_REVIEW_PACKET.md:23-30` | |
| Credit-based flow control wired to a wire | No | `WindowUpdate`, `FlowController`, queues exist in `spine-stream`. | The multiplexer does not read the windows and no transport uses the crate. | section 5.2 |
| Channel security on the native client wire | Partial | rustls TLS and mTLS, off by default; mTLS test exists. | No SPINE identity binding, no PSK or key exchange wired in, native QUIC unauthenticated and refused with TLS configured. | sections 3, 4.7 |

> Note 2026-12-18: three entries above are out of date. "Formal model executed: No" and "no known-answer vectors": a Tamarin model of v2 is run in CI (see the note in section 7), and `docs/spec/01-session.vectors.json` exists for v2. That file is a regression pin, not an independent check: the test `deterministic_handshake_matches_pinned_vector` in `src/spine-session/src/handshake.rs` both writes it (with `SPINE_WRITE_SESSION_VECTOR=1`) and checks it. It holds SHA-256 digests of the three messages, not the message bytes, has no negative cases, and has no independent checker under `scripts/`, unlike the wire, names, authority and objects vectors. "Channel security on the native client wire: no SPINE identity binding": `IDENTIFY` can now bind a proven key to the TLS exporter (`00-wire.md` 6.6), and it is optional.

## 10. Observations for the reviewer

These describe classes of problem and their locations. They are not exploit descriptions. Each is "as observed in the code"; none has been tested by running code.

**O1. Mesh QUIC: the handshake is not bound to the QUIC TLS session, and its keys are discarded.** `QuicNameTransport` (`mesh_quic.rs`) runs the `spine-session` handshake once per connection, on the first stream, and uses it for identity only: the ML-KEM session keys are dropped and TLS 1.3 alone protects the bytes. The key the handshake proved is kept for the life of the connection. The accepting side attaches it to the reply path of every later stream (`SocketTransport::from_authenticated_writer`, read back through `ReplyPath::authenticated_peer`), so `handle_envelope_from_peer` receives it as it does for an encrypted TCP session; a connection whose first stream does not complete the handshake is closed and none of its streams is read. A dialer that knows the key it expects (`set_identity`, a referral, a configured seed key, or the signed `recipient_key` of an `Application` call) fails the dial with `NameMeshError::PinMismatch` when the handshake proves another key. The QUIC client no longer accepts any certificate: `QuicEndpointBuilder::build_client` verifies against the web PKI roots, `build_client_with_roots`, `build_client_trusting` and `client_config_with_roots` verify against a given set, and `QuicNameTransport` trusts nothing until `trust_certificate` is called (`serve_quic_node` returns the listener certificate to distribute).

Still open: channel binding. The `spine-session` handshake takes no transcript or channel context (a Noise-style prologue, section 7; no such input was found in `handshake.rs`), so nothing ties the key proved on the first stream to the TLS session that carries it, and a TLS exporter value cannot be mixed in without changing the handshake, which is under review. What this leaves exposed: a party that can terminate TLS with a certificate the client trusts can relay a genuine peer's handshake unchanged, then read and forward that peer's traffic. Envelope signatures still protect record integrity. The mesh session keys stay discarded on this path. The `mesh_quic.rs` module documentation ("Channel binding: not provided") states the same gap.

**O2. Identity pins and the dial identifier.** Pins now have production writers, and the dial identifier is derived from a key. `NameTransport::learn_peer(agent, key, endpoints)` runs for every registered peer and for every hello, ack and referral; on an encrypted transport it records the key as the expected identity of `agent` unless one is already recorded (`pin_if_absent`), so the first claim stands and a pin taken from a referral is an unsigned claim. A pair whose `AgentId` is not `AgentId::from_public_key` of its key is dropped and counted (`PinBook::admit_pair`, `agent_id_mismatches`). A bare seed address is pinned by `PinBook`: from `namespace.seed_keys` on the first dial, or, if unconfigured, to the key its first contact proves, and every later dial to it in the process must prove that key (`PinMismatch`, counted by `PinBook::mismatches`). All three mesh transports do this; a plaintext transport cannot and refuses `pin_seed`. `set_identity` still has no non-test caller; `learn_peer` and `pin_endpoint` are the writers. A `NameResolveResponse` is absorbed only if its signature verifies under a key recorded for `from` and, on an authenticated connection, under the session key; a `NameHello` or `NameHelloAck` must carry the session key (`handle_envelope_from_peer`, `authenticate_sender`). Application RPC is protected by the signed `recipient_key` (`TcpNameTransport::deliver`).

Still open: pins are held in memory only, so after a restart a seed without a configured key is trusted on first contact again, and the first dial to an unconfigured seed is unpinned; a pin that came from a referral is a claim by the referrer. The pool and address book are keyed by `AgentId`, a 128-bit label (the first 16 bytes of SHA-256 over `"spine-agent-id-v1\0"` and the key) that now names one key, with a 2^64 collision bound; authentication is the handshake key, not the label.

**O3. No key confirmation; initiator signature is not bound to the responder and gives no liveness.** `sig_I` covers `LABEL_INITIATOR ‖ ek ‖ id_I` only (`handshake.rs`, `Initiator::start_with_rng`). The responder derives keys, attaches a session and holds an admission slot before receiving any evidence that the initiator holds `dk` (`handshake.rs`, `Responder::accept_with_rng`, `mesh_tcp.rs`, `MeshListener::serve_with`). A replayed `msg1` is accepted (acknowledged at `HANDSHAKE-REVIEW.md:119-125`). Class: missing key confirmation and liveness; work amplification bounded by `max_connections` and the handshake and frame timeouts. A third message or a responder-supplied value would close it.

**O4. Identities are sent in clear in both handshake messages.** `handshake.rs`, `Initiator::start_with_rng`, `Responder::accept_with_rng`. The stated purpose is hiding which names an agent resolves, but a passive observer learns both mesh identities and which pairs communicate. Class: identity privacy.

**O5. No counter exhaustion guard and no rekey.** `self.tx_counter += 1` on a `u64` with no check (as built at 2026-12-07: `checked_add` returning `CounterExhausted`, `Session::seal`) (`handshake.rs`, `Session::seal`); `seal` cannot return an error (as built at 2026-12-07: returns `Result`, `Session::seal`) and uses `expect` (`handshake.rs`, `Session::seal`). The nonce is the counter, so a wrapped counter would reuse a nonce under the same key. The state is unreachable in practice at 2^64 records, but the code does not enforce it, and a debug build would panic instead of wrapping. There is no per-key record or byte limit and no key update.

**O6. Signature verification uses non-strict Ed25519.** `check_signature` calls `Verifier::verify` (as built at 2026-12-07: `verify_strict`, `check_signature`), and `verifying_key` uses `VerifyingKey::from_bytes` (`handshake.rs`, `verifying_key`, `check_signature`). `ed25519-dalek` offers `verify_strict`, which rejects small-order components and non-canonical encodings; the non-strict form does not. Class: malleability and weak-key acceptance. Pinned dials are unaffected because the pin compares bytes; unpinned dials and all responder-side verification accept any key that verifies.

**O7. Documentation understates the record layer.** `HANDSHAKE-REVIEW.md:144-145` says AAD is empty. The code authenticates the 8-byte counter as AAD on both seal and open (`handshake.rs`, `Session::seal`, `Session::open`) and the source comment says so (`handshake.rs`, `Session::seal`). A reviewer should use the code. The review document also says the pin is set "exactly once" (see O2) and lists 25 tests, which matches.

**O8. Stack copies of secrets are not wiped.** `shared` (`handshake.rs`, `Initiator::finish`, `Responder::accept_with_rng`) and the intermediate `i2r` and `r2i` arrays (`handshake.rs`, `Session::derive`) are plain stack arrays copied into `Session`; only `Session` and `Initiator.dk_bytes` are zeroised. `finish` rebuilds a `DecapsulationKey` from `dk_bytes` (`handshake.rs`, `Initiator::finish`). Undetermined whether `ml-kem` 0.2.3 zeroises `DecapsulationKey` and the shared secret on drop; the crate source was not read.

> Still undetermined (2026-12-08): the `ml-kem` 0.2.3 source is not in the checkout or the local cargo registry, so what its `DecapsulationKey` and shared-secret types do on drop was not read. `Cargo.lock` lists no `zeroize` among the dependencies of `ml-kem` 0.2.3 (only `hybrid-array`, `kem`, `rand_core`, `sha3`), which suggests the crate's optional zeroize support is not compiled in this workspace. Reading the 0.2.3 source from crates.io (the `Drop` impls and the `zeroize` feature) would establish it.

**O9. Native `ProtocolHandler` encryption has no replay or order protection and no key exchange.** Per-message random 96-bit nonces, no AAD and no counter (`lib.rs:77-81, 1620-1631, 2583-2592`). Plain AES mode accepts replays and reordering; random nonces under one long-lived key are limited to about 2^32 messages by the usual bound, which the code does not track. The header, including the version byte and filler, is outside the AEAD and is not checked on read (`lib.rs:1927-1956`). Compression happens before encryption, which the source notes as a known leak (`lib.rs:1651-1654`). None of this is on a production path today (section 4.7); it matters if it is enabled.

**O10. The signed envelope omits routing fields and uses non-canonical JSON.** *Resolved as of 2026-11-21: signature v3 covers the domain string, `id`, `from`, `to`, the timestamp and the payload as one deterministic CBOR array (`ttl` and `hops` stay unsigned by design). The original finding follows.* `signature_data` signs `id ‖ from ‖ serde_json(payload)` and not `to`, `ttl`, `hops` or `timestamp` (`mesh.rs` (no longer present as of 2026-12-07)), though the field comment says the signature covers `to` (`mesh.rs`, `MeshEnvelope::signature`). When `serde_json::to_vec(payload)` fails, the `if let Ok` skips the payload and the signature covers the first two fields only (`mesh.rs` (no longer present as of 2026-12-07)). JSON serialisation of `serde_json::Value` map ordering depends on crate features. This is above layer 1 but determines what the channel's plaintext authenticates. Application RPC copes by signing `recipient` and `recipient_key` inside the payload (`mesh.rs`, `ApplicationMessage`).

**O11. Unbounded allocation on the native QUIC receive path.** `SpineConnection::recv` over QUIC reads a u32 little-endian length and calls `vec![0u8; len]` without comparing with `MAX_TRANSPORT_FRAME_BYTES` (`lib.rs:2494-2500`). The TCP branches enforce 16 MiB (`lib.rs:2688-2691`). Class: peer-controlled allocation size.

**O12. Decompression without output bound in the transport `Frame` layer.** `Frame::decompress` uses `zstd::decode_all` and LZ4 size-prepended decode with no limit (`spine-transport/src/lib.rs:441-455`). The native wire layer uses a bounded decoder (`wire.rs:68-78`). Layer C is not used by the native server today.

**O13. Peer-controlled arithmetic in the stream crate.** `send_window += increment` on a `u32` from a received `WindowUpdate` (`multiplex.rs:244`) can overflow; in a release build it wraps, in a debug build it panics. The window is not used to limit sending (section 5.2), so the practical effect is a panic in debug builds.

**O14. Pinned changes do not evict WS and QUIC pooled connections.** `WsNameTransport::set_identity` and `QuicNameTransport::set_identity` only insert (`mesh_ws.rs`, `WsNameTransport::set_identity`, `mesh_quic.rs`, `QuicNameTransport::set_identity`), whereas TCP closes the pooled connection on a changed pin (`mesh_tcp.rs`, `TcpNameTransport::set_identity`). These transports are not used in production wiring.

## 11. Undetermined

| Item | File or files searched | Reason |
| --- | --- | --- |
| Whether any code re-dials or recycles a mesh connection on a schedule, which would be the only rekey | `src/spine-mesh/src/mesh_tcp.rs`, `src/spine-core/src/namespace.rs` | Found only idle and frame timeouts and eviction on address or pin change |
| Whether a native client can re-attach to a detached session id after reconnecting | `src/spine-core/src/main.rs` | Session leases exist; no resume message found |
| Whether `ml-kem` 0.2.3 wipes `DecapsulationKey` and shared secrets on drop | not read (external crate) | Source not in the repository |
| Which published Noise hybrid or KEM extension to target | none | No document in the repository names one |
| Whether the tests listed in section 6 pass at HEAD | `build_completion_final_tests.log` | The log is older than HEAD; cargo was not run for this document |
| Whether `load_or_create_key` sets restrictive file permissions on the identity seed | `src/spine-core/src/namespace.rs` (lines 287-326 not read in detail) | `CRYPTO_REVIEW_PACKET.md:17` lists key storage as a review item |
| Whether mesh `from` (an `AgentId`) is checked against the authenticated session for non-application envelopes in any handler | `src/spine-mesh/src/naming_mesh.rs`, `mesh_tcp.rs` `pump` | Only the `Application` branch compares sender key and authenticated peer |

> Section 11 notes, 2026-12-08, in the order of the table.
> 1. Resolved: no scheduled re-dial or recycle; connections are dropped on a changed address or pin, a failed send, a closed path, or a referral that proved another key (`src/spine-mesh/src/mesh_tcp.rs` `TcpNameTransport::evict`; test `an_evicted_connection_is_re_dialed_transparently`).
> 2. Resolved: no. Sessions are created per connection with a new UUID and no command carries a session id (`src/spine-core/src/main.rs` `AppState::create_session`); `import_session` exists only under the `research` feature and is cluster-driven.
> 3. Resolved (2026-12-16): inspected `ml-kem` 0.2.3 (`src/kem.rs`, `Cargo.toml`). `DecapsulationKey` implements `Drop` (zeroizing `dk_pke` and `z`) and `ZeroizeOnDrop` only behind `#[cfg(feature = "zeroize")]`, which `spine-session` had not enabled. Enabled `ml-kem = { version = "0.2", features = ["zeroize"] }` in `src/spine-session/Cargo.toml` and `research/spine-crypto/Cargo.toml`, pinned by compile-time test `ml_kem_decapsulation_key_implements_zeroize_on_drop` (`src/spine-session/src/handshake.rs`).
> 4. Not a fact to establish: this is a decision; see the note in section 8.1. The code implements no published extension.
> 5. Resolved (2026-12-16): `spine-session` (27/27) and `spine-mesh` (289/289) pass at HEAD; full workspace runs are verified in CI on PR #49.
> 6. Resolved: `load_or_create_key` creates a new key file with `create_new` and, on Unix, mode `0600`; an existing file is not changed, and on Unix it draws a warning if any group or other permission bit is set (`warn_if_key_is_exposed`, `key_file_is_exposed`). On other platforms no mode is set and the file inherits its directory's access list. The seed, the hex text read and the hex text written are held in `Zeroizing`. Test: `a_new_key_file_is_private_and_a_wider_one_is_detected` (Unix only). (`src/spine-core/src/namespace.rs` `load_or_create_key`.)
> 7. Resolved: yes in three of the five name handlers, not in the other two. `NameResolveResponse` is absorbed only if `authenticate_sender` finds a key recorded for `envelope.from`, derived to that id, equal to the connection's authenticated key and verifying the envelope signature; `NameHello` and `NameHelloAck` must carry the connection's key and an `envelope.from` derived from it. `NameResolveRequest` is answered without checking `from` (it only addresses the reply), and `NameAnnounce` deliberately never consults it (the record is self-certifying). `Application` envelopes are checked in `pump` and in `handle_envelope_from_peer`. Tests: `a_response_is_absorbed_only_from_the_peer_that_was_asked`, `a_hello_or_ack_must_carry_the_key_of_its_connection`, `an_application_request_is_bound_to_its_sender`. (`src/spine-mesh/src/naming_mesh.rs` `MeshNameResolver::handle_envelope_from_peer`, `authenticate_sender`; `src/spine-mesh/src/mesh_tcp.rs` `pump`.)

Status 2026-12-16: 7 entries; 6 resolved, 1 decision, 0 undetermined.

## 12. Stage 8 normative update (`spine-mesh-noise-v2\0`, provisional)

Provisional: every design choice in this section is the owner's to overturn and remains subject to independent cryptographic review (`HANDSHAKE-REVIEW.md`, `docs/CRYPTO_REVIEW_PACKET.md`).

### 12.1 Provisional decisions

- **P73 — Hybrid Noise XX-style mesh handshake (`spine-mesh-noise-v2\0`).** Replaces the 2-message ML-KEM-only `spine-mesh-hs-v1` handshake with a 3-message Noise XX-style hybrid handshake combining ephemeral X25519 (RFC 7748, constant-time all-zero small-order rejection) and ephemeral ML-KEM-768 (FIPS 203, `zeroize` feature enabled), authenticated by strict Ed25519 signatures over canonical (`y < 2^255 - 19`) public keys (`src/spine-session/src/handshake.rs`). Both identities are encrypted under the hybrid ephemeral secret (closing O4); Message 3 carries a constant-time 32-byte key confirmation tag bound to responder freshness (closing O3 / Msg 1 replay); directional traffic keys ratchet deterministically via HKDF-SHA256 every `2^20` frames (`DEFAULT_REKEY_INTERVAL`, plus explicit `rekey_tx`/`rekey_rx`, closing O5); all 11 protocol domain constants end in `\0` and are registered in `src/spine-core/tests/domains.rs` (closing the P61 exception). Deterministic golden vector pinned in `docs/spec/01-session.vectors.json`.
- **P74 — RFC 5705 TLS 1.3 channel binding and connect-to-a-key over QUIC without a CA.** `QuicNameTransport` and `QuicListener` (`src/spine-mesh/src/mesh_quic.rs`) export a 32-byte RFC 5705 TLS 1.3 keying material value (`EXPORTER-spine-mesh-v2`) and pass it as the Noise XX prologue, closing O1. `QuicEndpointBuilder::client_config_for_key_pinned` (`src/spine-protocol/src/lib.rs`) verifies TLS 1.3 handshake signatures cryptographically while deferring peer identity authorization to the channel-bound Noise XX handshake, enabling `QuicNameTransport::connect_to_key(addr, expected_key)` directly against a `did:` key without a CA. On native client connections (`spine-protocol`, `spine-agent`, `spine-core`), TLS and QUIC listeners export `EXPORTER-spine-wire-v1` and bind `IDENTIFY.channel` to it (`Identify::sign_with_channel`, `Identify::verify_with_channel`, `Connection::set_channel_binding`).
- **P75 — Key-pinned encrypted Application RPC over WebSocket and pooled pin eviction.** `WsNameTransport` (`src/spine-mesh/src/mesh_ws.rs`) admits `MeshPayload::Application` over `Security::Encrypted` connections pinned to `message.recipient_key` (plaintext and unpinned bootstrap continue to refuse). Changing an expected identity via `set_identity` now evicts any pooled connection on both `WsNameTransport` and `QuicNameTransport` (closing O14).
- **P76 — Native stream controller and updated Tamarin model.** `spine-stream` fixes `DeadlineQueue::prune_missed` to return expired messages and adds `NativeStreamController` + `StreamResumeToken` (`src/spine-stream/src/wire.rs`) bridging `FlowController` windowed backpressure, priority scheduling, cooperative `StreamCancel` -> `StreamEnd(Cancelled)`, and sequence/offset resumption onto `spine-protocol` `STREAM_*` frames. `formal/tamarin/SpineKeyExchange.spthy` is updated to model `spine-mesh-noise-v2\0` (an earlier version of this line named the suite `Noise_XX_X25519_MLKEM768_AESGCM_SHA256`, which is not a published Noise pattern and does not describe the protocol) with channel binding, Msg 3 confirmation, and HKDF ratcheting (note of 2026-12-18: the earlier text here said `tamarin-prover` was not run locally; `formal/tamarin/README.md` records a run on 2026-12-17 with Tamarin Prover 1.12.0 and Maude 3.4, 8 lemmas verified for the model, and CI job `formal-tamarin` runs it on every PR).

> Note 2026-12-18 on section 12. (1) Naming: P73 and P74 say "Noise XX-style" and "Noise XX". The handshake is a SIGMA-I style signed exchange with a Noise-like symmetric state. It has no static Diffie-Hellman key and no `s`, `es` or `se` token, so it is not the Noise XX pattern, and published analyses of Noise XX do not transfer to it. The label `spine-mesh-noise-v2\0` is on the wire and is unchanged. (2) This section lists decisions. It gives no message layout and no key schedule; for those read `HANDSHAKE-REVIEW.md` section 3 and `src/spine-session/src/handshake.rs`. (3) "Deterministic golden vector pinned in `docs/spec/01-session.vectors.json`" in P73 is a regression pin produced and checked by one test; see the note after the table in section 9.
