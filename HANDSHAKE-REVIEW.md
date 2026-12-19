# SPINE mesh handshake — review package (`spine-mesh-noise-v2\0`)

A self-contained description of the deployed `spine-mesh-noise-v2\0` handshake,
written so an independent cryptographer can audit the construction and compare
it line-by-line against `src/spine-session/src/handshake.rs` (3.0.0 release
candidate, branch `completion/agent-web`).

Updated 2026-12-18 against `src/spine-session/src/handshake.rs` at `babffca`
(replacing the earlier `spine-mesh-hs-v1` 2-message ML-KEM-only description;
legacy `v1` peers are rejected with `HandshakeError::WrongProtocol`).

**What is being asked:** whether the construction below delivers the properties
claimed in §4, whether the concessions and subtle implementation points in §5
are complete, and whether the Rust implementation in `src/spine-session`
faithfully implements the protocol and its symbolic Tamarin Prover model
(`formal/tamarin/SpineKeyExchange.spthy`).

---

## 1. Setting and threat model

SPINE is an agent-to-agent mesh. Peers exchange **individually signed
envelopes** (`spine-mesh-envelope-v3\0` over deterministic CBOR) carrying DHT
name-resolution traffic ("resolve `spine://did:…`", "who provides
`web.search`", signed name records, and succession logs) as well as signed
recipient-bound `Application` RPCs.

Because envelopes and name records are independently signed, transport
encryption is **not** the sole basis for payload integrity. What the transport
must provide is *confidentiality* of metadata (which names and capabilities an
agent resolves), *peer identity hiding* against passive wire observers, *mutual
authentication* against pinned or self-certifying node identities, and *channel
binding* when nested inside TLS 1.3 / QUIC.

Assumed adversary:

- **Passive**: records all traffic; may later compromise long-term Ed25519
  signing keys (harvest-now-decrypt-later, including a future quantum adversary
  against classical DH) OR break one of the two KEM/DH primitives (hybrid
  confidentiality).
- **Active**: injects, replays, reorders, drops, or splices messages across
  sessions or TLS channels; may impersonate an address or submit small-order
  points / non-canonical encodings.
- **Not assumed**: compromise of a live endpoint's memory, or of the OS CSPRNG.

Each node holds one long-term Ed25519 keypair. That key is simultaneously the
node's transport authentication key, its 256-bit DHT keyspace position, the
input to its derived `AgentId` (`SHA-256("spine-agent-id-v1\0" || pk)[..16]`),
and the authority half of every `did:` name it publishes.

## 2. Primitives

| Role | Primitive | Crate / configuration |
| --- | --- | --- |
| Classical DH | Ephemeral X25519 (RFC 7748) | `curve25519-dalek 5` (`MontgomeryPoint::mul_clamped`, `subtle::ConstantTimeEq` all-zero shared-secret rejection) |
| Post-quantum KEM | Ephemeral ML-KEM-768 (FIPS 203) | `ml-kem 0.2` with `features = ["zeroize"]` (`ZeroizeOnDrop` verified by unit test) |
| Signatures | Ed25519 | `ed25519-dalek 3` (`verify_strict` + RFC 8032 §5.1.3 canonical `y < 2^255 - 19` check) |
| KDF | HKDF-SHA-256 | `hkdf 0.12` |
| AEAD | AES-256-GCM | `aes-gcm 0.10` |
| Transcript hash | SHA-256 | `sha2 0.10` |
| Randomness | OS CSPRNG | `rand 0.8` `OsRng` (deterministic `_with_rng*` seams require `CryptoRng` and are test-only) |

Key exchange is a **hybrid** of ephemeral X25519 and ephemeral ML-KEM-768.
Authentication is classical Ed25519 only (see §5).

## 3. The protocol (`spine-mesh-noise-v2\0`)

Three messages (Noise XX-style transcript pattern). `‖` is concatenation. Every
wire field is prefixed with a `u16` big-endian length; every handshake message
is capped at `MAX_HANDSHAKE_BYTES = 4096` bytes before field parsing. Every
`MixHash(x)` hashes `h ‖ u32_be(|x|) ‖ x`.

### Domain labels (all NUL-terminated, mutually prefix-free)

```text
PROTOCOL_LABEL       = "spine-mesh-noise-v2\0"
DOMAIN_MIX_KEY       = "spine-session-mixkey-v2\0"
DOMAIN_RESP_SIG      = "spine-session-resp-sig-v2\0"
DOMAIN_INIT_SIG      = "spine-session-init-sig-v2\0"
DOMAIN_MSG3_KEY      = "spine-session-msg3-v2\0"
DOMAIN_CONFIRM       = "spine-session-confirm-v2\0"
DOMAIN_INFO_I2R      = "spine-session-i2r-v2\0"
DOMAIN_INFO_R2I      = "spine-session-r2i-v2\0"
DOMAIN_INFO_EXPORTER = "spine-session-exporter-root-v2\0"
DOMAIN_REKEY         = "spine-session-rekey-v2\0"
DOMAIN_EXPORT        = "spine-session-export-v2\0"
```

### Message flow (`handshake.rs`)

```text
Initialization (both sides, given optional channel_context — e.g., 32-byte
RFC 5705 TLS 1.3 exporter "EXPORTER-spine-mesh-v2" over QUIC, or "" on TCP/WS):
  h_0  = SHA-256(PROTOCOL_LABEL ‖ u32_be(|channel_context|) ‖ channel_context)
  ck_0 = h_0

Initiator I (long-term signing key sk_I, public id_I)
Responder R (long-term signing key sk_R, public id_R)

--- Message 1 (1,243 bytes; carries NO initiator identity) ---
I: e_i ← OsRng(32);  E_i = X25519(e_i, basepoint)         [32 B]
   (dk, ek) ← ML-KEM-768.KeyGen(OsRng)                    [ek: 1184 B]
   msg1 = field(PROTOCOL_LABEL) ‖ field(E_i) ‖ field(ek)
   h ← MixHash(msg1)
   I → R: msg1

--- Message 2 (1,260 bytes; hides responder identity & signature) ---
R: parse msg1; require label = PROTOCOL_LABEL, |E_i| = 32, |ek| = 1184, no trailing bytes
   h ← MixHash(msg1)
   e_r ← OsRng(32);  E_r = X25519(e_r, basepoint)         [32 B]
   x_ss = X25519(e_r, E_i);  wipe e_r
   if is_all_zero_ct(x_ss) → abort WeakKey
   (ct, pq_ss) ← ML-KEM-768.Encaps(ek, OsRng)             [ct: 1088 B, pq_ss: 32 B]
   h ← MixHash(E_r);  h ← MixHash(ct)
   (ck, k2) = HKDF-SHA256(salt = ck, ikm = x_ss ‖ pq_ss).Expand(DOMAIN_MIX_KEY, 64)
   wipe x_ss, hybrid_ikm
   sig_r = Ed25519.Sign(sk_R, DOMAIN_RESP_SIG ‖ h ‖ id_R) [64 B]
   enc_r = AES-256-GCM(k2, nonce = 0^96, aad = h, pt = id_R ‖ sig_r)   [112 B]
   wipe k2, plaintext
   h ← MixHash(enc_r)
   (ck, k3) = HKDF-SHA256(salt = ck, ikm = DOMAIN_MSG3_KEY).Expand(DOMAIN_MIX_KEY, 64)
   expected_confirm = HKDF-SHA256(salt = h, ikm = ck).Expand(DOMAIN_CONFIRM, 32)
   msg2 = field(PROTOCOL_LABEL) ‖ field(E_r) ‖ field(ct) ‖ field(enc_r)
   R → I: msg2

--- Message 3 (167 bytes; hides initiator identity, signature & confirmation tag) ---
I: parse msg2; require label = PROTOCOL_LABEL, |E_r| = 32, |ct| = 1088, |enc_r| = 112
   h ← MixHash(E_r);  h ← MixHash(ct)
   x_ss = X25519(e_i, E_r)
   if is_all_zero_ct(x_ss) → abort WeakKey
   pq_ss = ML-KEM-768.Decaps(dk, ct)
   (ck, k2) = HKDF-SHA256(salt = ck, ikm = x_ss ‖ pq_ss).Expand(DOMAIN_MIX_KEY, 64)
   h_before_resp = h
   id_R ‖ sig_r = AES-256-GCM.Open(k2, nonce = 0^96, aad = h_before_resp, ct = enc_r)
   h ← MixHash(enc_r)
   if expected_peer is set and id_R ≠ expected_peer → abort WrongPeer
   require is_canonical_ed25519(id_R) and Ed25519.verify_strict(id_R, DOMAIN_RESP_SIG ‖ h_before_resp ‖ id_R, sig_r)
   (ck, k3) = HKDF-SHA256(salt = ck, ikm = DOMAIN_MSG3_KEY).Expand(DOMAIN_MIX_KEY, 64)
   confirm_i = HKDF-SHA256(salt = h, ikm = ck).Expand(DOMAIN_CONFIRM, 32)
   sig_i = Ed25519.Sign(sk_I, DOMAIN_INIT_SIG ‖ h ‖ id_I)
   enc_i = AES-256-GCM(k3, nonce = 0^96, aad = h, pt = id_I ‖ sig_i ‖ confirm_i) [144 B]
   h ← MixHash(enc_i)
   msg3 = field(PROTOCOL_LABEL) ‖ field(enc_i)
   I → R: msg3

R: parse msg3; require label = PROTOCOL_LABEL, |enc_i| = 144, no trailing bytes
   h_before_init = h
   id_I ‖ sig_i ‖ confirm_i = AES-256-GCM.Open(k3, nonce = 0^96, aad = h_before_init, ct = enc_i)
   h ← MixHash(enc_i)
   if !eq_ct(confirm_i, expected_confirm) → abort KeyConfirmationFailed
   if expected_initiator is set and id_I ≠ expected_initiator → abort WrongPeer
   require is_canonical_ed25519(id_I) and Ed25519.verify_strict(id_I, DOMAIN_INIT_SIG ‖ h_before_init ‖ id_I, sig_i)

--- Session key split (both sides) ---
   PRK = HKDF-Extract(salt = h, ikm = ck)
   k_i2r           = HKDF-Expand(PRK, DOMAIN_INFO_I2R, 32)
   k_r2i           = HKDF-Expand(PRK, DOMAIN_INFO_R2I, 32)
   exporter_secret = HKDF-Expand(PRK, DOMAIN_INFO_EXPORTER, 32)
```

Total handshake bytes on the wire: `1,243 + 1,260 + 167 = 2,670` bytes across 3
messages (1.5 RTT before initiator's first encrypted frame).

### Record layer and forward-secret ratcheting (`Session::seal`, `Session::open`)

- Separate directional 256-bit keys (`k_i2r`, `k_r2i`) and strict sequential
  `u64` counters (`tx_counter`, `rx_counter`, starting at `0`).
- Frame format: `counter (8 B BE) ‖ AES-256-GCM(key, nonce = 0x00000000 ‖ counter, aad = counter, pt)`.
- Counter exhaustion at `u64::MAX` returns `HandshakeError::CounterExhausted`
  without wrapping (`checked_add(1)`).
- **Forward-secret ratcheting**: whenever `counter > 0 && counter % rekey_interval == 0`
  (default `DEFAULT_REKEY_INTERVAL = 2^20`), the directional key is replaced via
  `HKDF-SHA256(salt = DOMAIN_REKEY, ikm = old_key).Expand(u64_be(epoch), 32)`
  and `old_key` is zeroized immediately. On `open`, a candidate ratcheted key is
  used to decrypt first and committed only on AEAD authentication success, so an
  invalid frame at a ratchet boundary cannot desynchronize `rx_key` or `rx_epoch`.
- **Exporter**: `Session::export_keying_material(label, context, out)` derives
  channel-bound secrets from `HKDF-SHA256(salt = handshake_hash, ikm = exporter_secret)`
  with length-prefixed `DOMAIN_EXPORT ‖ u32_be(|label|) ‖ label ‖ u32_be(|context|) ‖ context`.

## 4. Properties claimed (and symbolic verification status)

1. **Hybrid confidentiality & forward secrecy**: traffic remains confidential
   against a passive or active adversary even if both long-term Ed25519 keys are
   later compromised, and even if **either** classical X25519 **or** ML-KEM-768
   is broken (as long as the other holds).
2. **Mutual authentication & injective agreement**: `sig_r` commits to `E_i`,
   `ek`, `E_r`, `ct`, and `channel_context`; `sig_i` and `confirm_i` commit to
   the full transcript including `enc_r`. Replaying `msg1` cannot complete a
   session without holding `e_i` and `dk`.
3. **Peer identity hiding**: neither `id_I` nor `id_R` (nor their signatures)
   appears in cleartext on the wire; a passive observer cannot identify either
   peer from handshake messages.
4. **Channel binding**: over QUIC (`mesh_quic.rs`), both sides supply the
   32-byte RFC 5705 TLS 1.3 exporter (`EXPORTER-spine-mesh-v2`) as
   `channel_context`, preventing cross-channel handshake splicing by a TLS
   interceptor.
5. **Post-ratchet forward secrecy**: compromising a ratcheted directional key at
   epoch `n` does not reveal keys from prior epochs `< n`.
6. **Strict canonical signature & key validation**: `is_canonical_ed25519`
   rejects non-canonical `y >= 2^255 - 19` encodings; `verify_strict` rejects
   small-order keys and malleable signatures; `is_all_zero_ct` rejects
   small-order X25519 points.

**Symbolic proof (`formal/tamarin/SpineKeyExchange.spthy`):** machine-checked
with **Tamarin Prover 1.12.0 + Maude 3.4** (`0` wellformedness warnings, **8/8
lemmas verified**: `executable`, `initiator_agreement_on_responder`,
`responder_injective_agreement`, `session_key_pfs`,
`hybrid_classical_compromise_secrecy`, `hybrid_pq_compromise_secrecy`,
`ratchet_origin`, `ratchet_key_secrecy`), enforced on every PR in CI job
`formal-tamarin`. Symbolic verification checks the abstract Dolev-Yao protocol
logic and does **not** prove side-channel resistance, computational tightness,
or bug-free Rust implementation.

**Deterministic golden vectors:** `docs/spec/01-session.vectors.json` pins
`msg1`/`msg2`/`msg3` SHA-256 digests, `handshake_hash`, exporter output, and
`frame0` ciphertext (`handshake.rs::tests::deterministic_handshake_matches_pinned_vector`).

## 5. Known concessions and review questions

1. **Authentication is classical (Ed25519) only.** Confidentiality is hybrid
   classical + PQ (X25519 + ML-KEM-768), but authentication relies on Ed25519.
   A cryptographically relevant quantum adversary could impersonate an endpoint
   live, though not decrypt previously captured sessions.
2. **Responder DoS work on Msg 1 (pre-authentication).** Because Msg 1 hides the
   initiator's identity, an unauthenticated peer can send a valid-looking Msg 1
   and force the responder to perform one X25519 scalar multiplication, one
   ML-KEM-768 encapsulation, one Ed25519 signature, and hold a `ResponderPending`
   slot until the handshake timeout. Transport connection semaphores and
   handshake deadlines bound concurrency (`mesh_tcp.rs` / `mesh_ws.rs` /
   `mesh_quic.rs`). **Review question:** is a stateless cookie or puzzle needed
   under Internet-exposed deployments?
3. **Active identity disclosure to responder / initiator.** Noise XX hides
   `id_R` from passive observers, not from an active initiator (who receives
   `enc_r` before proving `id_I`). Conversely, `id_I` is hidden from both
   passive observers and unauthenticated active responders (only the peer holding
   the expected `id_R` receives Msg 3 when `expected_peer` is pinned).
4. **No ciphersuite negotiation.** `PROTOCOL_LABEL` is matched for exact
   equality (`WrongProtocol` otherwise), avoiding downgrade negotiation at the
   cost of requiring coordinated protocol label bumps (`v2` -> `v3`) for future
   suite migrations.
5. **Single Ed25519 key across three domains.** One node key signs name records
   (`spine-name-record-v2\0`), mesh envelopes (`spine-mesh-envelope-v3\0`), and
   session transcripts (`spine-session-resp-sig-v2\0` / `spine-session-init-sig-v2\0`).
   All domain labels are distinct and NUL-terminated, but key compromise affects
   all three layers simultaneously.
6. **Unpinned first contact for bare seed addresses (TOFU).** A seed configured
   without an explicit `[namespace.seed_keys]` entry passes `expected_peer = None`
   on its first dial in a process and pins the key in memory (`PinBook`); every
   subsequent dial, referral, and `Application` RPC passes `Some(&expected_key)`
   and aborts with `NameMeshError::PinMismatch` on mismatch. Pins are in-memory
   only and reset across restarts.
7. **Implementation details to inspect specifically:**
   - `Initiator` stores `dk_bytes: Vec<u8>` (zeroized on drop via `ZeroizeOnDrop`)
     and reconstructs `DecapsulationKey` in `respond`; `mlkem_ss`, `resp_plain`,
     and `init_plain` (containing `confirm_i`) are explicitly zeroized on every
     return path (`2c2f9df`); check whether any intermediate stack copies
     survive beyond `zeroize`.
   - `MAX_CHANNEL_CONTEXT_BYTES = 256` is enforced by
     `Responder::accept_with_rng_and_context` and
     `Initiator::try_start_with_context` (`2c2f9df`, returning
     `HandshakeError::Malformed` past 256 bytes). The mesh dial path
     (`client_handshake_with_context` in `spine-mesh`) calls the checked
     entry point and sends nothing when it refuses; the infallible
     `Initiator::start_with_context` remains public and has no caller in the
     stack crates.
   - `is_all_zero_ct` and `eq_ct` use `subtle::ConstantTimeEq` compiler barriers
     (`2c2f9df`).
   - `Session::seal` / `Session::open` uses only the 8-byte counter as AEAD AAD
     (directions are separated by distinct keys `k_i2r` / `k_r2i`, and frame
     boundaries come from the outer length-prefixed framing).
   - `ResponderPending::finish` checks `eq_ct(&confirm, &expected_confirm)`
     after `decrypt_and_hash` already authenticated `enc_i` with `k3` and AAD
     `h_before_init`; verify there is no oracle or error-distinguishing leak
     between `BadFrame`, `KeyConfirmationFailed`, `WrongPeer`, and `BadSignature`.

## 6. Historical defect (Phase 42) and what it says about where to look

Until Phase 42 the legacy v1 handshake generated ephemeral keys from
`StdRng::seed_from_u64(counter)`, making every Nth connection reuse the same
ephemeral keypair while passing a test that only checked two different constant
seeds differed. The deployed v2 handshake draws randomness strictly from
`OsRng` on production entry points (`start`, `start_with_context`, `accept`,
`accept_with_context`), keeping `_with_rng*` bounded on `CryptoRng` for
deterministic vector tests. Reviewers should pay special attention to primitive
inputs, zeroization boundaries, and transport-level pin/channel-binding wiring.

## 7. Where to look in the code

| Concern | Location |
| --- | --- |
| Noise XX hybrid state machine, domain labels, AEAD & ratcheting | `src/spine-session/src/handshake.rs` |
| Deterministic golden vectors | `docs/spec/01-session.vectors.json`, `handshake.rs` (`deterministic_handshake_matches_pinned_vector`) |
| Machine-checked Tamarin Prover 1.12.0 model | `formal/tamarin/SpineKeyExchange.spthy`, `formal/tamarin/README.md` |
| TCP / WS / QUIC transport integration, `PinBook`, `EXPORTER-spine-mesh-v2` | `src/spine-mesh/src/mesh_tcp.rs`, `mesh_ws.rs`, `mesh_quic.rs` |
| Native `IDENTIFY` RFC 5705 channel binding (`EXPORTER-spine-wire-v1`) | `src/spine-protocol/src/native.rs`, `src/spine-core/src/main.rs`, `src/spine-core/src/tls.rs` |
| Signed mesh envelope v3 CBOR signing (`spine-mesh-envelope-v3\0`) | `src/spine-mesh/src/mesh.rs` (`MeshNode::signature_data`) |
| Companion review checklist & deployment boundary | `docs/CRYPTO_REVIEW_PACKET.md`, `THREAT_MODEL.md`, `SECURITY_AUDIT.md` |

## 8. Status

Symbolically verified in Tamarin Prover 1.12.0 (`8/8` lemmas, gated in CI
`formal-tamarin`), **not yet independently reviewed by an external
cryptographer**. By owner policy, `[authority] mode = "off"` remains the
default and `HELLO_ACK` remains unsigned until external cryptographic review of
this implementation completes.
