# SPINE mesh handshake — review package

A self-contained description of the `spine-mesh-hs-v2` handshake, written so a
cryptographer can review it without reading the codebase. Implementation:
`src/spine-session/src/handshake.rs`.

**Version 2, 2026-12-03.** The handshake moved onto IronCrypto with CNSA 2.0
as the default: MLKEM1024-P384 instead of ML-KEM-768 alone, ECDSA P-384
authentication (Ed25519 still verified and reported), SHA-384 and
HKDF-SHA-384. Version 1 (`spine-mesh-hs-v1`) is answered only under an
explicit compatibility setting (§3.1). Sections 2, 3 and 7 describe version 2;
the concessions in §5 are unchanged unless marked.

Corrected 2026-11-20 against the source at 3d58059; file paths updated after the handshake moved to `spine-session` and the mesh to `spine-mesh`. Line numbers are as of 3d58059 and may have shifted.

**What is being asked:** whether the construction below delivers the properties
claimed in §4, and whether the concessions in §5 are the only ones.

---

## 1. Setting and threat model

SPINE is an agent-to-agent mesh. Peers exchange **individually signed
envelopes** carrying DHT name-resolution traffic: "resolve `spine://did:…`",
"who provides `web.search`", and signed name records in reply.

Because every payload is independently signed and verifiable, the transport is
**not** the basis for payload integrity. What the transport must provide is
*confidentiality*, and the reason is specific: a passive observer of resolution
traffic learns which names an agent resolves and which capabilities it hunts
for, which is a direct read on what the agent is doing. Metadata is the asset.

Assumed adversary:

- **Passive**: records all traffic; may later compromise long-term keys.
- **Active**: injects, replays, reorders, and drops; may impersonate an address.
- **Not assumed**: compromise of a live endpoint's memory, or of the OS CSPRNG.

Each node holds one long-term mesh signing key: ECDSA P-384 for new keys
(`MeshKey::generate`), Ed25519 for existing ones. The mesh daemon still passes
the node's Ed25519 key, because node keys have not moved yet. That key is not
only a transport credential — the same public key is the node's position in the 256-bit DHT
keyspace and the authority half of every name it publishes. "The peer I dialed",
"the node responsible for this key", and "the peer whose records I trust" are
intended to be one fact rather than three.

## 2. Primitives

Every primitive is IronCrypto's, through `spine-iron`. SPINE writes no
combiner of its own.

| Role | Default | Named fallback |
|---|---|---|
| KEM | MLKEM1024-P384: ML-KEM-1024 (FIPS 203) + ECDH P-384, SHA3-256 combiner per draft-irtf-cfrg-concrete-hybrid-kems, `ic_hpke::mlkem1024_p384` | X-Wing (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem), `ic_hpke::xwing`, only for a peer that cannot use P-384 |
| Signatures | ECDSA P-384 with SHA-384, `ic-ec` through the IronKeys `Signer` interface (`spine_iron::keys`); verification refuses high-s | Ed25519, `ic-ec`, strict verification, for existing mesh keys |
| KDF | HKDF-SHA-384, `ic-kdf` | |
| AEAD | AES-256-GCM, `ic-cipher` | |
| Transcript hash | SHA-384, `ic-hash` | |
| Randomness | IronCrypto's OS-seeded DRBG (`ic_drbg::Rng::from_os`) | |

The KEM is a hybrid: the session key stays secret while either ML-KEM or the
elliptic-curve half does. Authentication is classical (ECDSA P-384 or
Ed25519) and therefore not itself post-quantum; see §5. RustCrypto's `ml-kem`
and `aes-gcm` are gone from the default build, and
`src/spine-iron/tests/dependency_graph.rs` fails if either comes back.

## 3. The protocol

Two messages. `‖` is concatenation. Every wire field is `u16` big-endian
length-prefixed; messages are capped at 4096 bytes, checked before allocation.

```
Constants
  PROTOCOL_LABEL   = "spine-mesh-hs-v2"
  LABEL_INITIATOR  = "spine-mesh-hs-v2/initiator"
  LABEL_RESPONDER  = "spine-mesh-hs-v2/responder"
  INFO_I2R         = "spine-mesh-v2-i2r"
  INFO_R2I         = "spine-mesh-v2-r2i"
  suite            = 0x01 MLKEM1024-P384 | 0x02 X-Wing          (one byte)
  alg              = 0x01 ECDSA-P384-SHA384 | 0x02 Ed25519     (one byte)
  pk               = 49-byte SEC1 compressed P-384 key | 32-byte Ed25519 key
  id(pk)           = the Ed25519 key itself, or
                     SHA-256("spine-mesh-p384-id-v1" 0x00 ‖ pk) for P-384

Initiator I (long-term signing key sk_I, public pk_I)
Responder R (long-term signing key sk_R, public pk_R)

I: (seed, ek) ← KEM[suite].GenerateKeyPair()         [IronCrypto DRBG]
   body1    =  PROTOCOL_LABEL ‖ suite ‖ ek ‖ alg_I ‖ pk_I   (field-framed)
   sig_I    ← Sign(sk_I, LABEL_INITIATOR ‖ body1)
   msg1     =  body1 ‖ sig_I
   I → R: msg1

R: parse msg1; no trailing bytes; require |ek| for the suite and |pk_I|,
   |sig_I| for alg_I; under cnsa2 require suite = MLKEM1024-P384 and
   alg_I = ECDSA-P384
   verify sig_I under pk_I over (LABEL_INITIATOR ‖ body1)
   (ct, ss) ← KEM[suite].Encapsulate(ek)             [IronCrypto DRBG]
   body2    =  PROTOCOL_LABEL ‖ ct ‖ alg_R ‖ pk_R
   sig_R    ← Sign(sk_R, LABEL_RESPONDER ‖ SHA-384(msg1) ‖ body2)
   msg2     =  body2 ‖ sig_R
   R → I: msg2

I: parse msg2; no trailing bytes; require |ct| for the suite; under cnsa2
   require alg_R = ECDSA-P384
   if a peer identity was pinned, require id(pk_R) = expected  (checked first)
   verify sig_R under pk_R over (LABEL_RESPONDER ‖ SHA-384(msg1) ‖ body2)
   ss ← KEM[suite].Decapsulate(seed, ct)

Both:
   HKDF-SHA-384(salt = SHA-384(msg1 ‖ msg2), ikm = ss)
     k_i2r = Expand(INFO_I2R, 32)
     k_r2i = Expand(INFO_R2I, 32)
```

The suite and both algorithm bytes are inside the signed bytes, and the
initiator alone chooses the suite: the responder accepts it or refuses, so
there is nothing to negotiate down. ECDSA signatures are 96 bytes, `r ‖ s`.

**Sizes.** MLKEM1024-P384 with P-384 keys: `msg1` 1840 bytes, `msg2` 1837.
X-Wing with P-384 keys: 1391 and 1292. Ed25519 authentication makes each
message 49 bytes shorter. (Version 1 was 1304 and 1208.)

**Reports.** Every session carries a `HandshakeReport` (version, KEM, whether
it is a hybrid, whether key establishment and cipher are the CNSA 2.0 choice,
the peer's signature algorithm) with one notice per shortfall: the X-Wing
fallback, Ed25519 authentication ("not quantum-safe"), version 1. The mesh
logs the notices; nothing in the report changes a message.

### 3.1 Version 1, for compatibility only

Version 1 is the construction this package described before 2026-12-03:
ML-KEM-768 alone, Ed25519, `msg1 = "spine-mesh-hs-v1" ‖ ek ‖ id_I ‖ sig_I`
with `sig_I` over `"spine-mesh-hs-v1/initiator" ‖ ek ‖ id_I`,
`msg2 = label ‖ ct ‖ id_R ‖ sig_R` with `sig_R` over
`"spine-mesh-hs-v1/responder" ‖ SHA-256(msg1) ‖ ct ‖ id_R`, and
HKDF-SHA-256(salt = SHA-256(msg1 ‖ msg2)) with infos `"spine-mesh-i2r"` and
`"spine-mesh-r2i"`. It now runs on IronCrypto (`ic-mlkem`, `ic-kdf`,
`ic-cipher`). A responder answers a version 1 hello only when
`HandshakePolicy::accept_legacy_v1` is set, never under the `cnsa2` profile,
and only with an Ed25519 key; every such session reports it. A test replays a
handshake recorded from the RustCrypto implementation, so the two interoperate
byte for byte. The default listener refuses version 1, and the daemon's dialer
speaks only version 2, so an old node reaches a new one only by dialing a
listener with compatibility switched on.

### Record layer

Each direction has its own key and its own 64-bit counter. Nonce = the 8-byte
big-endian counter left-padded into the 12-byte GCM nonce. The AAD is the
8-byte big-endian counter (`Session::seal`, `Session::open`); `open` also
requires the counter to equal the next expected value. Separate keys per
direction mean the two counters cannot collide, which is the failure mode that
makes GCM catastrophic rather than merely broken. The KEM seed (or version 1's
`dk`) and the session keys are held in IronCrypto's `Zeroizing` buffers,
wiped on drop. The record layer is the same in both versions.

## 4. Properties claimed

1. **Confidentiality against a passive adversary**, including one who later
   compromises either long-term key. `ss` is protected by an ephemeral hybrid
   KEM keypair that exists only for the connection; the long-term keys only ever
   sign.
2. **Forward secrecy**, on the same basis.
3. **Responder authentication**: `sig_R` covers `SHA-384(msg1)`, which commits
   to a freshly generated `ek`, so `msg2` cannot be replayed into another
   session. A dialer that pins `expected_peer` will not complete a handshake
   with any other identity.
4. **Initiator authentication (limited)**: `sig_I` covers
   `LABEL_INITIATOR ‖ body1` only: the suite, `ek` and the initiator's own key. It shows that the
   holder of `sk_I` signed that ephemeral key at some time; it does not cover
   the responder's identity or any responder-supplied value, so it is not bound
   to this responder or this moment. The responder records `id_I` as the peer
   identity (`Session::peer_identity`), used to bind the connection to a
   keyspace position. Liveness of the initiator is not demonstrated by the
   handshake itself (see no key confirmation, §5).
5. **Domain separation**: distinct labels for each signature and each derived
   key; a signature from one role cannot be replayed into the other.
6. **Strict signature verification**: ECDSA P-384 verification refuses
   high-s signatures. Ed25519 verification in the handshake, name records (`spine-name/src/record.rs:280`) and agent
   identities (`spine-mesh/src/identity.rs:126`) uses `verify_strict`
   (commit 3476769). `spine-agentic/src/swe.rs` was switched later the same day; an audit of
   the workspace found no other Ed25519 verification site and no other
   signature library.
7. **Key independence per connection** (see the test
   `separate_connections_derive_independent_keys`, and §6).

## 5. Known concessions

**`InitiatorHello` is replayable, and a replay commits responder state.** A
recorded `msg1` can be replayed to a responder, which will verify it, perform
the KEM encapsulation, sign and return `msg2`, and attach a secure session bound
to the claimed `id_I` (`mesh_tcp.rs:449-458`, `:1139-1148`; it holds a connection
permit until the connection closes). The responder never requires any message
under the session keys to finish. Without `dk` a replayer cannot derive
`k_i2r`/`k_r2i`, so it can neither read nor send a frame. Eliminating it needs a third message or a responder-supplied
nonce. **Review question:** is the resulting responder-side work a meaningful
DoS amplification, given one hybrid encapsulation plus one signature verification
and one signature per replayed hello?

**Authentication is classically secure only.** Confidentiality is
post-quantum (the ML-KEM half of the hybrid); the signatures are ECDSA P-384
or Ed25519. CNSA 2.0's quantum-resistant signature, ML-DSA-87, is not yet in
the handshake. A future quantum adversary
could impersonate a node going forward, but could not decrypt recorded traffic.
This was a deliberate ordering — recorded traffic is the harvest-now-decrypt-
later asset — but it is worth confirming.

**No key confirmation.** Neither side sends or checks a message under the
derived keys to complete the handshake; the responder cannot tell a live
initiator from a replayer until (and unless) a valid frame arrives.

**No identity hiding.** `msg1` and `msg2` are unencrypted, so `id_I`, `id_R`,
the ephemeral key, ciphertext and signatures are visible to a passive observer.
Only the record layer that follows is confidential.

**No rekeying.** The two directional keys are fixed for the life of the
session; there is no ratchet and no rekey message.

**No downgrade negotiation, by construction.** Updated 2026-12-03. The
initiator names one suite in signed bytes and the responder accepts it or
refuses; there is no list to strip. The protocol label is compared for exact
equality: a version 2 node refuses a version 1 hello unless compatibility is
switched on, and always under `cnsa2`. The label answered the earlier review
question about migration: version 2 is a new label, and version 1 is kept
behind a setting rather than negotiated.

**Unpinned dialing happens once per bare seed address, per process.**
Updated 2026-11-21 (the statement before this date, that every DHT dial made
by spine-core was unpinned because the pin map had no production writer, was
true of the code at 3d58059 and is no longer). `expected_peer = None` accepts
whoever answers, and is now passed in one case in spine-core: the first
bootstrap dial (`provisional`) to a seed address that has no configured key
(`namespace.seed_keys`) and has not been dialed before in this process. (A
library user who calls `set_address` for a peer without naming its key gets the
same single unpinned first dial; spine-core never does, because it learns every
address together with its key.) The
key that answers is recorded in a `PinBook` against that address and required
on every later dial to it; a different key fails the dial with
`NameMeshError::PinMismatch`, which is logged and counted. Every other dial
passes `expected_peer`: a pooled dial to an agent id expects the key named
by the hello, ack or referral that introduced the peer (a node id is the
peer's Ed25519 key; `NameTransport::learn_peer`, first claim stands), or
`set_identity`, or, for a peer nothing named, the first key it proved;
application RPC pins to the signed `recipient_key`. Pins are in memory and are
forgotten on restart, so a seed with no configured key is trust on first use
again after one. A pin learned from a referral is the referrer's unsigned
claim. This is a statement about the dialer: the handshake itself is unchanged.
The review question stands in a narrower form: **is first contact with an
unconfigured seed, once per process, adequately bounded** by the signature over
the key the ack carries?

**The AAD is only the frame counter**, and the record layer carries no explicit
length, type or direction field beyond what the framing above it provides
(direction is separated by distinct keys).

**QUIC: the handshake is not bound to the TLS channel.** Updated 2026-11-21.
The permissive client verifier is gone: `QuicNameTransport` verifies the server
certificate against the set given to `trust_certificate` (empty by default).
`QuicNameTransport::authenticated` runs this handshake once, on the first
stream; the key it proves is kept for the whole connection and is what
`handle_envelope_from_peer` receives for every later stream, and a connection
that fails it is closed. The session keys are discarded (TLS encrypts the
streams). The handshake has no input for channel context, so nothing ties the
key it proves to the TLS session carrying it; a party that can terminate TLS
with a certificate the client trusts can relay a genuine peer's handshake. This
package asks for that input: a TLS exporter value passed as a handshake
prologue would close the gap (`docs/spec/01-session.md` O1).

## 6. A defect already found, and what it says about where to look

Until Phase 42 the ephemeral keypair was generated by
`StdRng::seed_from_u64(seed)`. The seed was **not** random: the TCP and
WebSocket listeners passed a counter starting at 0 and incremented per accepted
connection, and dialers passed a configured constant plus the current connection
pool size.

So the Nth connection a node accepted after start-up always used the same
ephemeral keypair. An attacker who could count connections — or simply try small
integers — could regenerate `dk`, recover `ss`, and decrypt the session. Forward
secrecy was nominal: the keypair was ephemeral in lifetime but not in value. The
arrangement of primitives was standard throughout; only what they were fed was
wrong.

The existing test suite did not catch it. `separate_connections_derive_independent_keys`
passed two different constants, and so only ever demonstrated that different
seeds produce different keys. It is now accompanied by
`every_handshake_generates_a_fresh_ephemeral_key` and
`a_responder_draws_fresh_randomness_for_every_connection`, which assert
unpredictability rather than mere difference.

The lesson for a reviewer: the composition here is conventional and the
primitives are vetted, so the likeliest remaining defects are of the same
species — a primitive fed something it does not require, or a property asserted
by a test that does not actually test it.

## 7. Where to look in the code

| Concern | Location |
|---|---|
| Message construction and parsing | `handshake.rs`, `Initiator::start`, `Responder::accept`, `accept_v2`, `accept_v1` |
| Policy (cnsa2, the fallback, version 1) | `HandshakePolicy::check_v2`, `legacy_allowed` |
| KEMs and AEAD | `src/spine-iron/src/kem.rs`, `aead.rs` (wrappers over `ic-hpke`, `ic-mlkem`, `ic-cipher`) |
| Signature coverage | the `V2_*` and `V1_*` byte strings and the `concat` buffers they open |
| Key schedule | `Session::derive` |
| Record layer, nonces, counters | `Session::seal` / `Session::open` |
| Identity pinning | `Initiator::finish`, `expected_peer` |
| Where pinning is skipped (first contact with an unconfigured seed only, since 2026-11-21) | `mesh_tcp.rs` / `mesh_ws.rs` / `mesh_quic.rs`, `provisional`; `PinBook` |
| Test suite | `handshake/tests.rs` (41 tests, including the version 1 replay from `tests/data/v1-compat.txt`) |

## 8. Status

Not externally reviewed. IronCrypto is not CMVP validated. Appropriate for a mesh whose payloads are
independently signed. **Not** a substitute for TLS where the transport is the
only thing between an adversary and unauthenticated data.
