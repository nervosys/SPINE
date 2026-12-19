# SPINE Tamarin Prover Formal Model

This directory contains the symbolic Tamarin Prover model for SPINE's Layer 1
mesh session handshake (`spine-mesh-noise-v2\0` implemented in
`src/spine-session/src/handshake.rs`).

## Modelled Construction

[`SpineKeyExchange.spthy`](SpineKeyExchange.spthy) (`theory SpineNoiseXXHybridV2`)
models the 3-message signed hybrid handshake, with the abstractions listed
under "Differences between the model and the Rust code" below:

1. **Hybrid ephemeral key agreement**: classical X25519 Diffie-Hellman (RFC 7748)
   combined with post-quantum ML-KEM-768 (FIPS 203, subterm-convergent IND-CCA2
   KEM formulation).
2. **Encrypted identity authentication**: strict Ed25519 signatures over
   canonical public keys, encrypted under the hybrid ephemeral secret with
   AES-256-GCM (modeled via authenticated `senc` pattern matching).
3. **Channel binding**: outer transport prologue (`$chan`, corresponding to the
   RFC 5705 TLS 1.3 exporter value `EXPORTER-spine-mesh-v2` on QUIC/TLS).
4. **Initiator key confirmation**: Message 3 carries a confirmation tag that
   the responder checks. The responder's confirmation to the initiator is
   implicit: the initiator can open the encrypted responder payload only with
   the hybrid secret. The model has no separate responder confirmation.
5. **Key ratcheting**: one-way HKDF epoch evolution of the
   initiator-to-responder key. `ratchet_key_secrecy` is proved by induction;
   "What each lemma states" below gives what it says, which is less than
   "ratchet forward secrecy".

### Naming (note of 2026-12-18)

The theory is called `SpineNoiseXXHybridV2`, and earlier versions of the header
comment in the model named the suite `Noise_XX_X25519_MLKEM768_AESGCM_SHA256`.
Neither name describes the protocol. `handshake.rs` has no static
Diffie-Hellman key and no `s`, `es` or `se` token. Authentication is an Ed25519
signature over the transcript hash, carried inside an AEAD payload, on top of a
hybrid ephemeral exchange (X25519 and ML-KEM-768) and a Noise-like symmetric
state (chaining key, transcript hash, `MixKey`, `MixHash`). That is a SIGMA-I
style signed exchange, not the Noise XX pattern. Published analyses of Noise XX
do not transfer to it, and a proof about SIGMA-I does not transfer directly
either: the hybrid exchange, the key schedule and the signature input differ.
The theory name is left unchanged so the file keeps its identity. The protocol
label `spine-mesh-noise-v2\0` is on the wire and is also unchanged.

## Machine-Checked Verification Record

Verified on **2026-12-17** using **Tamarin Prover `1.12.0`** and **Maude `3.4`**
(also enforced on every PR/push in `.github/workflows/ci.yml` job `formal-tamarin`):

```bash
tamarin-prover --derivcheck-timeout=30 --prove formal/tamarin/SpineKeyExchange.spthy
```

Result (`All wellformedness checks were successful.`, exit code `0`, `75.15s`):

| Lemma | Quantifier | Result | Steps | Property |
| --- | --- | --- | ---: | --- |
| `executable` | `exists-trace` | **verified** | 12 | Honest 3-message handshake completes with matching keys |
| `initiator_agreement_on_responder` | `all-traces` | **verified** | 9 | Initiator authenticates Responder with exact channel binding |
| `responder_injective_agreement` | `all-traces` | **verified** | 49 | Responder injectively authenticates Initiator (no replay / splicing) |
| `session_key_pfs` | `all-traces` | **verified** | 66 | Perfect forward secrecy after post-handshake Ed25519 compromise |
| `hybrid_classical_compromise_secrecy` | `all-traces` | **verified** | 66 | Secrecy holds even if X25519 ephemerals leak (ML-KEM-768 holds) |
| `hybrid_pq_compromise_secrecy` | `all-traces` | **verified** | 186 | Secrecy holds even if ML-KEM-768 secrets leak (X25519 holds) |
| `ratchet_origin` | `all-traces` | **verified** | 8 | Helper: every ratcheted key has an earlier active key |
| `ratchet_key_secrecy` | `all-traces` | **verified** | 14 | An adversary that knows an active key of a pair knows an initial session key of that pair |

> **Scope boundary**: symbolic Dolev-Yao verification proves the abstract
> protocol construction under idealized primitives. It does **not** replace an
> independent external cryptographic review of the Rust implementation in
> `src/spine-session/src/handshake.rs` (`HANDSHAKE-REVIEW.md`,
> `docs/CRYPTO_REVIEW_PACKET.md`).

## What each lemma states (note of 2026-12-18)

The rows above give the lemma names as the prover reports them. This section
states each lemma as written in `SpineKeyExchange.spthy`, including which
reveal events it excludes. The reveal rules in the model are `Reveal_Ltk`
(an Ed25519 signing key), `Reveal_X25519_Ephemeral` (an X25519 ephemeral
scalar) and `Reveal_KEM_Secret` (an ML-KEM decapsulation key or encapsulated
secret). No rule reveals a session key or a ratcheted key.

| Lemma | What it establishes | Reveals it excludes |
| --- | --- | --- |
| `executable` | An honest run exists in which both sides finish with the same transcript hash and the same two directional keys. | The trace it asserts contains none of the three reveal kinds. |
| `initiator_agreement_on_responder` | If an initiator commits to a responder with channel `chan` and transcript hash `h3`, a responder run with the same `chan` and `h3` started earlier. Not injective, and over `h3` and `chan` only, not over the session keys. The responder's event does not name the initiator, so it does not say the responder was talking to that initiator. | The responder's signing key revealed before the commit. DH and KEM reveals, and the initiator's own signing key, are allowed. |
| `responder_injective_agreement` | If a responder commits to an initiator with channel, final hash `h4` and both directional keys, an initiator run with the same tuple started earlier, and no second commit with that tuple exists. The tuple includes the keys. | Either party's signing key revealed before the commit. DH and KEM reveals are allowed. |
| `session_key_pfs` | A session key of a pair is never known to the adversary. | Either party's signing key revealed before the key was established (a later reveal is allowed), and every DH reveal and every KEM reveal at any time. |
| `hybrid_classical_compromise_secrecy` | As `session_key_pfs`, with X25519 ephemeral reveals allowed. | Either signing key revealed before establishment, and every KEM reveal. |
| `hybrid_pq_compromise_secrecy` | As `session_key_pfs`, with KEM reveals allowed. | Either signing key revealed before establishment, and every DH reveal. |
| `ratchet_origin` | Helper. Every ratcheted key has an earlier active key of the same pair. | None needed. |
| `ratchet_key_secrecy` | If the adversary knows an active key of a pair (the initial initiator-to-responder key or any ratcheted key), it knows some initial session key of that pair. | None. The lemma carries none of the reveal conditions of the three secrecy lemmas above. |

`ratchet_key_secrecy` reduces the secrecy of a ratcheted key to the secrecy of
an initial session key. Read together with the three secrecy lemmas it gives
the ratcheted key the same protection as the initial key, but that reading is
informal: the lemma does not state it. The lemma does not say that compromise
of a later epoch leaves earlier epochs secret, and the model has no rule that
reveals a ratcheted key, so that property ("ratchet forward secrecy") is not
proved. The ratchet note in the model header called it "forward-secret"; that
wording is corrected there.

### Not proven

- **Identity hiding.** The model encrypts the identity payloads with `senc`,
  but there is no lemma and no observational-equivalence query. Identity hiding
  is a design claim of `handshake.rs`, not a verified property.
- **Exporter secrecy.** The model has no exporter.
- **Key independence.** No rule reveals a session key, so nothing is stated
  about one session's key being compromised while another's stays secret.
- **Ratchet forward secrecy.** See above.
- **The QUIC composition.** On QUIC the handshake runs inside a TLS 1.3
  connection, its session keys are discarded, and the channel context is a TLS
  exporter value. The model has none of this: `$chan` is a public name. See
  `HANDSHAKE-REVIEW.md` section 4.
- **The record layer** (frame counters, nonce use, the rekey trigger),
  denial-of-service behaviour, and side channels.

## Differences between the model and the Rust code (note of 2026-12-18)

Each row was checked against `src/spine-session/src/handshake.rs` and the
model at commit `77f5c57`.

| Aspect | Model | Rust code | Consequence |
| --- | --- | --- | --- |
| Responder transcript hash `h3` | `h(<h2, id_r, sig_r>)`: the plaintext identity and signature. | `MixHash(enc_r)`: the AEAD ciphertext (`SymmetricState::encrypt_and_hash`, `decrypt_and_hash`). | The model's `h3`, which the initiator signs and the confirmation tag covers, is not the value the code uses. Binding of the ciphertext is not modelled. |
| Final hash `h4` | `h(<h3, id_i, sig_i>)`: omits the confirmation tag. | `MixHash(enc_i)`, and `enc_i` contains the tag. | The keys the model derives are not bound to the confirmation tag; the code's are. |
| AEAD associated data | `senc` has none. | AES-256-GCM with `aad = h` (the running transcript hash) and a zero nonce. | Associated-data binding is not modelled. |
| Exporter | None. | `exporter_secret` is derived at split and `Session::export_keying_material` is public. | Nothing is proved about exporter output. |
| Ratchet | Only the initiator-to-responder key is ratcheted. The epoch is a public variable (`$epoch`) chosen freely. | Both directions ratchet independently, each with its own epoch counter driven by the frame counter and `rekey_interval` (`Session::rekey_tx`, `rekey_rx`, `seal`, `open`). | The model does not tie an epoch to a frame count, and the responder-to-initiator key is never ratcheted in it. |
| KEM | An abstract function pair with `kem_decaps(dk, kem_encaps(kem_pk(dk), ss)) = ss`. | ML-KEM-768 through the `ml-kem` crate. | FIPS 203 implicit rejection and encapsulation-key validation are not modelled. `handshake.rs` checks the encapsulation-key length only. |
| Diffie-Hellman | Tamarin's `diffie-hellman` builtin, an abstract prime-order group. | X25519 with scalar clamping and a check that the shared secret is not all zero (`is_all_zero_ct`). | Clamping, the cofactor, small-order points and non-contributory inputs other than the all-zero output are outside the model. |
| Peer keys and pinning | Each side's rule takes the peer's public key from a `!Pk` fact, so it assumes the expected peer key is known and registered. | `expected_peer` and `expected_initiator` are `Option`. With `None` the code accepts any canonical key that signs correctly, and pinning policy (`PinBook`, trust on first use) lives outside the handshake. | The `None` case and the pinning policy are not modelled. |
| Channel context | `$chan` is a public name. | Empty on TCP and WebSocket. On QUIC, a 32-byte TLS 1.3 exporter value (`EXPORTER-spine-mesh-v2`), and the session keys are then discarded. | No TLS, no exporter and no key-pinned certificate verifier is modelled. |
| Encoding | Tuples inside `h(...)`. The label is omitted from `h1`. | `MixHash(x)` hashes `h`, a four-byte length and `x`. Fields carry two-byte length prefixes and the first message includes the label field. | Length prefixing, canonical encodings and size limits (`MAX_HANDSHAKE_BYTES`) are abstracted away. |
| Key schedule | `hkdf_ck`, `hkdf_key`, `hkdf_split_*` and `hkdf_confirm` are independent function symbols. | One HKDF-SHA-256 call per `MixKey` yielding a 64-byte output, split into the next chaining key and the AEAD key. | Relations among the outputs of one HKDF call are not modelled. |
| Signatures | Tamarin's `signing` builtin. | Ed25519 with `verify_strict` and a canonical-encoding check on the public key. | Malleability, small-order keys and non-canonical encodings are outside the model. |

## What the CI check says (note of 2026-12-18)

Job `formal-tamarin` in `.github/workflows/ci.yml` installs a pinned Tamarin
Prover 1.12.0 (checked by SHA-256), runs `--prove` on the model, and requires
that the output contains `All wellformedness checks were successful.`, contains
none of `falsified`, `analysis incomplete` or `WARNING:`, and contains exactly
eight lines matching `verified (`.

That says the eight lemmas, as currently written in the model, verify for the
model. It does not say that the Rust code implements the model: the table above
lists known differences, and there is no machine-checked link between the two.
The count check does not look at what a lemma says, so an edit that weakens a
lemma but still verifies would pass. It does not cover identity hiding, the
exporter, the QUIC composition, or any property listed under "Not proven".
