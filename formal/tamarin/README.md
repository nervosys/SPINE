# SPINE Tamarin Prover Formal Model

This directory contains the symbolic Tamarin Prover model for SPINE's Layer 1
mesh session handshake (`spine-mesh-noise-v2\0` implemented in
`src/spine-session/src/handshake.rs`).

## Modelled Construction

[`SpineKeyExchange.spthy`](SpineKeyExchange.spthy) (`theory SpineNoiseXXHybridV2`)
models the deployed 3-message Noise XX-style hybrid handshake:

1. **Hybrid ephemeral key agreement**: classical X25519 Diffie-Hellman (RFC 7748)
   combined with post-quantum ML-KEM-768 (FIPS 203, subterm-convergent IND-CCA2
   KEM formulation).
2. **Encrypted identity authentication**: strict Ed25519 signatures over
   canonical public keys, encrypted under the hybrid ephemeral secret with
   AES-256-GCM (modeled via authenticated `senc` pattern matching).
3. **Channel binding**: outer transport prologue (`$chan`, corresponding to the
   RFC 5705 TLS 1.3 exporter value `EXPORTER-spine-mesh-v2` on QUIC/TLS).
4. **Mutual key confirmation**: Message 3 confirmation tag closing Message 1
   and Message 3 replay against the responder.
5. **Forward-secret key ratcheting**: one-way HKDF epoch evolution proved
   inductively across arbitrary epochs.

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
| `ratchet_origin` | `all-traces` | **verified** | 8 | Inductive origin link for HKDF key ratcheting |
| `ratchet_key_secrecy` | `all-traces` | **verified** | 14 | Secrecy transfers across arbitrary HKDF ratcheting epochs |

> **Scope boundary**: symbolic Dolev-Yao verification proves the abstract
> protocol construction under idealized primitives. It does **not** replace an
> independent external cryptographic review of the Rust implementation in
> `src/spine-session/src/handshake.rs` (`HANDSHAKE-REVIEW.md`,
> `docs/CRYPTO_REVIEW_PACKET.md`).
