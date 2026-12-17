# SPINE Tamarin Prover Formal Model

This directory contains the symbolic Tamarin Prover model for SPINE's Layer 1
mesh session handshake (`spine-mesh-noise-v2\0` implemented in
`src/spine-session/src/handshake.rs`).

## Modelled Construction

[`SpineKeyExchange.spthy`](SpineKeyExchange.spthy) (`theory SpineNoiseXXHybridV2`)
models the deployed 3-message Noise XX-style hybrid handshake:

1. **Hybrid ephemeral key agreement**: classical X25519 Diffie-Hellman (RFC 7748)
   combined with post-quantum ML-KEM-768 (FIPS 203).
2. **Encrypted identity authentication**: strict Ed25519 signatures over
   canonical public keys, encrypted under the hybrid ephemeral secret.
3. **Channel binding**: outer transport prologue (`$chan`, corresponding to the
   RFC 5705 TLS 1.3 exporter value `EXPORTER-spine-mesh-v2` on QUIC/TLS).
4. **Mutual key confirmation**: Message 3 confirmation tag closing Message 1
   replay against the responder.
5. **Forward-secret key ratcheting**: one-way HKDF epoch evolution.

## Verification Status

> **Important**: `tamarin-prover` was **not installed** in the local build
> environment where Stage 8 was authored, so this updated `.spthy` file has
> **not yet been machine-checked by `tamarin-prover`**. Do not cite it as
> machine-verified until an operator or independent reviewer runs the command
> below and records the prover output.

## Reproducing Verification

Install `tamarin-prover` (`>= 1.8.0`) and `maude`, then run:

```bash
tamarin-prover --prove formal/tamarin/SpineKeyExchange.spthy
```

Expected lemmas:
- `executable`: `verified`
- `session_key_pfs`: `verified`
- `responder_injective_agreement`: `verified`
