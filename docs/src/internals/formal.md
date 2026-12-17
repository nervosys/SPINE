# Formal Verification

SPINE keeps several formal models and audit documents under `formal/`. Most of them model research code or an earlier design, not the deployed path. The deployed constructions are the native wire (spine-wire v1, TLS only for confidentiality; no model here covers it) and the mesh handshake in `spine-session`, which is custom cryptography without external review. These artifacts were not updated when the wire changed on 2026-11-21.

## TLA+ — Protocol Model Checking

**Mesh routing**: `formal/tla/MeshRouting.tla` models TTL, shortest-path routing, gossip discovery and deduplication in the mesh.

**Chameleon (research)**: `formal/tla/ChameleonProtocol.tla` models the Chameleon Protocol state machine (experimental code in `research/spine-protocol-research`, not on the native wire) with:
- Epoch monotonicity invariant
- Synchronized evolution between peers
- Morphology abstraction for latent-space transformations
- Decoy message generation

The model-checking configuration is `ChameleonProtocol_MC.tla`. `HANDOFF.md` records that the models under `formal/` are written and that no execution record exists for them as proofs.

## Tamarin Prover — Mesh Key Exchange (`spine-mesh-noise-v2\0`)

**File**: `formal/tamarin/SpineKeyExchange.spthy` (see `formal/tamarin/README.md`)

Updated in Stage 8 (`theory SpineNoiseXXHybridV2`) to model the deployed 3-message Noise XX-style hybrid X25519 + ML-KEM-768 + Ed25519 handshake (`spine-mesh-noise-v2\0`) in `src/spine-session/src/handshake.rs`, including identity hiding, Msg 3 key confirmation, and session key secrecy/forward secrecy lemmas. Note: `tamarin-prover` has not been executed locally against this updated model; machine-checked proof verification remains part of external cryptographic review (`docs/CRYPTO_REVIEW_PACKET.md`).

## Kani — Bounded Model Checking

**File**: `research/spine-kernel/src/kani_harnesses.rs` (research crate)

15 verification harnesses for unsafe Rust code:
- **Allocators**: BumpAllocator, SlabAllocator, ArenaAllocator bounds
- **Lock-free structures**: SeqLock, LockFreeStack, AtomicFlags correctness
- **Ring buffers**: SPSC/MPSC wraparound, capacity limits
- **SIMD**: Dot product numerical bounds

## Cryptographic Audit (historical, internal)

**File**: `formal/audit/CRYPTO_AUDIT.md`

An internal audit dated 2026-02-16 of the crypto code as it then stood, which included the PSK AES-GCM, `ChameleonKey` and `ProtocolMorphology` code that has since been removed from `spine-protocol`. It is not an external review and does not cover `spine-session`. 13 findings across severity levels:
- 2 Critical (RLWE KEM, XOR cipher) — **remediated**
- 4 High (key evolution, SeqLock, ABA, mmap) — **remediated**
- 4 Medium (morphology HMAC, PoW, NIST params, nonces) — **remediated**
- 3 Low (compression oracle, constant-time, docs) — **remediated**

## MISRA Compliance

**File**: `formal/misra/MISRA_COMPLIANCE.md`

16 MISRA C:2012 rules mapped to Rust unsafe code with 8 documented deviations and Kani verification links.
