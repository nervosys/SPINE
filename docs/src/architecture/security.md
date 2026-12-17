# Security

See [THREAT_MODEL.md](https://github.com/nervosys/SPINE/blob/master/THREAT_MODEL.md) for the full threat model.

## Native Client Wire

The native wire between an agent and the `spine-core` daemon is spine-wire v1
([Protocol](./protocol.md)). It does no encryption of its own. **Confidentiality
and authentication on this path come from TLS only**, with optional mutual TLS
for client certificates. A plain TCP or WebSocket connection is plaintext.

There is no SPINE-level encryption, obfuscation, morphing, padding,
pre-shared-key AES-GCM, post-quantum protection or traffic-analysis resistance
on the native wire. The wire's contribution to security is structural: bounded
frames (64 KiB before `HELLO`, 16 MiB after), strictly deterministic CBOR bodies
that reject malformed input, and closed command and error sets.

The daemon applies an outbound fetch policy to `navigate` (the `outbound_*`
error codes), a per-IP connection limit, and a `HELLO` timeout.

## Authority (layer 3)

The daemon's `[authority] mode` is `off` (the default), `audit` or `required`.
With `off`, any client that can connect has operator-level access to all 21
commands. `audit` checks an `AUTH_REQUEST` and logs and counts the verdict but
runs the command whatever the verdict. `required` refuses a command that carries
no accepted grant chain (enforcing server-measured `cost` and `bytes` floors,
per-effect-class revocation staleness bounds, and authority-mediated mesh tasks),
and the node refuses to start in `required` when it cannot honour it (see
[Configuration](../getting-started/configuration.md#authority)). `[authority] mode = "off"`
remains the default until independent external cryptographic review completes;
`HELLO_ACK` is unsigned, and `IDENTIFY` is bound to the outer TLS 1.3 or QUIC
transport via RFC 5705 exporter `EXPORTER-spine-wire-v1` only when TLS/QUIC is
enabled. The mesh name protocol and the metrics listener are not mediated. The
gateway can hold credentials of its own, opt-in (`SPINE_GATEWAY_AUTH_CHAIN`,
`SPINE_GATEWAY_AUTH_KEY`, `SPINE_GATEWAY_AUTH_NODE_KEY`; see
[REST Endpoints](../gateway/rest.md)).

## Mesh Path

Node-to-node mesh traffic uses `spine-session` (`spine-mesh-noise-v2\0`), a
3-message Noise XX-style hybrid X25519 + ML-KEM-768 + Ed25519 handshake with
identity hiding, canonical strict Ed25519 verification, Msg 3 key confirmation,
automatic HKDF rekeying every `2^20` frames, and RFC 5705 QUIC channel binding
(`EXPORTER-spine-mesh-v2`). Mesh envelopes and name records are independently
signed with Ed25519. The session handshake awaits independent external
cryptographic review (`HANDSHAKE-REVIEW.md`, `docs/CRYPTO_REVIEW_PACKET.md`).

## Research (not deployed)

The following exist only in the separate `research/` workspace and are not in the
native wire or the mesh handshake: the Chameleon latent-space key and latent
AEAD (`research/spine-protocol-research`), the custom RLWE key exchange
(`research/spine-crypto`), an X3DH example (`research/spine-agentic`), and
stake-weighted Sybil resistance (`research/spine-cluster`). They are
experimental and unreviewed. The earlier "security levels" table (Standard,
Hardened, PostQuantum) described this research code, not a deployed feature.
