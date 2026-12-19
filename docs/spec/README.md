# SPINE Specifications and Conformance Vectors

All specification documents and conformance test vectors in `docs/spec/` are
licensed under **Creative Commons Attribution 4.0 International (`CC-BY-4.0`)**;
see [`LICENSE.md`](LICENSE.md). Reference implementation source code remains
`AGPL-3.0-or-later`.

## Specification index

| Document | Layer / Topic | Conformance Vectors | Independent Reference Checker |
| --- | --- | --- | --- |
| [`00-wire.md`](00-wire.md) ([`00-wire-revision.md`](00-wire-revision.md)) | Native client-to-daemon protocol (`spine-wire v1`) | [`00-wire.vectors.json`](00-wire.vectors.json) | `scripts/wire_v1.py` |
| [`01-session.md`](01-session.md) | Layer 1: Session (`spine-mesh-noise-v2\0`) | [`01-session.vectors.json`](01-session.vectors.json) | Rust golden vectors (`spine-session`) + Tamarin 1.12.0 (`formal/tamarin/SpineKeyExchange.spthy`) |
| [`02-names.md`](02-names.md) | Layer 2: Names, records, key succession | [`02-names.vectors.json`](02-names.vectors.json) | `scripts/names_v1.py` |
| [`03-authority.md`](03-authority.md) | Layer 3: Authority (grants, chains, revocations, receipts) | [`03-authority.vectors.json`](03-authority.vectors.json) | `scripts/authority_v1.py` |
| [`04-objects.md`](04-objects.md) | Layer 4: Objects (resource ids, chunks, manifests, provenance) | [`04-objects.vectors.json`](04-objects.vectors.json) | `scripts/objects_v1.py` |
| [`05-interaction.md`](05-interaction.md) | Layer 5: Interaction (effects, idempotency, bridges) | — | Acceptance tests (`spine-core`, `spine-gateway`, `spine-grpc`, `spine-cli`) |
| [`06-discovery.md`](06-discovery.md) | Layer 6: Discovery (peer exchange, attestations, admission cost) | — | Acceptance tests (`spine-name`, `spine-mesh`) |
| [`07-execution.md`](07-execution.md) | Layer 7: Execution (confined metered WASM, replay verification) | — | Acceptance tests (`spine-wasm`, `spine-core`) |
| [`workspace-inventory.md`](workspace-inventory.md) | Workspace crate inventory and boundaries | — | — |

## Canonical encoding and versioning policy

1. **Deterministic CBOR (`spine-cbor`, RFC 8949 section 4.2.1 + no tags, max depth 32)** is the canonical encoding for `spine-wire v1` frame bodies, Layer 3 authority grants/invocations/revocations/receipts, Layer 4 chunked object structures, and mesh envelope signatures (`spine-mesh-envelope-v3\0`, with all fixed `[u8; 32]` payload fields encoded as 32-byte CBOR `bstr` items).
2. **Vector-pinned length-prefixed binary layouts** remain frozen for existing Layer 1 (`spine-mesh-noise-v2\0` transcript labels) and Layer 2 (`spine-name-record-v2\0`, `spine-name-succession-v1\0`, `spine/resource-id/v1\0`) signatures and hashes.
3. **Domain-separated versioning:** every signed or hashed format carries an explicit NUL-terminated ASCII domain prefix ending in `-v<N>\0`. Incompatible layout changes bump `<N>` and reject older versions without silent fallback.
