#!/usr/bin/env python3
"""spine-objects v1: independent Layer-4 reference implementation and vector generator.

Written from the normative layout descriptions in docs/spec/04-objects.md,
using only the Python standard library (3.8 or later). The vectors in
`docs/spec/04-objects.vectors.json` are produced by it, and
`src/spine-protocol/tests/object_vectors.rs` checks the Rust crates against them.

Usage:

    python scripts/objects_v1.py generate > docs/spec/04-objects.vectors.json
    python scripts/objects_v1.py check docs/spec/04-objects.vectors.json

What it implements:

* Resource ids: SHA-256 over `"spine/resource-id/v1\\0" || u32_be(len(ct)) || ct || u64_be(len(data)) || data`
  with canonical content-type validation (1..=256 printable ASCII, lowercase, no outer spaces).
* Content-addressed `blob:` URIs: `spine://blob:<canonical-base32(SHA-256(data))>/`.
* Chunk hashes: SHA-256 over `"spine/chunk-hash/v1\\0" || resource_id || u64_be(offset) || u32_be(len(data)) || data`.
* Chunk manifest hashes: SHA-256 over `"spine/chunk-manifest/v1\\0" || resource_id || u64_be(total_bytes) || u32_be(count) || hash_0 || ...`.
* Deterministic CBOR encodings of `ResourceChunk` (byte strings for `hash` and `data`, sorted map keys).
* Neutral token estimate (`ceil(size_bytes / 4)` for text, JSON, XML, `+json`, `+xml`; null otherwise).
"""

import hashlib
import json
import struct
import sys

RESOURCE_ID_DOMAIN = b"spine/resource-id/v1\x00"
CHUNK_HASH_DOMAIN = b"spine/chunk-hash/v1\x00"
CHUNK_MANIFEST_DOMAIN = b"spine/chunk-manifest/v1\x00"
DELETE_RESOURCE_DOMAIN = b"spine-wire-delete-resource-v2\x00"

MAX_RESOURCE_BYTES = 8 * 1024 * 1024
MAX_RESOURCE_CHUNK = 64 * 1024
MAX_CONTENT_TYPE_BYTES = 256

B32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567"


def b32_encode(data: bytes) -> str:
    bits = "".join(format(b, "08b") for b in data)
    bits += "0" * (-len(bits) % 5)
    return "".join(B32_ALPHABET[int(bits[i : i + 5], 2)] for i in range(0, len(bits), 5))


def valid_content_type(ct: str) -> bool:
    raw = ct.encode("utf-8")
    if not (1 <= len(raw) <= MAX_CONTENT_TYPE_BYTES):
        return False
    if raw[0] == 0x20 or raw[-1] == 0x20:
        return False
    for b in raw:
        if b < 0x20 or b > 0x7E:
            return False
        if 0x41 <= b <= 0x5A:
            return False
    return True


def resource_id(ct: str, data: bytes) -> bytes:
    if not valid_content_type(ct):
        raise ValueError(f"invalid content type: {ct!r}")
    ct_bytes = ct.encode("ascii")
    h = hashlib.sha256()
    h.update(RESOURCE_ID_DOMAIN)
    h.update(struct.pack(">I", len(ct_bytes)))
    h.update(ct_bytes)
    h.update(struct.pack(">Q", len(data)))
    h.update(data)
    return h.digest()


def blob_uri(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return f"spine://blob:{b32_encode(digest)}/"


def chunk_hash(rid: bytes, offset: int, data: bytes) -> bytes:
    assert len(rid) == 32
    h = hashlib.sha256()
    h.update(CHUNK_HASH_DOMAIN)
    h.update(rid)
    h.update(struct.pack(">Q", offset))
    h.update(struct.pack(">I", len(data)))
    h.update(data)
    return h.digest()


def chunk_manifest_hash(rid: bytes, total_bytes: int, chunk_hashes: list) -> bytes:
    assert len(rid) == 32
    h = hashlib.sha256()
    h.update(CHUNK_MANIFEST_DOMAIN)
    h.update(rid)
    h.update(struct.pack(">Q", total_bytes))
    h.update(struct.pack(">I", len(chunk_hashes)))
    for ch in chunk_hashes:
        assert len(ch) == 32
        h.update(ch)
    return h.digest()


def estimate_tokens(ct: str, size_bytes: int):
    media = ct.split(";", 1)[0].strip().lower()
    is_text = (
        media.startswith("text/")
        or media in ("application/json", "application/xml")
        or media.endswith("+json")
        or media.endswith("+xml")
    )
    if not is_text:
        return None
    return (size_bytes + 3) // 4


# Minimal RFC 8949 deterministic CBOR encoder (unsigned int, bytes, text, bool, map).
def cbor_head(major: int, val: int) -> bytes:
    prefix = major << 5
    if val <= 23:
        return bytes([prefix | val])
    if val <= 0xFF:
        return bytes([prefix | 24, val])
    if val <= 0xFFFF:
        return bytes([prefix | 25]) + struct.pack(">H", val)
    if val <= 0xFFFFFFFF:
        return bytes([prefix | 26]) + struct.pack(">I", val)
    return bytes([prefix | 27]) + struct.pack(">Q", val)


def cbor_encode(obj) -> bytes:
    if isinstance(obj, bool):
        return b"\xf5" if obj else b"\xf4"
    if isinstance(obj, int) and obj >= 0:
        return cbor_head(0, obj)
    if isinstance(obj, bytes):
        return cbor_head(2, len(obj)) + obj
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return cbor_head(3, len(raw)) + raw
    if isinstance(obj, dict):
        items = [(cbor_encode(k), cbor_encode(v)) for k, v in obj.items()]
        items.sort(key=lambda kv: kv[0])
        out = bytearray(cbor_head(5, len(items)))
        for ek, ev in items:
            out.extend(ek)
            out.extend(ev)
        return bytes(out)
    raise TypeError(f"unsupported CBOR type: {type(obj)}")


def encode_resource_chunk(rid: bytes, offset: int, total_bytes: int, ct: str, data: bytes, complete: bool) -> bytes:
    return cbor_encode(
        {
            "hash": rid,
            "offset": offset,
            "total_bytes": total_bytes,
            "content_type": ct,
            "data": data,
            "complete": complete,
        }
    )


def generate() -> dict:
    # 1. Resource ID vectors (valid + invalid content types + boundary separation)
    rid_cases = [
        ("empty_text", "text/plain", b""),
        ("hello_text", "text/plain", b"hello spine\n"),
        ("json_object", "application/json", b'{"ok":true}'),
        ("binary_octets", "application/octet-stream", bytes(range(16))),
        ("type_param", "text/plain; charset=utf-8", b"abc"),
        ("boundary_a", "text/a", b"bc"),
        ("boundary_b", "text/ab", b"c"),
    ]
    resource_ids = []
    for label, ct, data in rid_cases:
        rid = resource_id(ct, data)
        resource_ids.append(
            {
                "label": label,
                "content_type": ct,
                "data_hex": data.hex(),
                "resource_id": rid.hex(),
                "content_sha256": hashlib.sha256(data).hexdigest(),
                "blob_uri": blob_uri(data),
            }
        )

    invalid_content_types = [
        {"label": "empty", "content_type": ""},
        {"label": "uppercase", "content_type": "Text/plain"},
        {"label": "leading_space", "content_type": " text/plain"},
        {"label": "trailing_space", "content_type": "text/plain "},
        {"label": "control_char", "content_type": "text/plain\n"},
        {"label": "non_ascii", "content_type": "text/pl\u00e4in"},
        {"label": "over_256_bytes", "content_type": "text/" + "a" * 252},
    ]

    # 2. Chunk hashes and chunk manifests
    chunk_vectors = []
    single_data = b"The quick brown fox jumps over the lazy dog."
    single_rid = resource_id("text/plain", single_data)
    single_ch = chunk_hash(single_rid, 0, single_data)
    chunk_vectors.append(
        {
            "label": "single_chunk_text",
            "content_type": "text/plain",
            "resource_id": single_rid.hex(),
            "total_bytes": len(single_data),
            "chunks": [
                {
                    "offset": 0,
                    "data_hex": single_data.hex(),
                    "complete": True,
                    "chunk_hash": single_ch.hex(),
                    "cbor_hex": encode_resource_chunk(
                        single_rid, 0, len(single_data), "text/plain", single_data, True
                    ).hex(),
                }
            ],
            "manifest_hash": chunk_manifest_hash(single_rid, len(single_data), [single_ch]).hex(),
        }
    )

    multi_parts = [b"chunk-zero-", b"chunk-one-", b"final"]
    multi_full = b"".join(multi_parts)
    multi_rid = resource_id("application/octet-stream", multi_full)
    multi_chunks = []
    multi_hashes = []
    off = 0
    for idx, part in enumerate(multi_parts):
        ch = chunk_hash(multi_rid, off, part)
        complete = idx == len(multi_parts) - 1
        multi_hashes.append(ch)
        multi_chunks.append(
            {
                "offset": off,
                "data_hex": part.hex(),
                "complete": complete,
                "chunk_hash": ch.hex(),
                "cbor_hex": encode_resource_chunk(
                    multi_rid, off, len(multi_full), "application/octet-stream", part, complete
                ).hex(),
            }
        )
        off += len(part)
    chunk_vectors.append(
        {
            "label": "three_chunks_binary",
            "content_type": "application/octet-stream",
            "resource_id": multi_rid.hex(),
            "total_bytes": len(multi_full),
            "chunks": multi_chunks,
            "manifest_hash": chunk_manifest_hash(multi_rid, len(multi_full), multi_hashes).hex(),
        }
    )

    empty_rid = resource_id("text/plain", b"")
    empty_ch = chunk_hash(empty_rid, 0, b"")
    chunk_vectors.append(
        {
            "label": "empty_resource_final_chunk",
            "content_type": "text/plain",
            "resource_id": empty_rid.hex(),
            "total_bytes": 0,
            "chunks": [
                {
                    "offset": 0,
                    "data_hex": "",
                    "complete": True,
                    "chunk_hash": empty_ch.hex(),
                    "cbor_hex": encode_resource_chunk(empty_rid, 0, 0, "text/plain", b"", True).hex(),
                }
            ],
            "manifest_hash": chunk_manifest_hash(empty_rid, 0, [empty_ch]).hex(),
        }
    )

    # 3. Token estimates
    token_estimates = [
        {"content_type": "text/plain", "size_bytes": 0, "approx_tokens": estimate_tokens("text/plain", 0)},
        {"content_type": "text/plain", "size_bytes": 1, "approx_tokens": estimate_tokens("text/plain", 1)},
        {"content_type": "text/plain", "size_bytes": 4, "approx_tokens": estimate_tokens("text/plain", 4)},
        {"content_type": "text/plain", "size_bytes": 5, "approx_tokens": estimate_tokens("text/plain", 5)},
        {"content_type": "text/html; charset=utf-8", "size_bytes": 100, "approx_tokens": estimate_tokens("text/html; charset=utf-8", 100)},
        {"content_type": "application/json", "size_bytes": 17, "approx_tokens": estimate_tokens("application/json", 17)},
        {"content_type": "application/ld+json", "size_bytes": 8, "approx_tokens": estimate_tokens("application/ld+json", 8)},
        {"content_type": "application/atom+xml", "size_bytes": 9, "approx_tokens": estimate_tokens("application/atom+xml", 9)},
        {"content_type": "application/octet-stream", "size_bytes": 1024, "approx_tokens": estimate_tokens("application/octet-stream", 1024)},
        {"content_type": "image/png", "size_bytes": 4096, "approx_tokens": estimate_tokens("image/png", 4096)},
    ]

    return {
        "spec": "docs/spec/04-objects.md",
        "version": 1,
        "domains": {
            "resource_id": RESOURCE_ID_DOMAIN.hex(),
            "chunk_hash": CHUNK_HASH_DOMAIN.hex(),
            "chunk_manifest": CHUNK_MANIFEST_DOMAIN.hex(),
            "delete_resource": DELETE_RESOURCE_DOMAIN.hex(),
        },
        "bounds": {
            "max_resource_bytes": MAX_RESOURCE_BYTES,
            "max_resource_chunk": MAX_RESOURCE_CHUNK,
            "max_content_type_bytes": MAX_CONTENT_TYPE_BYTES,
        },
        "resource_ids": resource_ids,
        "invalid_content_types": invalid_content_types,
        "chunks": chunk_vectors,
        "token_estimates": token_estimates,
    }


def check(path: str) -> None:
    with open(path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    expected = generate()
    if doc != expected:
        print(f"error: {path} does not match reference generator", file=sys.stderr)
        sys.exit(1)
    # Re-verify every entry independently.
    for row in doc["resource_ids"]:
        data = bytes.fromhex(row["data_hex"])
        assert resource_id(row["content_type"], data).hex() == row["resource_id"]
        assert blob_uri(data) == row["blob_uri"]
    for row in doc["invalid_content_types"]:
        assert not valid_content_type(row["content_type"])
    for group in doc["chunks"]:
        rid = bytes.fromhex(group["resource_id"])
        hashes = []
        for ch in group["chunks"]:
            data = bytes.fromhex(ch["data_hex"])
            digest = chunk_hash(rid, ch["offset"], data)
            assert digest.hex() == ch["chunk_hash"]
            cbor = encode_resource_chunk(
                rid, ch["offset"], group["total_bytes"], group["content_type"], data, ch["complete"]
            )
            assert cbor.hex() == ch["cbor_hex"]
            hashes.append(digest)
        assert chunk_manifest_hash(rid, group["total_bytes"], hashes).hex() == group["manifest_hash"]
    for row in doc["token_estimates"]:
        assert estimate_tokens(row["content_type"], row["size_bytes"]) == row["approx_tokens"]
    print(
        f"ok: all object vectors pass (resource_ids={len(doc['resource_ids'])}, "
        f"invalid_content_types={len(doc['invalid_content_types'])}, "
        f"chunks={len(doc['chunks'])}, token_estimates={len(doc['token_estimates'])})"
    )


def main() -> None:
    if len(sys.argv) == 2 and sys.argv[1] == "generate":
        sys.stdout.write(json.dumps(generate(), indent=2, sort_keys=True) + "\n")
    elif len(sys.argv) == 3 and sys.argv[1] == "check":
        check(sys.argv[2])
    else:
        print("usage: objects_v1.py generate | check <file>", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
