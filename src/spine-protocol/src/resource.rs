//! Bounded, content-addressed resource transfer. Resolution remains a separate
//! operation; offsets allow callers to stop between chunks without an upload or
//! download queue remaining active on the server.
use ed25519_dalek::{Signature, Signer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::identify::SigningKey;

/// Domain separator for a single content-addressed chunk digest
/// (`docs/spec/04-objects.md`, Layer 4 chunk hashes).
pub const CHUNK_HASH_DOMAIN: &[u8] = b"spine/chunk-hash/v1\x00";

/// Domain separator for an ordered chunk manifest digest binding a resource id,
/// its declared total length, and every chunk hash in sequence.
pub const CHUNK_MANIFEST_DOMAIN: &[u8] = b"spine/chunk-manifest/v1\x00";

/// Compute the canonical digest of one chunk of a resource:
///
/// ```text
/// SHA-256("spine/chunk-hash/v1\0" || resource_id (32) || u64_be(offset) || u32_be(len(data)) || data)
/// ```
///
/// Binding `resource_id`, `offset` and `data.len()` ensures a chunk from one
/// object or offset cannot be substituted into another.
pub fn chunk_hash(resource_id: &[u8; 32], offset: u64, data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CHUNK_HASH_DOMAIN);
    h.update(resource_id);
    h.update(offset.to_be_bytes());
    h.update((data.len() as u32).to_be_bytes());
    h.update(data);
    h.finalize().into()
}

/// Compute the canonical digest over an ordered sequence of chunk hashes:
///
/// ```text
/// SHA-256("spine/chunk-manifest/v1\0" || resource_id (32) || u64_be(total_bytes) || u32_be(count) || hash_0 || ...)
/// ```
pub fn chunk_manifest_hash(
    resource_id: &[u8; 32],
    total_bytes: u64,
    chunk_hashes: &[[u8; 32]],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CHUNK_MANIFEST_DOMAIN);
    h.update(resource_id);
    h.update(total_bytes.to_be_bytes());
    h.update((chunk_hashes.len() as u32).to_be_bytes());
    for digest in chunk_hashes {
        h.update(digest);
    }
    h.finalize().into()
}

/// The domain separator at the start of the message a `delete_resource` proof
/// signs: the text, then a zero byte. No other signed object of SPINE uses it.
pub const DELETE_RESOURCE_DOMAIN: &[u8] = b"spine-wire-delete-resource-v2\x00";

/// Most `(owner, nonce)` pairs a node remembers for one connection's
/// `delete_resource` commands. A delete beyond it is refused `delete_refused`.
pub const MAX_DELETE_NONCES_PER_CONNECTION: usize = 1024;

/// Size of the `nonce` of a `delete_resource` command, in bytes.
pub const DELETE_NONCE_BYTES: usize = 16;

/// The message a `delete_resource` proof signs:
///
/// ```text
/// "spine-wire-delete-resource-v2" || 0x00 || hash (32) || binding (32) || owner (32) || nonce (16)
/// ```
///
/// `binding` is `HELLO_ACK.binding` of the connection the command is sent on,
/// so a proof made for one connection does not verify on another. `owner` is
/// the signer's own key, so a proof cannot be moved to another owner's
/// command. `nonce` is carried by the command, and the node refuses a second
/// `delete_resource` with the same `(owner, nonce)` on one connection, so a
/// proof cannot be replayed on the connection it was made for.
pub fn delete_resource_message(
    hash: &[u8; 32],
    binding: &[u8; 32],
    owner: &[u8; 32],
    nonce: &[u8; DELETE_NONCE_BYTES],
) -> Vec<u8> {
    let mut message = Vec::with_capacity(DELETE_RESOURCE_DOMAIN.len() + 112);
    message.extend_from_slice(DELETE_RESOURCE_DOMAIN);
    message.extend_from_slice(hash);
    message.extend_from_slice(binding);
    message.extend_from_slice(owner);
    message.extend_from_slice(nonce);
    message
}

/// The proof `signing` gives for deleting the resource `hash` on the
/// connection whose `HELLO_ACK.binding` is `binding`, with this `nonce`. The
/// owner in the message is `signing`'s own public key.
pub fn sign_delete_proof(
    signing: &SigningKey,
    hash: &[u8; 32],
    binding: &[u8; 32],
    nonce: &[u8; DELETE_NONCE_BYTES],
) -> [u8; 64] {
    let owner = signing.verifying_key().to_bytes();
    signing
        .sign(&delete_resource_message(hash, binding, &owner, nonce))
        .to_bytes()
}

/// Whether `proof` is a valid signature by `owner` over the delete message for
/// `hash`, `binding`, `owner` and `nonce`. Strict Ed25519 verification, as
/// `IDENTIFY` uses (`VerifyingKey::verify_strict`: RFC 8032 with `S` below the
/// group order, a small-order key or `R` refused). A key that is not a valid
/// point is false. That the `(owner, nonce)` pair is new on the connection is
/// the node's check, not this function's.
pub fn verify_delete_proof(
    owner: &[u8; 32],
    hash: &[u8; 32],
    binding: &[u8; 32],
    nonce: &[u8; DELETE_NONCE_BYTES],
    proof: &[u8; 64],
) -> bool {
    let Ok(key) = spine_name::pubkey::parse(owner) else {
        return false;
    };
    key.verify_strict(
        &delete_resource_message(hash, binding, owner, nonce),
        &Signature::from_bytes(proof),
    )
    .is_ok()
}

pub const MAX_RESOURCE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_RESOURCE_CHUNK: u32 = 64 * 1024;

/// The `ok` value of a `read_resource` reply. A closed struct; `hash` and
/// `data` are CBOR byte strings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ResourceChunk {
    #[serde(with = "crate::wirefmt::byte_array")]
    pub hash: [u8; 32],
    pub offset: u64,
    pub total_bytes: u64,
    pub content_type: String,
    #[serde(with = "crate::wirefmt::bytes")]
    pub data: Vec<u8>,
    pub complete: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{cbor, frame};

    fn owner_key() -> SigningKey {
        SigningKey::from_bytes(&[0x21; 32])
    }

    #[test]
    fn the_delete_message_has_a_fixed_layout() {
        let message = delete_resource_message(&[0xaa; 32], &[0xbb; 32], &[0xcc; 32], &[0xdd; 16]);
        assert_eq!(message.len(), 30 + 32 + 32 + 32 + 16);
        assert_eq!(&message[..30], b"spine-wire-delete-resource-v2\x00");
        assert_eq!(&message[30..62], &[0xaa; 32]);
        assert_eq!(&message[62..94], &[0xbb; 32]);
        assert_eq!(&message[94..126], &[0xcc; 32]);
        assert_eq!(&message[126..], &[0xdd; 16]);
    }

    #[test]
    fn a_delete_proof_verifies_only_for_its_key_hash_and_binding() {
        let key = owner_key();
        let owner = key.verifying_key().to_bytes();
        let nonce = [4; 16];
        let proof = sign_delete_proof(&key, &[1; 32], &[2; 32], &nonce);
        assert!(verify_delete_proof(
            &owner, &[1; 32], &[2; 32], &nonce, &proof
        ));
        // Another connection, another blob, another nonce, another key, a
        // changed signature.
        assert!(!verify_delete_proof(
            &owner, &[1; 32], &[3; 32], &nonce, &proof
        ));
        assert!(!verify_delete_proof(
            &owner, &[9; 32], &[2; 32], &nonce, &proof
        ));
        assert!(!verify_delete_proof(
            &owner, &[1; 32], &[2; 32], &[5; 16], &proof
        ));
        let other = SigningKey::from_bytes(&[0x22; 32])
            .verifying_key()
            .to_bytes();
        assert!(!verify_delete_proof(
            &other, &[1; 32], &[2; 32], &nonce, &proof
        ));
        let mut bad = proof;
        bad[0] ^= 1;
        assert!(!verify_delete_proof(
            &owner, &[1; 32], &[2; 32], &nonce, &bad
        ));
    }

    #[test]
    fn a_small_order_owner_never_verifies() {
        // The all-zero key (the store's `LOCAL_OWNER`) is a small-order point:
        // strict verification refuses it whatever the signature.
        assert!(!verify_delete_proof(
            &[0; 32], &[1; 32], &[2; 32], &[3; 16], &[0; 64]
        ));
    }

    #[test]
    fn the_delete_commands_are_closed_maps_with_byte_strings() {
        let command = crate::BrowserCommand::DeleteResource {
            hash: [1; 32],
            owner: [2; 32],
            nonce: [4; 16],
            proof: [3; 64],
        };
        let bytes = cbor::to_vec(&command).unwrap();
        // a1, "delete_resource", a4, "hash", bytes(32) ...
        assert_eq!(bytes[0], 0xa1);
        assert_eq!(bytes[1], 0x6f);
        assert_eq!(&bytes[2..17], b"delete_resource");
        assert_eq!(bytes[17], 0xa4);
        let back: crate::BrowserCommand = cbor::from_slice(&bytes).unwrap();
        assert_eq!(back, command);
        let knowledge = crate::BrowserCommand::DeleteKnowledge { key: "k".into() };
        let bytes = cbor::to_vec(&knowledge).unwrap();
        assert_eq!(
            cbor::from_slice::<crate::BrowserCommand>(&bytes).unwrap(),
            knowledge
        );
    }

    /// The largest upload is one `publish_resource` body. With byte strings it
    /// is the 8 MiB of data plus a small envelope, so it fits the 16 MiB frame
    /// with a wide margin; an integer array would have taken roughly twice the
    /// data (two bytes for each byte above 23) and would not.
    #[test]
    fn maximum_upload_fits_the_native_frame_limit() {
        let command = crate::BrowserCommand::PublishResource {
            record: serde_json::json!({}),
            content_type: "application/octet-stream".into(),
            data: vec![255; MAX_RESOURCE_BYTES],
        };
        let bytes = cbor::to_vec(&command).unwrap();
        assert!(
            bytes.len() < MAX_RESOURCE_BYTES + 1024,
            "bytes must use CBOR byte strings: {} bytes",
            bytes.len()
        );
        // The envelope is a small constant: the body fits the frame limit
        // (the frame header is 15 bytes, C.1) with room to spare.
        assert!(bytes.len() + frame::HEADER_LEN < frame::MAX_FRAME as usize);
        assert!(
            frame::MAX_FRAME as usize - bytes.len() > 7 * 1024 * 1024,
            "the limit should leave real headroom for the encoding"
        );
        let decoded: crate::BrowserCommand = cbor::from_slice(&bytes).unwrap();
        let crate::BrowserCommand::PublishResource { data, .. } = decoded else {
            panic!("wrong command")
        };
        assert_eq!(data.len(), MAX_RESOURCE_BYTES);
    }

    /// The reply to a `read_resource` is a chunk whose bytes are a byte string
    /// too: a 64 KiB chunk costs 64 KiB plus a small envelope.
    #[test]
    fn a_chunk_costs_its_bytes_plus_an_envelope() {
        let chunk = ResourceChunk {
            hash: [3; 32],
            offset: 65_536,
            total_bytes: 1 << 20,
            content_type: "text/plain".into(),
            data: vec![200; MAX_RESOURCE_CHUNK as usize],
            complete: false,
        };
        let body = crate::connection::response_ok_body(&chunk).unwrap();
        assert!(
            body.len() < MAX_RESOURCE_CHUNK as usize + 160,
            "{}",
            body.len()
        );
        let reply: crate::Reply<ResourceChunk> = cbor::from_slice(&body).unwrap();
        assert_eq!(reply.into_result().unwrap(), chunk);
    }

    #[test]
    fn chunk_hash_binds_resource_id_offset_and_data() {
        let rid_a = [0x11; 32];
        let rid_b = [0x22; 32];
        let h0 = chunk_hash(&rid_a, 0, b"hello");
        assert_eq!(h0, chunk_hash(&rid_a, 0, b"hello"));
        assert_ne!(h0, chunk_hash(&rid_b, 0, b"hello"));
        assert_ne!(h0, chunk_hash(&rid_a, 5, b"hello"));
        assert_ne!(h0, chunk_hash(&rid_a, 0, b"hell0"));

        let h1 = chunk_hash(&rid_a, 5, b" world");
        let m1 = chunk_manifest_hash(&rid_a, 11, &[h0, h1]);
        assert_ne!(m1, chunk_manifest_hash(&rid_a, 11, &[h1, h0]));
        assert_ne!(m1, chunk_manifest_hash(&rid_a, 12, &[h0, h1]));
    }
}
