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

/// Domain separator for a signed Layer 4 object provenance attestation
/// (`docs/spec/04-objects.md`, Stage 9).
pub const PROVENANCE_DOMAIN: &[u8] = b"spine/provenance/v1\x00";

/// Signed third-party-verifiable provenance attestation for a [`TypedObject`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedProvenance {
    #[serde(with = "crate::wirefmt::byte_array")]
    pub signer: [u8; 32],
    #[serde(with = "crate::wirefmt::byte_array")]
    pub resource_id: [u8; 32],
    pub schema_id: String,
    pub content_type: String,
    pub issued_at: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derived_from: Vec<[u8; 32]>,
    #[serde(with = "crate::wirefmt::byte_array")]
    pub signature: [u8; 64],
}

#[derive(Serialize)]
struct UnsignedProvenance<'a> {
    #[serde(with = "crate::wirefmt::byte_array")]
    signer: &'a [u8; 32],
    #[serde(with = "crate::wirefmt::byte_array")]
    resource_id: &'a [u8; 32],
    schema_id: &'a str,
    content_type: &'a str,
    issued_at: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    derived_from: &'a Vec<[u8; 32]>,
}

impl SignedProvenance {
    fn signing_bytes(
        signer: &[u8; 32],
        resource_id: &[u8; 32],
        schema_id: &str,
        content_type: &str,
        issued_at: u64,
        derived_from: &Vec<[u8; 32]>,
    ) -> Result<Vec<u8>, String> {
        let body = crate::cbor::to_vec(&UnsignedProvenance {
            signer,
            resource_id,
            schema_id,
            content_type,
            issued_at,
            derived_from,
        })
        .map_err(|e| format!("failed to encode provenance: {e}"))?;
        let mut msg = Vec::with_capacity(PROVENANCE_DOMAIN.len() + body.len());
        msg.extend_from_slice(PROVENANCE_DOMAIN);
        msg.extend_from_slice(&body);
        Ok(msg)
    }

    /// Sign a provenance attestation for `resource_id`, `schema_id`, and
    /// `content_type`.
    pub fn sign(
        signing: &SigningKey,
        resource_id: [u8; 32],
        schema_id: impl Into<String>,
        content_type: impl Into<String>,
        issued_at: u64,
        derived_from: Vec<[u8; 32]>,
    ) -> Result<Self, String> {
        let schema_id = schema_id.into();
        let content_type = content_type.into();
        if schema_id.is_empty() || schema_id.len() > 256 {
            return Err("schema_id must be 1..=256 bytes".into());
        }
        spine_name::validate_content_type(&content_type)
            .map_err(|e| format!("invalid content_type: {e}"))?;
        let signer = signing.verifying_key().to_bytes();
        let msg = Self::signing_bytes(
            &signer,
            &resource_id,
            &schema_id,
            &content_type,
            issued_at,
            &derived_from,
        )?;
        let signature = signing.sign(&msg).to_bytes();
        Ok(Self {
            signer,
            resource_id,
            schema_id,
            content_type,
            issued_at,
            derived_from,
            signature,
        })
    }

    /// Verify strict Ed25519 signature over canonical public key and fields.
    pub fn verify(&self) -> Result<(), String> {
        if self.schema_id.is_empty() || self.schema_id.len() > 256 {
            return Err("schema_id must be 1..=256 bytes".into());
        }
        spine_name::validate_content_type(&self.content_type)
            .map_err(|e| format!("invalid content_type: {e}"))?;
        let vk = spine_name::pubkey::parse(&self.signer)
            .map_err(|_| "provenance signer is not a canonical Ed25519 public key".to_string())?;
        let msg = Self::signing_bytes(
            &self.signer,
            &self.resource_id,
            &self.schema_id,
            &self.content_type,
            self.issued_at,
            &self.derived_from,
        )?;
        vk.verify_strict(&msg, &Signature::from_bytes(&self.signature))
            .map_err(|_| "provenance signature verification failed".to_string())
    }
}

/// A Layer 4 typed object carrying its schema identifier, content type,
/// optional signed provenance attestation, and raw payload bytes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TypedObject {
    pub schema_id: String,
    pub content_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<SignedProvenance>,
    #[serde(with = "crate::wirefmt::bytes")]
    pub payload: Vec<u8>,
}

impl TypedObject {
    /// Compute the Layer 4 content-addressed resource id committing to both
    /// `content_type` and `payload`.
    pub fn resource_id(&self) -> Result<[u8; 32], String> {
        spine_name::resource_id(&self.content_type, &self.payload)
            .map_err(|e| format!("invalid content_type: {e}"))
    }

    /// Construct a typed object signed with `signing`.
    pub fn signed(
        signing: &SigningKey,
        schema_id: impl Into<String>,
        content_type: impl Into<String>,
        payload: Vec<u8>,
        issued_at: u64,
        derived_from: Vec<[u8; 32]>,
    ) -> Result<Self, String> {
        let schema_id = schema_id.into();
        let content_type = content_type.into();
        let rid = spine_name::resource_id(&content_type, &payload)
            .map_err(|e| format!("invalid content_type: {e}"))?;
        let provenance = SignedProvenance::sign(
            signing,
            rid,
            schema_id.clone(),
            content_type.clone(),
            issued_at,
            derived_from,
        )?;
        Ok(Self {
            schema_id,
            content_type,
            provenance: Some(provenance),
            payload,
        })
    }

    /// Verify schema bounds, content type, and (if present) that `provenance`
    /// has a valid strict Ed25519 signature matching this object's exact
    /// resource ID, schema ID, and content type.
    pub fn verify(&self) -> Result<[u8; 32], String> {
        if self.schema_id.is_empty() || self.schema_id.len() > 256 {
            return Err("schema_id must be 1..=256 bytes".into());
        }
        let rid = self.resource_id()?;
        if let Some(prov) = &self.provenance {
            prov.verify()?;
            if prov.resource_id != rid {
                return Err("provenance resource_id does not match payload".into());
            }
            if prov.schema_id != self.schema_id {
                return Err("provenance schema_id does not match object".into());
            }
            if prov.content_type != self.content_type {
                return Err("provenance content_type does not match object".into());
            }
        }
        Ok(rid)
    }
}

/// Manifest describing a streaming chunked object that may exceed the 8 MiB
/// single-frame `MAX_RESOURCE_BYTES` ceiling.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChunkedObjectManifest {
    #[serde(with = "crate::wirefmt::byte_array")]
    pub resource_id: [u8; 32],
    pub content_type: String,
    pub total_bytes: u64,
    pub chunk_size: u32,
    pub chunk_hashes: Vec<[u8; 32]>,
    #[serde(with = "crate::wirefmt::byte_array")]
    pub manifest_hash: [u8; 32],
}

impl ChunkedObjectManifest {
    /// Build a manifest from ordered chunk hashes and validate chunk sizing.
    pub fn new(
        resource_id: [u8; 32],
        content_type: impl Into<String>,
        total_bytes: u64,
        chunk_size: u32,
        chunk_hashes: Vec<[u8; 32]>,
    ) -> Result<Self, String> {
        let content_type = content_type.into();
        spine_name::validate_content_type(&content_type)
            .map_err(|e| format!("invalid content_type: {e}"))?;
        if chunk_size == 0 || chunk_size > MAX_RESOURCE_CHUNK {
            return Err(format!(
                "chunk_size must be 1..={MAX_RESOURCE_CHUNK}, got {chunk_size}"
            ));
        }
        let expected_chunks = if total_bytes == 0 {
            0usize
        } else {
            total_bytes.div_ceil(u64::from(chunk_size)) as usize
        };
        if chunk_hashes.len() != expected_chunks {
            return Err(format!(
                "chunk count {} does not match expected {expected_chunks}",
                chunk_hashes.len()
            ));
        }
        let manifest_hash = chunk_manifest_hash(&resource_id, total_bytes, &chunk_hashes);
        Ok(Self {
            resource_id,
            content_type,
            total_bytes,
            chunk_size,
            chunk_hashes,
            manifest_hash,
        })
    }

    /// Verify internal consistency of `manifest_hash` and chunk count.
    pub fn verify_manifest(&self) -> Result<(), String> {
        spine_name::validate_content_type(&self.content_type)
            .map_err(|e| format!("invalid content_type: {e}"))?;
        if self.chunk_size == 0 || self.chunk_size > MAX_RESOURCE_CHUNK {
            return Err("invalid chunk_size".into());
        }
        let expected_chunks = if self.total_bytes == 0 {
            0usize
        } else {
            self.total_bytes.div_ceil(u64::from(self.chunk_size)) as usize
        };
        if self.chunk_hashes.len() != expected_chunks {
            return Err("manifest chunk count mismatch".into());
        }
        let computed = chunk_manifest_hash(&self.resource_id, self.total_bytes, &self.chunk_hashes);
        if computed != self.manifest_hash {
            return Err("manifest_hash mismatch".into());
        }
        Ok(())
    }
}

/// Streaming incremental verifier for chunked transfers beyond 8 MiB: checks
/// every chunk's [`chunk_hash`] on arrival and accumulates the overall Layer 4
/// resource digest (`SHA-256(RESOURCE_ID_DOMAIN || content_type || 0x00 || payload)`)
/// using O(1) memory rather than buffering the full object.
#[derive(Debug, Clone)]
pub struct ChunkedObjectVerifier {
    manifest: ChunkedObjectManifest,
    next_index: usize,
    received_bytes: u64,
    hasher: Sha256,
}

impl ChunkedObjectVerifier {
    /// Start incremental verification against a verified [`ChunkedObjectManifest`].
    pub fn new(manifest: ChunkedObjectManifest) -> Result<Self, String> {
        manifest.verify_manifest()?;
        let mut hasher = Sha256::new();
        hasher.update(spine_name::RESOURCE_ID_DOMAIN);
        hasher.update(manifest.content_type.as_bytes());
        hasher.update([0u8]);
        Ok(Self {
            manifest,
            next_index: 0,
            received_bytes: 0,
            hasher,
        })
    }

    /// Verify and feed the next chunk in order.
    pub fn push_chunk(&mut self, offset: u64, data: &[u8]) -> Result<(), String> {
        if self.next_index >= self.manifest.chunk_hashes.len() {
            return Err("unexpected trailing chunk past manifest end".into());
        }
        if offset != self.received_bytes {
            return Err(format!(
                "chunk offset mismatch: expected {}, got {offset}",
                self.received_bytes
            ));
        }
        if data.is_empty() || data.len() > self.manifest.chunk_size as usize {
            return Err("chunk length out of bounds".into());
        }
        let expected_hash = self.manifest.chunk_hashes[self.next_index];
        let actual_hash = chunk_hash(&self.manifest.resource_id, offset, data);
        if actual_hash != expected_hash {
            return Err(format!("chunk {} digest mismatch", self.next_index));
        }
        self.hasher.update(data);
        self.received_bytes = self
            .received_bytes
            .checked_add(data.len() as u64)
            .ok_or_else(|| "byte offset overflow".to_string())?;
        if self.received_bytes > self.manifest.total_bytes {
            return Err("streamed bytes exceed manifest total_bytes".into());
        }
        self.next_index += 1;
        Ok(())
    }

    /// Finalize verification once all chunks have arrived and verify the
    /// overall Layer 4 `resource_id`.
    pub fn finish(self) -> Result<[u8; 32], String> {
        if self.next_index != self.manifest.chunk_hashes.len()
            || self.received_bytes != self.manifest.total_bytes
        {
            return Err("incomplete chunked transfer".into());
        }
        let actual_rid: [u8; 32] = self.hasher.finalize().into();
        if actual_rid != self.manifest.resource_id {
            return Err("assembled resource_id does not match manifest".into());
        }
        Ok(actual_rid)
    }
}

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

    #[test]
    fn typed_object_and_signed_provenance_verify_and_reject_tampering() {
        let key = owner_key();
        let obj = TypedObject::signed(
            &key,
            "spine.schema/article/v1",
            "application/json",
            br#"{"title":"hello"}"#.to_vec(),
            1_700_000_000,
            vec![[0xAA; 32]],
        )
        .unwrap();
        let rid = obj.verify().unwrap();
        assert_eq!(rid, obj.resource_id().unwrap());

        let mut tampered = obj.clone();
        tampered.payload.push(b' ');
        assert!(tampered.verify().is_err());

        let mut bad_schema = obj.clone();
        bad_schema.schema_id = "spine.schema/other/v1".into();
        assert!(bad_schema.verify().is_err());
    }

    #[test]
    fn chunked_object_verifier_streams_beyond_single_frame_limit_in_o1_memory() {
        let chunk_size = MAX_RESOURCE_CHUNK as usize;
        let total_bytes = 10 * 1024 * 1024u64;
        let content_type = "application/octet-stream";

        let mut rid_hasher = Sha256::new();
        rid_hasher.update(spine_name::RESOURCE_ID_DOMAIN);
        rid_hasher.update(content_type.as_bytes());
        rid_hasher.update([0u8]);
        let chunk_count = total_bytes.div_ceil(chunk_size as u64) as usize;
        for i in 0..chunk_count {
            let len = (total_bytes as usize - i * chunk_size).min(chunk_size);
            let buf = vec![(i & 0xFF) as u8; len];
            rid_hasher.update(&buf);
        }
        let rid: [u8; 32] = rid_hasher.finalize().into();

        let mut hashes = Vec::with_capacity(chunk_count);
        for i in 0..chunk_count {
            let offset = (i * chunk_size) as u64;
            let len = (total_bytes as usize - i * chunk_size).min(chunk_size);
            let buf = vec![(i & 0xFF) as u8; len];
            hashes.push(chunk_hash(&rid, offset, &buf));
        }

        let manifest =
            ChunkedObjectManifest::new(rid, content_type, total_bytes, MAX_RESOURCE_CHUNK, hashes)
                .unwrap();
        let mut verifier = ChunkedObjectVerifier::new(manifest).unwrap();
        for i in 0..chunk_count {
            let offset = (i * chunk_size) as u64;
            let len = (total_bytes as usize - i * chunk_size).min(chunk_size);
            let buf = vec![(i & 0xFF) as u8; len];
            verifier.push_chunk(offset, &buf).unwrap();
        }
        assert_eq!(verifier.finish().unwrap(), rid);
    }
}
