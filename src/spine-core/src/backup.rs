//! Authenticated encrypted backup and restore for a SPINE node's persistent
//! [`StorageBackend`] state.
//!
//! Format (`SPBK` v1):
//! - `0..4`: ASCII magic `b"SPBK"`
//! - `4`: format version (`1u8`)
//! - `5..17`: 12-byte random AES-256-GCM nonce
//! - `17..`: AES-256-GCM ciphertext + 16-byte authentication tag over the
//!   deterministic length-prefixed binary payload, authenticated with AAD
//!   `BACKUP_AAD_DOMAIN || header[0..5]`.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{bail, ensure, Context, Result};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use spine_storage::{
    migrate_storage, schema_version, StorageBackend, CURRENT_SCHEMA_VERSION, META_NAMESPACE,
};
use std::collections::BTreeMap;
use tracing::info;
use zeroize::Zeroizing;

use crate::authority_ledger::{
    FLOOR_NAMESPACE, NONCE_NAMESPACE, RECEIPT_NAMESPACE, USAGE_NAMESPACE,
};

/// Domain-separation prefix for encrypted node storage backup AAD.
pub const BACKUP_AAD_DOMAIN: &[u8] = b"spine-storage-backup-v1\0";

const MAGIC: &[u8; 4] = b"SPBK";
const FORMAT_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = 4 + 1 + NONCE_LEN;

/// Every durable namespace owned by a `spine-core` node.
pub const ALL_NODE_NAMESPACES: &[&str] = &[
    META_NAMESPACE,
    "spine-name-publishers-v1",
    "spine-name-successions-v1",
    "spine-name-equivocations-v1",
    "spine-mesh-successions-v1",
    "spine-mesh-equivocations-v1",
    "spine-mesh-replicas-v1",
    "spine-resources-v3",
    "spine-resources-meta-v3",
    "spine-authority-nonces-v1",
    "spine-authority-usage-v1",
    "spine-authority-floor-v1",
    "spine-authority-receipts-v1",
    "spine-tasks-v1",
    "spine-task-knowledge-v1",
];

/// The authority ledger namespaces, which a restore merges instead of
/// overwriting.
const AUTHORITY_NAMESPACES: [&str; 4] = [
    NONCE_NAMESPACE,
    USAGE_NAMESPACE,
    FLOOR_NAMESPACE,
    RECEIPT_NAMESPACE,
];

/// Summary of an exported, verified, or restored backup archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSummary {
    pub schema_version: u32,
    pub namespaces: usize,
    pub entries: usize,
    pub plaintext_bytes: usize,
}

struct BackupNamespace {
    name: String,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
}

struct BackupPayload {
    schema_version: u32,
    namespaces: Vec<BackupNamespace>,
}

fn encode_payload(payload: &BackupPayload) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&payload.schema_version.to_be_bytes());
    let ns_count = u32::try_from(payload.namespaces.len()).context("too many namespaces")?;
    out.extend_from_slice(&ns_count.to_be_bytes());
    for ns in &payload.namespaces {
        let name_bytes = ns.name.as_bytes();
        let name_len = u32::try_from(name_bytes.len()).context("namespace name too long")?;
        out.extend_from_slice(&name_len.to_be_bytes());
        out.extend_from_slice(name_bytes);
        let entry_count = u32::try_from(ns.entries.len()).context("too many namespace entries")?;
        out.extend_from_slice(&entry_count.to_be_bytes());
        for (k, v) in &ns.entries {
            let k_len = u32::try_from(k.len()).context("backup key too long")?;
            let v_len = u32::try_from(v.len()).context("backup value too long")?;
            out.extend_from_slice(&k_len.to_be_bytes());
            out.extend_from_slice(k);
            out.extend_from_slice(&v_len.to_be_bytes());
            out.extend_from_slice(v);
        }
    }
    Ok(out)
}

fn read_u32(slice: &mut &[u8]) -> Result<u32> {
    ensure!(slice.len() >= 4, "backup payload truncated reading u32");
    let (head, rest) = slice.split_at(4);
    *slice = rest;
    Ok(u32::from_be_bytes([head[0], head[1], head[2], head[3]]))
}

fn read_bytes<'a>(slice: &mut &'a [u8], len: usize) -> Result<&'a [u8]> {
    ensure!(slice.len() >= len, "backup payload truncated reading bytes");
    let (head, rest) = slice.split_at(len);
    *slice = rest;
    Ok(head)
}

fn decode_payload(mut bytes: &[u8]) -> Result<BackupPayload> {
    let schema_version = read_u32(&mut bytes)?;
    let ns_count = read_u32(&mut bytes)? as usize;
    let mut namespaces = Vec::with_capacity(ns_count.min(64));
    for _ in 0..ns_count {
        let name_len = read_u32(&mut bytes)? as usize;
        let name_raw = read_bytes(&mut bytes, name_len)?;
        let name = std::str::from_utf8(name_raw)
            .context("backup namespace name is not valid UTF-8")?
            .to_string();
        let entry_count = read_u32(&mut bytes)? as usize;
        let mut entries = Vec::with_capacity(entry_count.min(1024));
        for _ in 0..entry_count {
            let k_len = read_u32(&mut bytes)? as usize;
            let key = read_bytes(&mut bytes, k_len)?.to_vec();
            let v_len = read_u32(&mut bytes)? as usize;
            let value = read_bytes(&mut bytes, v_len)?.to_vec();
            entries.push((key, value));
        }
        namespaces.push(BackupNamespace { name, entries });
    }
    ensure!(
        bytes.is_empty(),
        "backup payload contains {} trailing bytes",
        bytes.len()
    );
    Ok(BackupPayload {
        schema_version,
        namespaces,
    })
}

fn aad_for(header_prefix: &[u8; 5]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(BACKUP_AAD_DOMAIN.len() + header_prefix.len());
    aad.extend_from_slice(BACKUP_AAD_DOMAIN);
    aad.extend_from_slice(header_prefix);
    aad
}

/// Export the requested `namespaces` from `backend` into an authenticated
/// AES-256-GCM encrypted backup blob.
pub fn export_encrypted_backup(
    backend: &dyn StorageBackend,
    namespaces: &[&str],
    key: &[u8; 32],
) -> Result<(Vec<u8>, BackupSummary)> {
    let version = schema_version(backend)?;
    let mut ns_blocks = Vec::new();
    let mut total_entries = 0usize;

    for &ns in namespaces {
        let mut rows = backend.scan(ns, None)?;
        rows.sort_by(|(a, _), (b, _)| a.cmp(b));
        if rows.is_empty() {
            continue;
        }
        total_entries += rows.len();
        ns_blocks.push(BackupNamespace {
            name: ns.to_string(),
            entries: rows,
        });
    }

    let payload = BackupPayload {
        schema_version: version,
        namespaces: ns_blocks,
    };
    let plaintext = Zeroizing::new(encode_payload(&payload)?);

    let mut header_prefix = [0u8; 5];
    header_prefix[..4].copy_from_slice(MAGIC);
    header_prefix[4] = FORMAT_VERSION;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte AES-256 key");
    let aad = aad_for(&header_prefix);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("encrypting backup payload failed"))?;

    let mut blob = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    blob.extend_from_slice(&header_prefix);
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);

    let summary = BackupSummary {
        schema_version: version,
        namespaces: payload.namespaces.len(),
        entries: total_entries,
        plaintext_bytes: plaintext.len(),
    };
    Ok((blob, summary))
}

fn decrypt_and_decode(blob: &[u8], key: &[u8; 32]) -> Result<(BackupPayload, usize)> {
    ensure!(
        blob.len() > HEADER_LEN + 16,
        "backup archive is truncated or missing authentication tag"
    );
    ensure!(&blob[..4] == MAGIC, "invalid backup archive magic");
    ensure!(
        blob[4] == FORMAT_VERSION,
        "unsupported backup archive format version {}",
        blob[4]
    );
    let mut header_prefix = [0u8; 5];
    header_prefix.copy_from_slice(&blob[..5]);
    let nonce = Nonce::from_slice(&blob[5..HEADER_LEN]);
    let ciphertext = &blob[HEADER_LEN..];

    let cipher = Aes256Gcm::new_from_slice(key).expect("32-byte AES-256 key");
    let aad = aad_for(&header_prefix);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                anyhow::anyhow!("backup authentication failed: wrong key or tampered archive")
            })?,
    );
    let plaintext_len = plaintext.len();
    let payload = decode_payload(&plaintext).context("decoding backup payload")?;
    if payload.schema_version > CURRENT_SCHEMA_VERSION {
        bail!(
            "backup schema version {} is newer than supported version {}",
            payload.schema_version,
            CURRENT_SCHEMA_VERSION
        );
    }
    Ok((payload, plaintext_len))
}

/// Decrypt and authenticate a backup blob without modifying any storage backend.
pub fn verify_encrypted_backup(blob: &[u8], key: &[u8; 32]) -> Result<BackupSummary> {
    let (payload, plaintext_bytes) = decrypt_and_decode(blob, key)?;
    let entries = payload.namespaces.iter().map(|n| n.entries.len()).sum();
    Ok(BackupSummary {
        schema_version: payload.schema_version,
        namespaces: payload.namespaces.len(),
        entries,
        plaintext_bytes,
    })
}

/// Whether `value` is a well-formed authority row of format version 1 with at
/// least `min_len` bytes; the first byte of every authority row is its version.
fn is_v1_row(value: &[u8], min_len: usize) -> bool {
    value.len() >= min_len && value[0] == 1
}

fn be_u64(value: &[u8], at: usize) -> u64 {
    let mut part = [0u8; 8];
    part.copy_from_slice(&value[at..at + 8]);
    u64::from_be_bytes(part)
}

/// Whether the backup's authority row `incoming` may replace the row
/// `existing` under the same key: only when the backup's row is certainly not
/// behind. Anything that cannot be compared keeps the existing row.
fn incoming_row_is_ahead(namespace: &str, existing: &[u8], incoming: &[u8]) -> bool {
    if namespace == FLOOR_NAMESPACE {
        // `01` then the low-water mark (u64): the mark only rises.
        is_v1_row(existing, 9)
            && existing.len() == 9
            && is_v1_row(incoming, 9)
            && incoming.len() == 9
            && be_u64(incoming, 1) > be_u64(existing, 1)
    } else if namespace == USAGE_NAMESPACE {
        // `01`, calls, cost, bytes, expires, window: replace only when every
        // spent total is at least the existing one (the window travels with
        // its row).
        is_v1_row(existing, 35)
            && is_v1_row(incoming, 35)
            && (1..=17)
                .step_by(8)
                .all(|at| be_u64(incoming, at) >= be_u64(existing, at))
    } else {
        // Nonce and receipt rows are keyed by what they record: the existing
        // row is kept.
        false
    }
}

/// The rows of authority namespace `namespace` from a backup that may be
/// written to a store that already holds rows there without lowering what the
/// store has recorded: rows missing from the store are added (nonces are
/// unioned), and a row the store already has is replaced only when the backup's
/// is ahead ([`incoming_row_is_ahead`]). With no existing rows, every row is
/// returned.
fn authority_rows_to_restore<'a>(
    backend: &dyn StorageBackend,
    namespace: &str,
    entries: &'a [(Vec<u8>, Vec<u8>)],
) -> Result<Vec<(&'a [u8], &'a [u8])>> {
    let existing: BTreeMap<Vec<u8>, Vec<u8>> = backend.scan(namespace, None)?.into_iter().collect();
    let mut rows = Vec::with_capacity(entries.len());
    for (key, value) in entries {
        let take = match existing.get(key) {
            None => true,
            Some(held) => incoming_row_is_ahead(namespace, held, value),
        };
        if take {
            rows.push((key.as_slice(), value.as_slice()));
        }
    }
    Ok(rows)
}

/// Authenticate, decrypt, and restore an encrypted backup blob into `backend`.
///
/// Verification completes before any row is written. After restoring all rows,
/// [`migrate_storage`] brings older backups forward to [`CURRENT_SCHEMA_VERSION`].
///
/// The authority ledger namespaces (nonces, usage, low-water mark, receipts)
/// are merged, never lowered: a node that kept running after the backup was
/// taken has recorded more than the backup holds. Into a store that has no
/// rows in such a namespace every backup row is restored as is; where the
/// store already has rows, rows it lacks are added, and a row it has is kept
/// unless the backup's is ahead (a higher low-water mark; usage totals none of
/// which is lower). The number of rows kept this way is logged. Other
/// namespaces are overwritten as before. The returned counts describe the
/// backup's contents.
pub fn restore_encrypted_backup(
    backend: &dyn StorageBackend,
    blob: &[u8],
    key: &[u8; 32],
) -> Result<BackupSummary> {
    let (payload, plaintext_bytes) = decrypt_and_decode(blob, key)?;
    let mut total_entries = 0usize;
    for ns in &payload.namespaces {
        let refs: Vec<(&[u8], &[u8])> = if AUTHORITY_NAMESPACES.contains(&ns.name.as_str()) {
            let rows = authority_rows_to_restore(backend, &ns.name, &ns.entries)?;
            if rows.len() < ns.entries.len() {
                info!(
                    namespace = %ns.name,
                    kept = ns.entries.len() - rows.len(),
                    "backup restore kept existing authority ledger rows that were not behind the backup"
                );
            }
            rows
        } else {
            ns.entries
                .iter()
                .map(|(k, v)| (k.as_slice(), v.as_slice()))
                .collect()
        };
        backend.batch_put(&ns.name, &refs)?;
        total_entries += ns.entries.len();
    }
    migrate_storage(backend)?;
    Ok(BackupSummary {
        schema_version: CURRENT_SCHEMA_VERSION,
        namespaces: payload.namespaces.len(),
        entries: total_entries,
        plaintext_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use spine_storage::InMemoryBackend;

    #[test]
    fn backup_round_trip_and_tamper_rejection() {
        let src = InMemoryBackend::new();
        migrate_storage(&src).unwrap();
        src.put("spine-name-publishers-v1", b"k1", b"v1").unwrap();
        src.put("spine-resources-v3", b"h1", b"blob-bytes").unwrap();

        let key = [0x42u8; 32];
        let (blob, exported) = export_encrypted_backup(&src, ALL_NODE_NAMESPACES, &key).unwrap();
        assert_eq!(exported.schema_version, CURRENT_SCHEMA_VERSION);
        assert_eq!(exported.namespaces, 3); // meta + names + resources
        assert_eq!(exported.entries, 3);

        // Verify without restoring.
        let verified = verify_encrypted_backup(&blob, &key).unwrap();
        assert_eq!(verified, exported);

        // Wrong key is rejected.
        let wrong_key = [0x99u8; 32];
        assert!(verify_encrypted_backup(&blob, &wrong_key).is_err());

        // Single flipped ciphertext byte is rejected.
        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let dst_bad = InMemoryBackend::new();
        assert!(restore_encrypted_backup(&dst_bad, &tampered, &key).is_err());
        assert_eq!(dst_bad.count("spine-name-publishers-v1").unwrap(), 0);

        // Clean restore populates every namespace and version.
        let dst = InMemoryBackend::new();
        let restored = restore_encrypted_backup(&dst, &blob, &key).unwrap();
        assert_eq!(restored.entries, 3);
        assert_eq!(
            dst.get("spine-name-publishers-v1", b"k1").unwrap(),
            Some(b"v1".to_vec())
        );
        assert_eq!(
            dst.get("spine-resources-v3", b"h1").unwrap(),
            Some(b"blob-bytes".to_vec())
        );
        assert_eq!(schema_version(&dst).unwrap(), CURRENT_SCHEMA_VERSION);
    }

    fn floor_row(mark: u64) -> Vec<u8> {
        let mut v = vec![1u8];
        v.extend_from_slice(&mark.to_be_bytes());
        v
    }

    fn usage_row(calls: u64, cost: u64, bytes: u64) -> Vec<u8> {
        let mut v = vec![1u8];
        for n in [calls, cost, bytes, 9_999] {
            v.extend_from_slice(&n.to_be_bytes());
        }
        v.extend_from_slice(&0u16.to_be_bytes());
        v
    }

    fn nonce_row(time: u64) -> Vec<u8> {
        let mut v = vec![1u8];
        v.extend_from_slice(&time.to_be_bytes());
        v.extend_from_slice(&[7u8; 32]);
        v
    }

    const KEY: [u8; 32] = [0x42u8; 32];

    fn backup_of(src: &InMemoryBackend) -> Vec<u8> {
        export_encrypted_backup(src, ALL_NODE_NAMESPACES, &KEY)
            .unwrap()
            .0
    }

    #[test]
    fn restore_into_empty_store_restores_authority_rows_as_is() {
        let src = InMemoryBackend::new();
        migrate_storage(&src).unwrap();
        src.put(FLOOR_NAMESPACE, b"floor", &floor_row(100)).unwrap();
        src.put(USAGE_NAMESPACE, &[3u8; 32], &usage_row(2, 5, 7))
            .unwrap();
        src.put(NONCE_NAMESPACE, &[4u8; 48], &nonce_row(120))
            .unwrap();
        let blob = backup_of(&src);

        let dst = InMemoryBackend::new();
        restore_encrypted_backup(&dst, &blob, &KEY).unwrap();
        assert_eq!(
            dst.get(FLOOR_NAMESPACE, b"floor").unwrap(),
            Some(floor_row(100))
        );
        assert_eq!(
            dst.get(USAGE_NAMESPACE, &[3u8; 32]).unwrap(),
            Some(usage_row(2, 5, 7))
        );
        assert_eq!(
            dst.get(NONCE_NAMESPACE, &[4u8; 48]).unwrap(),
            Some(nonce_row(120))
        );
    }

    #[test]
    fn restore_over_a_running_store_does_not_lower_the_authority_ledger() {
        let src = InMemoryBackend::new();
        migrate_storage(&src).unwrap();
        src.put(FLOOR_NAMESPACE, b"floor", &floor_row(100)).unwrap();
        src.put(USAGE_NAMESPACE, &[3u8; 32], &usage_row(2, 5, 7))
            .unwrap();
        src.put(USAGE_NAMESPACE, &[5u8; 32], &usage_row(1, 1, 1))
            .unwrap();
        src.put(NONCE_NAMESPACE, &[4u8; 48], &nonce_row(120))
            .unwrap();
        let blob = backup_of(&src);

        // A node that kept running after the backup.
        let dst = InMemoryBackend::new();
        migrate_storage(&dst).unwrap();
        dst.put(FLOOR_NAMESPACE, b"floor", &floor_row(500)).unwrap();
        dst.put(USAGE_NAMESPACE, &[3u8; 32], &usage_row(9, 9, 9))
            .unwrap();
        // Ahead in one total but behind in another: not comparable, kept.
        dst.put(USAGE_NAMESPACE, &[5u8; 32], &usage_row(0, 4, 1))
            .unwrap();
        dst.put(NONCE_NAMESPACE, &[8u8; 48], &nonce_row(600))
            .unwrap();
        restore_encrypted_backup(&dst, &blob, &KEY).unwrap();

        assert_eq!(
            dst.get(FLOOR_NAMESPACE, b"floor").unwrap(),
            Some(floor_row(500))
        );
        assert_eq!(
            dst.get(USAGE_NAMESPACE, &[3u8; 32]).unwrap(),
            Some(usage_row(9, 9, 9))
        );
        assert_eq!(
            dst.get(USAGE_NAMESPACE, &[5u8; 32]).unwrap(),
            Some(usage_row(0, 4, 1))
        );
        // Nonces recorded after the backup survive, and the backup's are added.
        assert_eq!(
            dst.get(NONCE_NAMESPACE, &[8u8; 48]).unwrap(),
            Some(nonce_row(600))
        );
        assert_eq!(
            dst.get(NONCE_NAMESPACE, &[4u8; 48]).unwrap(),
            Some(nonce_row(120))
        );
    }

    #[test]
    fn restore_raises_authority_rows_the_backup_is_ahead_on() {
        let src = InMemoryBackend::new();
        migrate_storage(&src).unwrap();
        src.put(FLOOR_NAMESPACE, b"floor", &floor_row(700)).unwrap();
        src.put(USAGE_NAMESPACE, &[3u8; 32], &usage_row(9, 9, 9))
            .unwrap();
        let blob = backup_of(&src);

        let dst = InMemoryBackend::new();
        migrate_storage(&dst).unwrap();
        dst.put(FLOOR_NAMESPACE, b"floor", &floor_row(500)).unwrap();
        dst.put(USAGE_NAMESPACE, &[3u8; 32], &usage_row(2, 5, 7))
            .unwrap();
        restore_encrypted_backup(&dst, &blob, &KEY).unwrap();
        assert_eq!(
            dst.get(FLOOR_NAMESPACE, b"floor").unwrap(),
            Some(floor_row(700))
        );
        assert_eq!(
            dst.get(USAGE_NAMESPACE, &[3u8; 32]).unwrap(),
            Some(usage_row(9, 9, 9))
        );
    }
}
