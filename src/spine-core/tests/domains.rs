//! The domain strings of every signed or hashed object in the workspace.
//!
//! A domain string is the prefix that keeps a signature or hash made for one
//! purpose from being a valid one for another. Two rules make that hold, and
//! this file checks them over all the strings in one place:
//!
//! * each ends in exactly one zero byte, and has none before it, so the end
//!   of the text is unambiguous;
//! * none is a prefix of another (and no two are equal), so the bytes that
//!   follow one cannot be read as a longer domain.
//!
//! A new domain string is added to [`domains`]; a test that fails here means
//! the new string breaks a rule, not that the test is out of date.
//!
//! Historical collision guard: the retired v1 mesh session handshake
//! (`spine-mesh-hs-v1` and its sub-labels, superseded by the NUL-terminated
//! hybrid handshake v2 labels in [`domains`]) is retained in
//! [`LEGACY_MESH_SESSION_V1_LABELS`] solely so no current domain string can
//! ever share a prefix with a retired v1 wire label.

/// Every domain string, with the name of the constant that holds it.
fn domains() -> Vec<(&'static str, &'static [u8])> {
    vec![
        // spine-core
        ("BACKUP_AAD_DOMAIN", spine_core::backup::BACKUP_AAD_DOMAIN),
        // spine-authority
        ("GRANT_DOMAIN", spine_authority::GRANT_DOMAIN),
        ("GRANT_ID_DOMAIN", spine_authority::GRANT_ID_DOMAIN),
        ("INVOCATION_DOMAIN", spine_authority::INVOCATION_DOMAIN),
        (
            "INVOCATION_ID_DOMAIN",
            spine_authority::INVOCATION_ID_DOMAIN,
        ),
        ("RECEIPT_DOMAIN", spine_authority::RECEIPT_DOMAIN),
        ("REVOCATION_DOMAIN", spine_authority::REVOCATION_DOMAIN),
        (
            "REVOCATION_ID_DOMAIN",
            spine_authority::REVOCATION_ID_DOMAIN,
        ),
        ("FEED_HEAD_DOMAIN", spine_authority::FEED_HEAD_DOMAIN),
        ("FEED_DIGEST_DOMAIN", spine_authority::FEED_DIGEST_DOMAIN),
        // spine-protocol
        ("RESULT_DOMAIN", spine_protocol::auth::RESULT_DOMAIN),
        ("OP_DOMAIN", spine_protocol::auth::OP_DOMAIN),
        ("IDENTIFY_DOMAIN", spine_protocol::identify::IDENTIFY_DOMAIN),
        (
            "TRANSCRIPT_DOMAIN",
            spine_protocol::identify::TRANSCRIPT_DOMAIN,
        ),
        ("SESSION_DOMAIN", spine_protocol::identify::SESSION_DOMAIN),
        (
            "DELETE_RESOURCE_DOMAIN",
            spine_protocol::resource::DELETE_RESOURCE_DOMAIN,
        ),
        (
            "CHUNK_HASH_DOMAIN",
            spine_protocol::resource::CHUNK_HASH_DOMAIN,
        ),
        (
            "CHUNK_MANIFEST_DOMAIN",
            spine_protocol::resource::CHUNK_MANIFEST_DOMAIN,
        ),
        (
            "PROVENANCE_DOMAIN",
            spine_protocol::resource::PROVENANCE_DOMAIN,
        ),
        (
            "MESH_TASK_SESSION_DOMAIN",
            spine_protocol::tasks::MESH_TASK_SESSION_DOMAIN,
        ),
        (
            "MESH_TASK_OP_DOMAIN",
            spine_protocol::tasks::MESH_TASK_OP_DOMAIN,
        ),
        // spine-name
        ("RESOURCE_ID_DOMAIN", spine_name::RESOURCE_ID_DOMAIN),
        ("SIGNING_DOMAIN", spine_name::record::SIGNING_DOMAIN),
        (
            "SUCCESSION_SIGNING_DOMAIN",
            spine_name::succession::SUCCESSION_SIGNING_DOMAIN,
        ),
        (
            "SUCCESSION_ENTRY_DOMAIN",
            spine_name::succession::SUCCESSION_ENTRY_DOMAIN,
        ),
        (
            "SUCCESSION_COMMITMENT_DOMAIN",
            spine_name::succession::SUCCESSION_COMMITMENT_DOMAIN,
        ),
        (
            "LABEL_ATTESTATION_DOMAIN",
            spine_name::LABEL_ATTESTATION_DOMAIN,
        ),
        (
            "PROVIDER_ATTESTATION_DOMAIN",
            spine_name::PROVIDER_ATTESTATION_DOMAIN,
        ),
        // spine-mesh
        ("AGENT_ID_DOMAIN", spine_mesh::AGENT_ID_DOMAIN),
        ("ENVELOPE_SIG_DOMAIN", spine_mesh::mesh::ENVELOPE_SIG_DOMAIN),
        // spine-session (v2 hybrid X25519 + ML-KEM-768)
        ("PROTOCOL_LABEL", spine_session::handshake::PROTOCOL_LABEL),
        ("DOMAIN_MIX_KEY", spine_session::handshake::DOMAIN_MIX_KEY),
        ("DOMAIN_RESP_SIG", spine_session::handshake::DOMAIN_RESP_SIG),
        ("DOMAIN_INIT_SIG", spine_session::handshake::DOMAIN_INIT_SIG),
        ("DOMAIN_MSG3_KEY", spine_session::handshake::DOMAIN_MSG3_KEY),
        ("DOMAIN_CONFIRM", spine_session::handshake::DOMAIN_CONFIRM),
        ("DOMAIN_INFO_I2R", spine_session::handshake::DOMAIN_INFO_I2R),
        ("DOMAIN_INFO_R2I", spine_session::handshake::DOMAIN_INFO_R2I),
        (
            "DOMAIN_INFO_EXPORTER",
            spine_session::handshake::DOMAIN_INFO_EXPORTER,
        ),
        ("DOMAIN_REKEY", spine_session::handshake::DOMAIN_REKEY),
        ("DOMAIN_EXPORT", spine_session::handshake::DOMAIN_EXPORT),
    ]
}

/// Retired v1 mesh session handshake labels, retained to prevent prefix
/// collisions with legacy traffic.
const LEGACY_MESH_SESSION_V1_LABELS: [&[u8]; 5] = [
    b"spine-mesh-hs-v1",
    b"spine-mesh-hs-v1/initiator",
    b"spine-mesh-hs-v1/responder",
    b"spine-mesh-i2r",
    b"spine-mesh-r2i",
];

#[test]
fn every_domain_ends_in_exactly_one_zero_byte() {
    for (name, domain) in domains() {
        assert!(!domain.is_empty(), "{name} is empty");
        assert_eq!(
            domain.last(),
            Some(&0u8),
            "{name} does not end in a zero byte"
        );
        let zeros = domain.iter().filter(|byte| **byte == 0).count();
        assert_eq!(
            zeros, 1,
            "{name} holds {zeros} zero bytes, want exactly the last"
        );
    }
}

#[test]
fn every_domain_is_printable_text_before_the_zero_byte() {
    for (name, domain) in domains() {
        let text = &domain[..domain.len() - 1];
        assert!(
            text.iter().all(|byte| (0x21..=0x7e).contains(byte)),
            "{name} has a space, a control or a non-ASCII byte before its zero byte"
        );
    }
}

#[test]
fn no_domain_is_a_prefix_of_another_and_none_repeats() {
    let all = domains();
    for (index, (name, domain)) in all.iter().enumerate() {
        for (other_index, (other_name, other)) in all.iter().enumerate() {
            if index == other_index {
                continue;
            }
            assert_ne!(domain, other, "{name} and {other_name} are the same string");
            assert!(
                !other.starts_with(domain),
                "{name} is a prefix of {other_name}"
            );
        }
    }
}

#[test]
fn no_domain_collides_with_a_mesh_session_label() {
    for (name, domain) in domains() {
        // The text without the zero byte, the way a label would be compared.
        let text = &domain[..domain.len() - 1];
        for label in LEGACY_MESH_SESSION_V1_LABELS {
            assert!(
                !label.starts_with(text) && !text.starts_with(label),
                "{name} and the label {:?} share a prefix",
                String::from_utf8_lossy(label)
            );
        }
    }
}
