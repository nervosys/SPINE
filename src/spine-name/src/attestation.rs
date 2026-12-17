//! Human-meaningful labels as signed attestations outside the name trust path.
//!
//! Self-certifying `did:` names carry an Ed25519 public key and need no
//! central registry. When a human or agent wants a memorable label ("search",
//! "billing.acme", "alice") for a `did:` name, that mapping is an *opinion*
//! signed by an attester, never a replacement for the name's own key:
//!
//! * A [`LabelAttestation`] binds a UTF-8 label to a target `spine://did:.../`
//!   name, signed by an attester's Ed25519 key with a bounded validity window.
//! * Name resolution and record verification never consult attestations. A
//!   caller that chooses to follow a label decides separately which attesters
//!   it trusts, and still resolves and verifies the target `did:` name on its
//!   own cryptographic authority.
//!
//! Provisional: the owner's to overturn.

use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};

use crate::pubkey;
use crate::record::{MAX_CLOCK_SKEW_SECS, MAX_RECORD_TTL_SECS};
use crate::uri::SpineUri;

/// Domain-separation prefix for signing a [`LabelAttestation`].
pub const LABEL_ATTESTATION_DOMAIN: &[u8] = b"spine/label-attestation/v1\x00";

/// Maximum UTF-8 byte length of a human-meaningful label.
pub const MAX_LABEL_BYTES: usize = 128;

/// Maximum UTF-8 byte length of an optional human note.
pub const MAX_NOTE_BYTES: usize = 512;

/// Maximum validity lifetime of a label attestation (30 days).
pub const MAX_ATTESTATION_TTL_SECS: u64 = 30 * 24 * 3600;

/// Format version of [`LabelAttestation`].
pub const LABEL_ATTESTATION_VERSION: u64 = 1;

/// Why a [`LabelAttestation`] was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttestationError {
    #[error("unsupported label attestation version {0}")]
    UnknownVersion(u64),
    #[error("invalid label: {0}")]
    InvalidLabel(&'static str),
    #[error("invalid note: {0}")]
    InvalidNote(&'static str),
    #[error("target must be a self-certifying did: name")]
    TargetNotDid,
    #[error("invalid validity window: {0}")]
    InvalidWindow(&'static str),
    #[error("attester public key is not canonical or valid")]
    InvalidAttesterKey,
    #[error("attestation signature did not verify")]
    BadSignature,
    #[error("attestation is post-dated beyond allowed clock skew")]
    PostDated,
    #[error("attestation has expired")]
    Expired,
}

/// A signed statement by `attester` asserting that `label` refers to `target`.
///
/// Outside the name resolution trust path: resolving `target` still verifies
/// directly against `target`'s own self-certifying key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabelAttestation {
    /// Format version (`1`).
    pub version: u64,
    /// Human-meaningful label (1..=128 printable UTF-8 bytes, no control chars).
    pub label: String,
    /// Target self-certifying `spine://did:.../` URI.
    pub target: SpineUri,
    /// Ed25519 public key of the party making the attestation.
    pub attester: [u8; 32],
    /// Unix seconds when the attestation was issued.
    pub issued_at: u64,
    /// Unix seconds when the attestation expires (strictly after `issued_at`).
    pub expires_at: u64,
    /// Optional human-readable context (at most 512 bytes, no control chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Strict Ed25519 signature over [`Self::signing_bytes`] by `attester`.
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

mod sig_bytes {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(sig: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex_encode(sig))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 64], D::Error> {
        let s: String = serde::Deserialize::deserialize(deserializer)?;
        let bytes = hex_decode(&s).ok_or_else(|| serde::de::Error::custom("invalid hex sig"))?;
        bytes
            .try_into()
            .map_err(|_| serde::de::Error::custom("signature must be 64 bytes"))
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn hex_decode(s: &str) -> Option<Vec<u8>> {
        if !s.len().is_multiple_of(2) {
            return None;
        }
        let mut out = Vec::with_capacity(s.len() / 2);
        let b = s.as_bytes();
        for pair in b.as_chunks::<2>().0 {
            let hi = nibble(pair[0])?;
            let lo = nibble(pair[1])?;
            out.push((hi << 4) | lo);
        }
        Some(out)
    }

    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
}

fn validate_label(label: &str) -> Result<(), AttestationError> {
    if label.is_empty() || label.len() > MAX_LABEL_BYTES {
        return Err(AttestationError::InvalidLabel(
            "label must be 1 to 128 UTF-8 bytes",
        ));
    }
    if label.trim() != label {
        return Err(AttestationError::InvalidLabel(
            "label must not have leading or trailing whitespace",
        ));
    }
    if label.chars().any(char::is_control) {
        return Err(AttestationError::InvalidLabel(
            "label must not contain control characters",
        ));
    }
    Ok(())
}

fn validate_note(note: Option<&str>) -> Result<(), AttestationError> {
    if let Some(text) = note {
        if text.len() > MAX_NOTE_BYTES {
            return Err(AttestationError::InvalidNote(
                "note must be at most 512 UTF-8 bytes",
            ));
        }
        if text.chars().any(char::is_control) {
            return Err(AttestationError::InvalidNote(
                "note must not contain control characters",
            ));
        }
    }
    Ok(())
}

impl LabelAttestation {
    /// Create and sign a new [`LabelAttestation`] binding `label` to `target`.
    pub fn issue(
        signer: &SigningKey,
        label: impl Into<String>,
        target: SpineUri,
        issued_at: u64,
        ttl_secs: u64,
        note: Option<String>,
    ) -> Result<Self, AttestationError> {
        let label = label.into();
        if ttl_secs == 0 || ttl_secs > MAX_ATTESTATION_TTL_SECS {
            return Err(AttestationError::InvalidWindow(
                "ttl_secs must be between 1 and 30 days",
            ));
        }
        let expires_at = issued_at
            .checked_add(ttl_secs)
            .ok_or(AttestationError::InvalidWindow("expires_at overflow"))?;
        let mut att = Self {
            version: LABEL_ATTESTATION_VERSION,
            label,
            target,
            attester: signer.verifying_key().to_bytes(),
            issued_at,
            expires_at,
            note,
            signature: [0u8; 64],
        };
        att.validate_fields()?;
        let bytes = att.signing_bytes();
        att.signature = signer.sign(&bytes).to_bytes();
        Ok(att)
    }

    /// Canonical, injective byte sequence covered by `signature`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        fn put_str(out: &mut Vec<u8>, s: &str) {
            out.extend_from_slice(&(s.len() as u32).to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(LABEL_ATTESTATION_DOMAIN);
        out.extend_from_slice(&self.version.to_be_bytes());
        put_str(&mut out, &self.label);
        put_str(&mut out, &self.target.to_string());
        out.extend_from_slice(&self.attester);
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        match &self.note {
            Some(n) => {
                out.push(1);
                put_str(&mut out, n);
            }
            None => out.push(0),
        }
        out
    }

    fn validate_fields(&self) -> Result<(), AttestationError> {
        if self.version != LABEL_ATTESTATION_VERSION {
            return Err(AttestationError::UnknownVersion(self.version));
        }
        validate_label(&self.label)?;
        validate_note(self.note.as_deref())?;
        if self.target.public_key().is_none() {
            return Err(AttestationError::TargetNotDid);
        }
        if self.expires_at <= self.issued_at {
            return Err(AttestationError::InvalidWindow(
                "expires_at must be strictly greater than issued_at",
            ));
        }
        let lifetime = self.expires_at - self.issued_at;
        if lifetime > MAX_ATTESTATION_TTL_SECS {
            return Err(AttestationError::InvalidWindow(
                "lifetime exceeds 30-day maximum",
            ));
        }
        let _ = MAX_RECORD_TTL_SECS;
        Ok(())
    }

    /// Verify structure, canonical attester key, strict Ed25519 signature, and
    /// validity window at Unix time `now`.
    pub fn verify_at(&self, now: u64) -> Result<(), AttestationError> {
        self.validate_fields()?;
        if self.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(AttestationError::PostDated);
        }
        if now >= self.expires_at {
            return Err(AttestationError::Expired);
        }
        let vk = pubkey::parse(&self.attester).map_err(|_| AttestationError::InvalidAttesterKey)?;
        let sig = Signature::from_bytes(&self.signature);
        vk.verify_strict(&self.signing_bytes(), &sig)
            .map_err(|_| AttestationError::BadSignature)
    }

    /// Whether the attestation is expired at `now`.
    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn label_attestation_roundtrips_and_rejects_tampering_and_expiry() {
        let attester = key(10);
        let target_key = key(20).verifying_key().to_bytes();
        let target = SpineUri::did(target_key).with_path("/search");

        let att = LabelAttestation::issue(
            &attester,
            "acme.search",
            target.clone(),
            1_000,
            3_600,
            Some("Verified search provider".into()),
        )
        .unwrap();
        assert_eq!(att.verify_at(1_500), Ok(()));

        let json = serde_json::to_string(&att).unwrap();
        let decoded: LabelAttestation = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, att);
        assert_eq!(decoded.verify_at(1_500), Ok(()));

        let mut tampered = att.clone();
        tampered.label = "evil.search".into();
        assert_eq!(
            tampered.verify_at(1_500),
            Err(AttestationError::BadSignature)
        );

        assert!(att.is_expired(4_600));
        assert_eq!(att.verify_at(4_600), Err(AttestationError::Expired));

        assert_eq!(att.verify_at(0), Err(AttestationError::PostDated));

        let cap = SpineUri::parse("spine://cap:web.search/").unwrap();
        assert_eq!(
            LabelAttestation::issue(&attester, "search", cap, 1_000, 60, None),
            Err(AttestationError::TargetNotDid)
        );
    }
}
