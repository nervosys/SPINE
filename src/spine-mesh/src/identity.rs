//! # Agent Identity & Cryptographic Signing
//!
//! Unified identity layer for SPINE agents with **real Ed25519** digital signatures
//! via the audited `ed25519-dalek` crate. Provides non-repudiation, message
//! authenticity, and cross-crate identity compatibility.
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────┐
//! │              SigningIdentity                 │
//! │  ┌──────────┐  ┌──────────┐  ┌───────────┐ │
//! │  │ AgentId  │  │ Ed25519  │  │  Profile   │ │
//! │  │ (UUID)   │  │ Keypair  │  │ (optional) │ │
//! │  └──────────┘  └──────────┘  └───────────┘ │
//! │                    │                        │
//! │              sign() / verify()              │
//! └─────────────────────────────────────────────┘
//! ```

use crate::AgentId;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Ed25519 seed length (32 bytes).
const ED25519_SEED_LEN: usize = 32;
/// Ed25519 public key length (32 bytes).
const ED25519_PUB_LEN: usize = 32;
/// Ed25519 signature length (64 bytes).
const ED25519_SIG_LEN: usize = 64;

/// An Ed25519 keypair for agent signing, backed by `ed25519-dalek`.
///
/// The private key is a 32-byte seed; the public key is derived via
/// the Ed25519 curve (not a hash). Signatures use RFC 8032 pure Ed25519.
///
/// ## Memory safety
///
/// `ed25519_dalek::SigningKey` derives `ZeroizeOnDrop` since v2.0, so
/// the secret seed is zeroed when the inner key is dropped. The
/// explicit `Drop` impl below also scrubs the cached public-key bytes
/// — they are not a secret, but clearing them keeps the post-drop
/// memory image of the wrapper uniform and removes a noisy attacker
/// signal in a memory-disclosure scenario.
#[derive(Clone)]
pub struct Ed25519Keypair {
    signing_key: SigningKey,
    cached_pub: [u8; ED25519_PUB_LEN],
}

impl Drop for Ed25519Keypair {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.cached_pub.zeroize();
        // `signing_key` zeroes itself via ed25519-dalek's own
        // `ZeroizeOnDrop` derive — nothing more to do here.
    }
}

impl std::fmt::Debug for Ed25519Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519Keypair")
            .field("public_key", &hex::encode(&self.cached_pub))
            .finish()
    }
}
impl Ed25519Keypair {
    /// Generate a new random keypair using the OS CSPRNG (`OsRng`).
    pub fn generate() -> Self {
        use zeroize::Zeroizing;
        // ed25519-dalek 3 takes a rand_core 0.10 RNG in `SigningKey::generate`,
        // while the workspace uses rand 0.8: draw the 32-byte seed from OsRng.
        let mut seed = Zeroizing::new([0u8; ED25519_SEED_LEN]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, seed.as_mut());
        let signing_key = SigningKey::from_bytes(&seed);
        let cached_pub = signing_key.verifying_key().to_bytes();
        Self {
            signing_key,
            cached_pub,
        }
    }

    /// Create a keypair from a known 32-byte seed (deterministic), scrubbing
    /// the local stack copy immediately after constructing the key.
    pub fn from_seed(mut seed: [u8; ED25519_SEED_LEN]) -> Self {
        use zeroize::Zeroize;
        let signing_key = SigningKey::from_bytes(&seed);
        seed.zeroize();
        let cached_pub = signing_key.verifying_key().to_bytes();
        Self {
            signing_key,
            cached_pub,
        }
    }

    /// Get the public key as a 32-byte array.
    pub fn public_key(&self) -> &[u8; ED25519_PUB_LEN] {
        &self.cached_pub
    }

    /// Sign a message, producing a 64-byte Ed25519 signature (RFC 8032).
    pub fn sign(&self, message: &[u8]) -> [u8; ED25519_SIG_LEN] {
        let sig = self.signing_key.sign(message);
        sig.to_bytes()
    }

    /// Verify a signature against a public key.
    ///
    /// Returns `false` if the public key or signature are malformed,
    /// or if the signature does not match.
    pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        if public_key.len() != ED25519_PUB_LEN || signature.len() != ED25519_SIG_LEN {
            return false;
        }

        let pk_bytes: [u8; 32] = match public_key.try_into() {
            Ok(b) => b,
            Err(_) => return false,
        };
        let sig_bytes: [u8; 64] = match signature.try_into() {
            Ok(b) => b,
            Err(_) => return false,
        };

        let verifying_key = match spine_name::pubkey::parse(&pk_bytes) {
            Ok(vk) => vk,
            Err(_) => return false,
        };
        let sig = Signature::from_bytes(&sig_bytes);

        verifying_key.verify_strict(message, &sig).is_ok()
    }
}

/// A cryptographic identity for an agent, combining UUID-based identity
/// with Ed25519 signing capabilities.
#[derive(Clone)]
pub struct SigningIdentity {
    /// The agent's UUID-based identifier
    pub agent_id: AgentId,
    /// Ed25519 keypair for signing
    keypair: Ed25519Keypair,
    /// When this identity was created
    pub created_at: DateTime<Utc>,
    /// Human-readable name
    pub name: String,
}

impl SigningIdentity {
    /// Create a new signing identity with a fresh keypair. The agent id is
    /// [`AgentId::from_public_key`] of that key (self-certifying).
    pub fn new(name: &str) -> Self {
        let keypair = Ed25519Keypair::generate();
        Self {
            agent_id: AgentId::from_public_key(keypair.public_key()),
            keypair,
            created_at: Utc::now(),
            name: name.to_string(),
        }
    }

    /// Attach a fresh keypair to an arbitrary, caller-chosen `agent_id`.
    ///
    /// The result is NOT self-certifying: its id is not a function of its key,
    /// so the hardened mesh handlers (`MeshNameResolver` hello, ack, referral,
    /// application and response handling, and the transports' pin tables)
    /// refuse it. Use it only to build an impostor in a test or to model a keyless
    /// legacy id; production code constructs identities with
    /// [`SigningIdentity::new`] or [`SigningIdentity::from_seed`].
    pub fn from_agent_id(agent_id: AgentId, name: &str) -> Self {
        Self {
            agent_id,
            keypair: Ed25519Keypair::generate(),
            created_at: Utc::now(),
            name: name.to_string(),
        }
    }

    /// Create from a deterministic seed (key recovery, tests). The agent id is
    /// [`AgentId::from_public_key`] of the seed's public key (self-certifying).
    pub fn from_seed(name: &str, mut seed: [u8; 32]) -> Self {
        use zeroize::Zeroize;
        let keypair = Ed25519Keypair::from_seed(seed);
        seed.zeroize();
        Self {
            agent_id: AgentId::from_public_key(keypair.public_key()),
            keypair,
            created_at: Utc::now(),
            name: name.to_string(),
        }
    }

    /// Get the public key bytes.
    pub fn public_key(&self) -> &[u8; 32] {
        self.keypair.public_key()
    }

    /// Sign arbitrary bytes.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.keypair.sign(message)
    }

    /// Verify a signature against this identity's public key.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        Ed25519Keypair::verify(self.public_key(), message, signature)
    }

    /// Export the public identity (safe to share).
    pub fn public_identity(&self) -> PublicIdentity {
        PublicIdentity {
            agent_id: self.agent_id,
            public_key: self.public_key().to_vec(),
            name: self.name.clone(),
            created_at: self.created_at,
        }
    }
}

/// The public (shareable) portion of an agent's identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicIdentity {
    /// Agent UUID
    pub agent_id: AgentId,
    /// Ed25519 public key
    pub public_key: Vec<u8>,
    /// Human-readable name
    pub name: String,
    /// When this identity was created
    pub created_at: DateTime<Utc>,
}

impl PublicIdentity {
    /// Verify a signature from this identity.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        Ed25519Keypair::verify(&self.public_key, message, signature)
    }

    /// Unique fingerprint of this identity (hex-encoded SHA-256 of public key).
    pub fn fingerprint(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(&self.public_key);
        let hash = hasher.finalize();
        hex::encode(&hash[..16])
    }
}

/// Hex encoding module (no external dep needed).
mod hex {
    pub fn encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keypair_generate_and_sign() {
        let kp = Ed25519Keypair::generate();
        let msg = b"hello spine agents";
        let sig = kp.sign(msg);

        assert!(Ed25519Keypair::verify(kp.public_key(), msg, &sig));
    }

    #[test]
    fn test_keypair_reject_tampered_message() {
        let kp = Ed25519Keypair::generate();
        let sig = kp.sign(b"original message");

        assert!(!Ed25519Keypair::verify(
            kp.public_key(),
            b"tampered message",
            &sig
        ));
    }

    #[test]
    fn test_keypair_reject_wrong_key() {
        let kp1 = Ed25519Keypair::generate();
        let kp2 = Ed25519Keypair::generate();
        let msg = b"test message";
        let sig = kp1.sign(msg);

        assert!(!Ed25519Keypair::verify(kp2.public_key(), msg, &sig));
    }

    #[test]
    fn test_keypair_deterministic_from_seed() {
        let seed = [42u8; 32];
        let kp1 = Ed25519Keypair::from_seed(seed);
        let kp2 = Ed25519Keypair::from_seed(seed);

        assert_eq!(kp1.public_key(), kp2.public_key());

        let msg = b"deterministic test";
        let sig1 = kp1.sign(msg);
        let sig2 = kp2.sign(msg);
        assert_eq!(sig1, sig2);
    }

    #[test]
    fn test_signing_identity_create() {
        let id = SigningIdentity::new("test-agent");
        assert_eq!(id.name, "test-agent");
        assert!(!id.public_key().iter().all(|&b| b == 0));
    }

    #[test]
    fn test_signing_identity_sign_verify() {
        let id = SigningIdentity::new("signer");
        let msg = b"important agent command";
        let sig = id.sign(msg);
        assert!(id.verify(msg, &sig));
    }

    #[test]
    fn test_public_identity() {
        let id = SigningIdentity::new("public-test");
        let pub_id = id.public_identity();

        assert_eq!(pub_id.agent_id, id.agent_id);
        assert_eq!(pub_id.name, "public-test");
        assert!(!pub_id.fingerprint().is_empty());

        // Verify with public identity
        let msg = b"verify via public identity";
        let sig = id.sign(msg);
        assert!(pub_id.verify(msg, &sig));
    }

    #[test]
    fn test_from_seed_deterministic_identity() {
        let seed = [7u8; 32];
        let id1 = SigningIdentity::from_seed("seeded", seed);
        let id2 = SigningIdentity::from_seed("seeded", seed);

        assert_eq!(id1.agent_id, id2.agent_id);
        assert_eq!(id1.public_key(), id2.public_key());
    }

    #[test]
    fn agent_id_derivation_is_stable() {
        // Derived by hand, outside this crate:
        //   python3 -c "import hashlib; print(hashlib.sha256(
        //       b'spine-agent-id-v1\0' + bytes([1]*32)).digest()[:16].hex())"
        let id = AgentId::from_public_key(&[1u8; 32]);
        assert_eq!(
            id.0.simple().to_string(),
            "a30e53aeb1ca38bab4c33058442cdc06"
        );
        assert!(id.is_derived_from(&[1u8; 32]));
        assert!(!id.is_derived_from(&[2u8; 32]));
    }

    #[test]
    fn signing_identities_are_self_certifying() {
        let seeded = SigningIdentity::from_seed("seeded", [7u8; 32]);
        assert!(seeded.agent_id.is_derived_from(seeded.public_key()));
        let fresh = SigningIdentity::new("fresh");
        assert!(fresh.agent_id.is_derived_from(fresh.public_key()));
        let forced = SigningIdentity::from_agent_id(AgentId::new(), "forced");
        assert!(!forced.agent_id.is_derived_from(forced.public_key()));
    }

    #[test]
    fn test_reject_invalid_signature_length() {
        let kp = Ed25519Keypair::generate();
        let msg = b"test";
        // Too short
        assert!(!Ed25519Keypair::verify(kp.public_key(), msg, &[0u8; 32]));
        // Too long
        assert!(!Ed25519Keypair::verify(kp.public_key(), msg, &[0u8; 128]));
        // Empty
        assert!(!Ed25519Keypair::verify(kp.public_key(), msg, &[]));
    }

    #[test]
    fn test_real_ed25519_curve_operations() {
        // Verify this is REAL Ed25519: same seed must produce the same
        // public key as ed25519-dalek directly.
        let seed = [99u8; 32];
        let kp = Ed25519Keypair::from_seed(seed);
        let direct_key = SigningKey::from_bytes(&seed);
        assert_eq!(
            kp.public_key(),
            direct_key.verifying_key().as_bytes(),
            "public key must match ed25519-dalek's curve derivation"
        );
    }

    #[test]
    fn test_cross_verify_with_dalek() {
        // Sign with our wrapper, verify with raw dalek — must succeed.
        let seed = [55u8; 32];
        let kp = Ed25519Keypair::from_seed(seed);
        let msg = b"cross-verify test";
        let sig_bytes = kp.sign(msg);

        let direct_key = SigningKey::from_bytes(&seed);
        let vk = direct_key.verifying_key();
        let sig = Signature::from_bytes(&sig_bytes);
        assert!(
            vk.verify_strict(msg, &sig).is_ok(),
            "dalek must accept our signature"
        );
    }
}
