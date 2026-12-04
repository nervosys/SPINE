//! SPINE's binding to the IronSecurity stack.
//!
//! Every cryptographic operation in SPINE goes through this crate, and every
//! algorithm behind it is IronCrypto's: SPINE implements no primitive of its
//! own. The modules are thin adapters that give SPINE's code the shape it was
//! written against, so that moving off `sha2` and `ed25519-dalek` changed
//! imports rather than call sites.
//!
//! | module | what | from |
//! |---|---|---|
//! | [`sha2`] | SHA-256, SHA-384 | `ic-hash` |
//! | [`ed25519`] | RFC 8032 Ed25519, strict verification | `ic-ec` |
//! | [`p384`] | ECDSA P-384 with SHA-384, RFC 6979 nonces, low-`s` | `ic-ec` |
//! | [`hkdf`] | HKDF-SHA256 and HKDF-SHA384 (RFC 5869) | `ic-kdf`, `ic-mac` |
//! | [`rng`] | key material from the OS-seeded SP 800-90A DRBG | `ic-drbg` |
//! | [`keys`] | the IronKeys provider interface, software provider by default | `ic-core`, `ic-sig` |
//! | `kem` (feature `mesh`) | MLKEM1024-P384 and X-Wing hybrids; ML-KEM-768 for the legacy v1 mesh handshake only | `ic-hpke`, `ic-mlkem` |
//! | `aead` (feature `mesh`) | AES-256-GCM | `ic-cipher` |
//! | `tls` (feature `tls`) | the CNSA-first rustls profile and its diagnostics | `ic-rustls` |
//! | `pki` (feature `pki`) | development certificates, PEM | IronPKI, `ic-pkix` |
//!
//! IronCrypto is not CMVP validated. The profile here follows NSA's CNSA 2.0
//! recommendations; it is not a certification of anything.
//!
//! # Errors from IronCrypto's module state
//!
//! IronCrypto refuses every operation once its module is in the error state (a
//! failed self-test). That never follows from caller input. Where the API here
//! is infallible because the API it replaces was (`Sha256::finalize`,
//! `Signer::sign`), that condition panics with a message saying so; every
//! operation that can fail on its input returns an error.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod ed25519;
pub mod hkdf;
pub mod keys;
pub mod p384;
pub mod rng;
pub mod sha2;

#[cfg(feature = "mesh")]
pub mod aead;
#[cfg(feature = "mesh")]
pub mod kem;

#[cfg(feature = "tls")]
pub mod tls;

#[cfg(feature = "pki")]
pub mod pki;

#[cfg(any(feature = "tls", feature = "pki"))]
pub mod pem;

/// Wipes its contents on drop; re-exported for callers holding key bytes.
pub use ic_core::Zeroizing;

/// The panic message for IronCrypto's module error state (see the crate
/// documentation). Not reachable from caller input.
pub(crate) const MODULE_ERROR: &str =
    "IronCrypto module is in its error state (a self-test failed); no cryptography is available";

/// The signature algorithm a SPINE object was signed with, for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAlgorithm {
    /// ECDSA P-384 with SHA-384: the CNSA 1.0 signature, and SPINE's default
    /// for new name records until a post-quantum composite has a format.
    EcdsaP384Sha384,
    /// Ed25519: classical, outside CNSA 2.0, verified as a fallback.
    Ed25519,
}

impl SignatureAlgorithm {
    /// A stable lower-case identifier.
    pub fn id(self) -> &'static str {
        match self {
            SignatureAlgorithm::EcdsaP384Sha384 => "ecdsa-p384-sha384",
            SignatureAlgorithm::Ed25519 => "ed25519",
        }
    }

    /// Whether the algorithm is the one SPINE's default profile generates.
    pub fn is_default(self) -> bool {
        matches!(self, SignatureAlgorithm::EcdsaP384Sha384)
    }
}

/// What a verification found about the algorithm, in the shape the D6
/// diagnostics share: what was used, why the CNSA choice was not reached, and
/// what to do about it. `None` from a `diagnose` function means there is
/// nothing to say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CnsaNotice {
    /// What was negotiated or verified.
    pub used: String,
    /// Why the CNSA choice was not reached.
    pub reason: String,
    /// How to reach it.
    pub recommendation: String,
}

impl std::fmt::Display for CnsaNotice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CNSA 2.0 not reached: {}; {}. {}",
            self.used, self.reason, self.recommendation
        )
    }
}
