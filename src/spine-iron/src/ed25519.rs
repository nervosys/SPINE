//! Ed25519 (RFC 8032) from IronCrypto's `ic-ec`, in the shape of the
//! `ed25519-dalek` 2 API that SPINE was written against.
//!
//! Ed25519 is classical and outside CNSA 2.0. SPINE keeps it because existing
//! names, mesh identities, authority grants and the session handshake are
//! Ed25519 today and must keep verifying (CHANGELOG, "CNSA 2.0 default"). New
//! name records default to [`crate::p384`].
//!
//! Verification is always strict: IronCrypto refuses a non-canonical `S`, a
//! public key or `R` of small order, and a public key that is not a canonical
//! curve point. That is the profile `ed25519_dalek::VerifyingKey::verify_strict`
//! implemented, so [`VerifyingKey::verify`] and [`VerifyingKey::verify_strict`]
//! are the same check.

use ic_core::traits::SignatureScheme;
use ic_core::Zeroizing;
use ic_ec::{Ed25519, Ed25519Key, Ed25519VerifyKey};

use crate::MODULE_ERROR;

/// Public key length.
pub const PUBLIC_KEY_LENGTH: usize = 32;
/// Seed (secret key) length.
pub const SECRET_KEY_LENGTH: usize = 32;
/// Signature length.
pub const SIGNATURE_LENGTH: usize = 64;

/// A signature that did not verify, or bytes that are not a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureError;

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ed25519 signature or key rejected")
    }
}

impl std::error::Error for SignatureError {}

/// An Ed25519 signature, `R || S`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signature([u8; SIGNATURE_LENGTH]);

impl Signature {
    /// Wrap 64 bytes. Nothing is checked until verification.
    pub fn from_bytes(bytes: &[u8; SIGNATURE_LENGTH]) -> Self {
        Signature(*bytes)
    }

    /// Wrap a slice that must be exactly 64 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, SignatureError> {
        let arr: [u8; SIGNATURE_LENGTH] = bytes.try_into().map_err(|_| SignatureError)?;
        Ok(Signature(arr))
    }

    /// The 64 bytes.
    pub fn to_bytes(&self) -> [u8; SIGNATURE_LENGTH] {
        self.0
    }

    /// The 64 bytes, as a vector.
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

impl std::fmt::Debug for Signature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Signature(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = SignatureError;
    fn try_from(bytes: &[u8]) -> Result<Self, SignatureError> {
        Signature::from_slice(bytes)
    }
}

/// Signing, as `ed25519_dalek::Signer`.
pub trait Signer<S> {
    /// Sign `msg`.
    fn sign(&self, msg: &[u8]) -> S;
}

/// Verification, as `ed25519_dalek::Verifier`. Strict (module documentation).
pub trait Verifier<S> {
    /// Verify `signature` over `msg`.
    fn verify(&self, msg: &[u8], signature: &S) -> Result<(), SignatureError>;
}

/// An Ed25519 public key. Construction checks that it is a canonical point of
/// large order, so a held `VerifyingKey` is one IronCrypto will verify under.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VerifyingKey([u8; PUBLIC_KEY_LENGTH]);

impl VerifyingKey {
    /// Decode and check a public key.
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LENGTH]) -> Result<Self, SignatureError> {
        Ed25519VerifyKey::from_bytes(bytes).map_err(|_| SignatureError)?;
        Ok(VerifyingKey(*bytes))
    }

    /// The encoded key.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.0
    }

    /// The encoded key.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LENGTH] {
        self.0
    }

    /// Strict RFC 8032 verification (module documentation).
    pub fn verify_strict(&self, msg: &[u8], signature: &Signature) -> Result<(), SignatureError> {
        Ed25519::verify(&self.0, msg, &signature.0).map_err(|_| SignatureError)
    }
}

impl Verifier<Signature> for VerifyingKey {
    fn verify(&self, msg: &[u8], signature: &Signature) -> Result<(), SignatureError> {
        self.verify_strict(msg, signature)
    }
}

impl std::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VerifyingKey(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// An Ed25519 signing key: the 32-byte RFC 8032 seed, with the expanded key
/// derived once. The seed and the expansion are wiped on drop.
pub struct SigningKey {
    seed: Zeroizing<[u8; SECRET_KEY_LENGTH]>,
    key: Ed25519Key,
}

impl SigningKey {
    /// The key for a 32-byte seed.
    pub fn from_bytes(seed: &[u8; SECRET_KEY_LENGTH]) -> Self {
        let key = Ed25519Key::from_seed(seed).expect(MODULE_ERROR);
        SigningKey {
            seed: Zeroizing::new(*seed),
            key,
        }
    }

    /// A fresh key from IronCrypto's OS-seeded DRBG.
    pub fn generate() -> Result<Self, crate::rng::RngError> {
        let seed: Zeroizing<[u8; 32]> = crate::rng::secret_array()?;
        Ok(SigningKey::from_bytes(&seed))
    }

    /// The seed. Secret.
    pub fn to_bytes(&self) -> [u8; SECRET_KEY_LENGTH] {
        *self.seed
    }

    /// The seed, borrowed. Secret.
    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_LENGTH] {
        &self.seed
    }

    /// The public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey(*self.key.public_key())
    }

    /// Sign `msg`, returning an error rather than panicking if IronCrypto's
    /// module is in its error state.
    pub fn try_sign(&self, msg: &[u8]) -> Result<Signature, SignatureError> {
        let mut sig = [0u8; SIGNATURE_LENGTH];
        self.key.sign(msg, &mut sig).map_err(|_| SignatureError)?;
        Ok(Signature(sig))
    }
}

impl Signer<Signature> for SigningKey {
    fn sign(&self, msg: &[u8]) -> Signature {
        self.try_sign(msg).expect(MODULE_ERROR)
    }
}

impl Clone for SigningKey {
    fn clone(&self) -> Self {
        SigningKey::from_bytes(&self.seed)
    }
}

impl PartialEq for SigningKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(ic_core::ct::eq(&self.seed[..], &other.seed[..]))
    }
}

impl Eq for SigningKey {}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("verifying_key", &self.verifying_key())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    // RFC 8032 section 7.1, TEST 1 (empty message) and TEST 2 (one byte 0x72).
    const T1_SK: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const T1_PK: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const T1_SIG: &str = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                          5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b";
    const T2_SK: &str = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
    const T2_PK: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";
    const T2_SIG: &str = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                          085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00";

    #[test]
    fn rfc_8032_test_vectors_1_and_2() {
        for (sk, pk, msg, sig) in [
            (T1_SK, T1_PK, &b""[..], T1_SIG),
            (T2_SK, T2_PK, &[0x72u8][..], T2_SIG),
        ] {
            let key = SigningKey::from_bytes(&unhex::<32>(sk));
            assert_eq!(key.verifying_key().to_bytes(), unhex::<32>(pk));
            let s = key.sign(msg);
            assert_eq!(s.to_bytes(), unhex::<64>(sig));
            let vk = VerifyingKey::from_bytes(&unhex::<32>(pk)).unwrap();
            vk.verify_strict(msg, &s).unwrap();
            let mut bad = s.to_bytes();
            bad[10] ^= 1;
            assert!(vk.verify(msg, &Signature::from_bytes(&bad)).is_err());
        }
    }

    #[test]
    fn small_order_public_key_is_refused() {
        // The identity point, encoded (y = 1).
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(VerifyingKey::from_bytes(&identity).is_err());
    }
}
