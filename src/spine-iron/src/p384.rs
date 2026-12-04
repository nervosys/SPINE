//! ECDSA P-384 with SHA-384 (FIPS 186-5) from IronCrypto's `ic-ec`.
//!
//! This is the signature SPINE generates by default for new name records
//! (owner decision D3, "ECDSA P-384 for now"), until ML-DSA-87 + P-384
//! composite signatures have a released IronCrypto API and a SPINE format.
//!
//! Encodings, chosen to be fixed-width so that a record's signature has one
//! length per algorithm:
//!
//! - public key: SEC1 compressed, 49 bytes (`0x02`/`0x03 || X`);
//! - signature: `r || s`, 48 bytes each, 96 in all;
//! - private key: the 48-byte big-endian scalar.
//!
//! Nonces are RFC 6979 deterministic (IronCrypto's implementation), so signing
//! needs no randomness and a signature is reproducible from the key and the
//! message. ECDSA is malleable (`(r, s)` and `(r, n - s)` both verify), so
//! [`SigningKey::sign`] always emits the low-`s` form and [`VerifyingKey::verify`]
//! refuses a high `s`: a signature then has exactly one valid encoding, which
//! matters because SPINE uses record signatures as the final tiebreak when
//! ordering records.

use ic_core::traits::SignatureScheme;
use ic_core::Zeroizing;
use ic_ec::EcdsaP384Sha384;

/// Compressed SEC1 public key length.
pub const PUBLIC_KEY_LENGTH: usize = 49;
/// Private scalar length.
pub const SECRET_KEY_LENGTH: usize = 48;
/// `r || s` signature length.
pub const SIGNATURE_LENGTH: usize = 96;

/// A key, signature or operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureError;

impl std::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ecdsa p-384 signature or key rejected")
    }
}

impl std::error::Error for SignatureError {}

/// A P-384 public key, SEC1 compressed. Construction checks that the bytes
/// are a point on the curve.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VerifyingKey([u8; PUBLIC_KEY_LENGTH]);

impl VerifyingKey {
    /// Decode and check a compressed public key.
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LENGTH]) -> Result<Self, SignatureError> {
        if bytes[0] != 0x02 && bytes[0] != 0x03 {
            return Err(SignatureError);
        }
        if ic_ec::p384::AffinePoint::from_sec1(bytes).is_none() {
            return Err(SignatureError);
        }
        Ok(VerifyingKey(*bytes))
    }

    /// Decode a slice that must be exactly 49 bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, SignatureError> {
        let arr: [u8; PUBLIC_KEY_LENGTH] = bytes.try_into().map_err(|_| SignatureError)?;
        VerifyingKey::from_bytes(&arr)
    }

    /// The compressed encoding.
    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LENGTH] {
        &self.0
    }

    /// The compressed encoding.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LENGTH] {
        self.0
    }

    /// Verify a 96-byte `r || s` signature over `msg` (hashed with SHA-384).
    /// Refuses a wrong length, a non-canonical or zero `r` or `s`, and a high
    /// `s` (module documentation).
    pub fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), SignatureError> {
        if signature.len() != SIGNATURE_LENGTH {
            return Err(SignatureError);
        }
        if !EcdsaP384Sha384::has_low_s(signature).map_err(|_| SignatureError)? {
            return Err(SignatureError);
        }
        EcdsaP384Sha384::verify(&self.0, msg, signature).map_err(|_| SignatureError)
    }
}

impl std::fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "p384::VerifyingKey(")?;
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// A P-384 signing key. The scalar is wiped on drop.
pub struct SigningKey {
    scalar: Zeroizing<[u8; SECRET_KEY_LENGTH]>,
    public: VerifyingKey,
}

impl SigningKey {
    /// The key for a 48-byte big-endian scalar in `[1, n - 1]`.
    pub fn from_bytes(scalar: &[u8; SECRET_KEY_LENGTH]) -> Result<Self, SignatureError> {
        let mut public = [0u8; PUBLIC_KEY_LENGTH];
        EcdsaP384Sha384::public_key_compressed(scalar, &mut public).map_err(|_| SignatureError)?;
        Ok(SigningKey {
            scalar: Zeroizing::new(*scalar),
            public: VerifyingKey(public),
        })
    }

    /// The key for a slice that must be exactly 48 bytes.
    pub fn from_slice(scalar: &[u8]) -> Result<Self, SignatureError> {
        let arr: Zeroizing<[u8; SECRET_KEY_LENGTH]> =
            Zeroizing::new(scalar.try_into().map_err(|_| SignatureError)?);
        SigningKey::from_bytes(&arr)
    }

    /// A fresh key: a scalar drawn from IronCrypto's OS-seeded DRBG, redrawn
    /// in the negligible case that it is zero or not below the group order
    /// (FIPS 186-5 A.2.2, rejection sampling).
    pub fn generate() -> Result<Self, crate::rng::RngError> {
        for _ in 0..16 {
            let scalar: Zeroizing<[u8; SECRET_KEY_LENGTH]> = crate::rng::secret_array()?;
            if let Ok(key) = SigningKey::from_bytes(&scalar) {
                return Ok(key);
            }
        }
        Err(crate::rng::RngError(
            "no valid P-384 scalar in 16 draws".to_string(),
        ))
    }

    /// The scalar. Secret.
    pub fn to_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_LENGTH]> {
        Zeroizing::new(*self.scalar)
    }

    /// The public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.public
    }

    /// Sign `msg`: RFC 6979 nonce, SHA-384, low-`s` form, 96 bytes.
    pub fn sign(&self, msg: &[u8]) -> Result<[u8; SIGNATURE_LENGTH], SignatureError> {
        let mut sig = [0u8; SIGNATURE_LENGTH];
        EcdsaP384Sha384::sign(&self.scalar[..], msg, &mut sig).map_err(|_| SignatureError)?;
        EcdsaP384Sha384::normalize_s(&mut sig).map_err(|_| SignatureError)?;
        Ok(sig)
    }
}

impl Clone for SigningKey {
    fn clone(&self) -> Self {
        SigningKey {
            scalar: Zeroizing::new(*self.scalar),
            public: self.public,
        }
    }
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("p384::SigningKey")
            .field("verifying_key", &self.public)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 6979 appendix A.2.6 (ECDSA, 384 bits, prime field): the key pair
    // and the SHA-384 signatures of "sample" and "test".
    const X: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8\
                     96d5724e4c70a825f872c9ea60d2edf5";
    const UX: &str = "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64\
                      def8f0ea9055866064a254515480bc13";
    const UY: &str = "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1\
                      288b231c3ae0d4fe7344fd2533264720";
    const SAMPLE_R: &str = "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c\
                            81a648152e44acf96e36dd1e80fabe46";
    const SAMPLE_S: &str = "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94f\
                            a329c145786e679e7b82c71a38628ac8";
    const TEST_R: &str = "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb\
                          0542a7f0812998da8f1dd3ca3cf023db";
    const TEST_S: &str = "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e0\
                          6a739f040649a667bf3b828246baa5a5";

    fn rfc_key() -> SigningKey {
        SigningKey::from_slice(&unhex(X)).unwrap()
    }

    #[test]
    fn rfc_6979_a26_public_key() {
        let key = rfc_key();
        let uy = unhex(UY);
        let mut want = vec![if uy[47] & 1 == 1 { 0x03 } else { 0x02 }];
        want.extend(unhex(UX));
        assert_eq!(key.verifying_key().as_bytes().to_vec(), want);
    }

    #[test]
    fn rfc_6979_a26_signatures_in_low_s_form() {
        let key = rfc_key();
        for (msg, r, s) in [
            (&b"sample"[..], SAMPLE_R, SAMPLE_S),
            (&b"test"[..], TEST_R, TEST_S),
        ] {
            let mut published = unhex(r);
            published.extend(unhex(s));
            // The published signature verifies under FIPS 186-5 rules ...
            EcdsaP384Sha384::verify(key.verifying_key().as_bytes(), msg, &published).unwrap();
            // ... and SPINE's signature is exactly its low-s form: the same
            // RFC 6979 nonce, so the same r.
            let mut low = published.clone();
            EcdsaP384Sha384::normalize_s(&mut low).unwrap();
            let ours = key.sign(msg).unwrap();
            assert_eq!(ours.to_vec(), low);
            key.verifying_key().verify(msg, &ours).unwrap();
            // Both RFC signatures have a high s, so the strict verifier
            // refuses the published encoding as is.
            assert!(!EcdsaP384Sha384::has_low_s(&published).unwrap());
            assert!(key.verifying_key().verify(msg, &published).is_err());
        }
    }

    #[test]
    fn tampering_and_wrong_lengths_are_refused() {
        let key = rfc_key();
        let sig = key.sign(b"sample").unwrap();
        assert!(key.verifying_key().verify(b"samplf", &sig).is_err());
        assert!(key.verifying_key().verify(b"sample", &sig[..95]).is_err());
        let mut bad = sig;
        bad[0] ^= 1;
        assert!(key.verifying_key().verify(b"sample", &bad).is_err());
        let mut uncompressed = [0u8; 49];
        uncompressed[0] = 0x04;
        assert!(VerifyingKey::from_bytes(&uncompressed).is_err());
    }
}
