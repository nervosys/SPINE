//! Key encapsulation from IronCrypto, for the mesh handshake.
//!
//! The two hybrids come whole from `ic-hpke`, combiner included; SPINE adds
//! no combining of its own:
//!
//! - [`mlkem1024_p384`]: ML-KEM-1024 with ECDH P-384, combined with SHA3-256
//!   (draft-irtf-cfrg-concrete-hybrid-kems section 4.3). The CNSA 2.0 choice,
//!   and the default.
//! - [`xwing`]: ML-KEM-768 with X25519 (draft-connolly-cfrg-xwing-kem), the
//!   named fallback for a peer that cannot use P-384.
//!
//! [`mlkem768`] is ML-KEM-768 alone, from `ic-mlkem`. It exists only so that
//! a node with legacy compatibility switched on can still answer the mesh's
//! version 1 handshake. A lattice scheme alone is never a default.
//!
//! Every key and every encapsulation draws from IronCrypto's OS-seeded DRBG
//! (`ic_drbg::Rng::from_os`), never from raw OS bytes. Secret keys and shared
//! secrets are returned in wiped buffers.

/// A KEM operation failed: a wrong length, a key or ciphertext that does not
/// validate, or IronCrypto's module error state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KemError(pub String);

impl std::fmt::Display for KemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "kem: {}", self.0)
    }
}

impl std::error::Error for KemError {}

fn err(e: impl std::fmt::Display) -> KemError {
    KemError(e.to_string())
}

fn exact<'a, const N: usize>(bytes: &'a [u8], what: &str) -> Result<&'a [u8; N], KemError> {
    <&[u8; N]>::try_from(bytes).map_err(|_| KemError(format!("{what} must be {N} bytes")))
}

/// A hybrid from `ic-hpke`: the same five operations for each.
macro_rules! hybrid {
    ($module:ident, $hpke:path, $doc:literal) => {
        #[doc = $doc]
        pub mod $module {
            use super::{err, exact, KemError};
            use ic_core::Zeroizing;
            use $hpke as kem;

            /// Decapsulation key: a 32-byte seed. Secret.
            pub const DECAPS_KEY_LEN: usize = kem::DECAPS_KEY_LEN;
            /// Encapsulation key.
            pub const ENCAPS_KEY_LEN: usize = kem::ENCAPS_KEY_LEN;
            /// Ciphertext.
            pub const CIPHERTEXT_LEN: usize = kem::CIPHERTEXT_LEN;
            /// Shared secret.
            pub const SHARED_SECRET_LEN: usize = kem::SHARED_SECRET_LEN;

            /// A fresh key pair: the secret seed and the encapsulation key.
            pub fn generate() -> Result<(Zeroizing<[u8; DECAPS_KEY_LEN]>, Vec<u8>), KemError> {
                let mut rng = ic_drbg::Rng::from_os().map_err(err)?;
                let mut seed = Zeroizing::new([0u8; DECAPS_KEY_LEN]);
                let mut ek = Box::new([0u8; ENCAPS_KEY_LEN]);
                kem::generate_key_pair(&mut rng, &mut seed, &mut ek).map_err(err)?;
                Ok((seed, ek.to_vec()))
            }

            /// Encapsulate to a peer's key, which is validated first.
            pub fn encapsulate(
                ek: &[u8],
            ) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>), KemError> {
                let ek = exact::<ENCAPS_KEY_LEN>(ek, "encapsulation key")?;
                let mut rng = ic_drbg::Rng::from_os().map_err(err)?;
                let mut ct = Box::new([0u8; CIPHERTEXT_LEN]);
                let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
                kem::encapsulate(&mut rng, ek, &mut ct, &mut shared).map_err(err)?;
                Ok((ct.to_vec(), shared))
            }

            /// Decapsulate with the seed `generate` returned.
            pub fn decapsulate(
                seed: &[u8; DECAPS_KEY_LEN],
                ct: &[u8],
            ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, KemError> {
                let ct = exact::<CIPHERTEXT_LEN>(ct, "ciphertext")?;
                let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
                kem::decapsulate(seed, ct, &mut shared).map_err(err)?;
                Ok(shared)
            }
        }
    };
}

hybrid!(
    mlkem1024_p384,
    ic_hpke::mlkem1024_p384,
    "MLKEM1024-P384: ML-KEM-1024 and ECDH P-384, from `ic_hpke::mlkem1024_p384`. \
     Encapsulation key and ciphertext are each 1568 + 97 = 1665 bytes."
);

hybrid!(
    xwing,
    ic_hpke::xwing,
    "X-Wing: ML-KEM-768 and X25519, from `ic_hpke::xwing`. Encapsulation key \
     1216 bytes, ciphertext 1120."
);

/// ML-KEM-768 alone (FIPS 203), from `ic_mlkem`. **Only** for answering the
/// mesh's legacy version 1 handshake under an explicit compatibility setting:
/// it has no classical half, so it is never offered by default.
pub mod mlkem768 {
    use super::{err, exact, KemError};
    use ic_core::Zeroizing;
    use ic_mlkem::kem as k;
    use ic_mlkem::MlKem768;

    /// Decapsulation key (FIPS 203 encoding). Secret.
    pub const DECAPS_KEY_LEN: usize = k::DECAPS_KEY_LEN;
    /// Encapsulation key.
    pub const ENCAPS_KEY_LEN: usize = k::ENCAPS_KEY_LEN;
    /// Ciphertext.
    pub const CIPHERTEXT_LEN: usize = k::CIPHERTEXT_LEN;
    /// Shared secret.
    pub const SHARED_SECRET_LEN: usize = k::SHARED_SECRET_LEN;

    /// A fresh key pair: the decapsulation key and the encapsulation key.
    pub fn generate() -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), KemError> {
        let mut rng = ic_drbg::Rng::from_os().map_err(err)?;
        let mut ek = Box::new([0u8; ENCAPS_KEY_LEN]);
        let mut dk = Zeroizing::new(vec![0u8; DECAPS_KEY_LEN]);
        let dk_array = <&mut [u8; DECAPS_KEY_LEN]>::try_from(dk.as_mut_slice())
            .map_err(|_| KemError("decapsulation key buffer".into()))?;
        MlKem768::keygen(&mut rng, &mut ek, dk_array).map_err(err)?;
        Ok((dk, ek.to_vec()))
    }

    /// Encapsulate to a peer's key, which is validated first (FIPS 203 7.2).
    pub fn encapsulate(
        ek: &[u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; SHARED_SECRET_LEN]>), KemError> {
        let ek = exact::<ENCAPS_KEY_LEN>(ek, "encapsulation key")?;
        let mut rng = ic_drbg::Rng::from_os().map_err(err)?;
        let mut ct = Box::new([0u8; CIPHERTEXT_LEN]);
        let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        MlKem768::encapsulate(&mut rng, ek, &mut ct, &mut shared).map_err(err)?;
        Ok((ct.to_vec(), shared))
    }

    /// Decapsulate. A tampered ciphertext yields a pseudorandom secret
    /// (implicit rejection), not an error.
    pub fn decapsulate(
        dk: &[u8],
        ct: &[u8],
    ) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>, KemError> {
        let dk = exact::<DECAPS_KEY_LEN>(dk, "decapsulation key")?;
        let ct = exact::<CIPHERTEXT_LEN>(ct, "ciphertext")?;
        let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
        MlKem768::decapsulate(dk, ct, &mut shared).map_err(err)?;
        Ok(shared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_the_drafts_and_fips_203s() {
        assert_eq!(mlkem1024_p384::ENCAPS_KEY_LEN, 1568 + 97);
        assert_eq!(mlkem1024_p384::CIPHERTEXT_LEN, 1568 + 97);
        assert_eq!(xwing::ENCAPS_KEY_LEN, 1184 + 32);
        assert_eq!(xwing::CIPHERTEXT_LEN, 1088 + 32);
        assert_eq!(mlkem768::ENCAPS_KEY_LEN, 1184);
        assert_eq!(mlkem768::CIPHERTEXT_LEN, 1088);
        assert_eq!(mlkem768::DECAPS_KEY_LEN, 2400);
    }

    #[test]
    fn each_kem_agrees_with_itself() {
        let (seed, ek) = mlkem1024_p384::generate().unwrap();
        let (ct, a) = mlkem1024_p384::encapsulate(&ek).unwrap();
        assert_eq!(*mlkem1024_p384::decapsulate(&seed, &ct).unwrap(), *a);

        let (seed, ek) = xwing::generate().unwrap();
        let (ct, a) = xwing::encapsulate(&ek).unwrap();
        assert_eq!(*xwing::decapsulate(&seed, &ct).unwrap(), *a);

        let (dk, ek) = mlkem768::generate().unwrap();
        let (ct, a) = mlkem768::encapsulate(&ek).unwrap();
        assert_eq!(*mlkem768::decapsulate(&dk, &ct).unwrap(), *a);
    }

    /// The classical half is part of the secret: replacing the P-384 half of
    /// a ciphertext with another valid point (from a second encapsulation)
    /// changes what decapsulation yields. A KEM that dropped P-384 and used
    /// ML-KEM-1024 alone would give the same secret both times.
    #[test]
    fn the_p384_half_contributes_to_the_secret() {
        let (seed, ek) = mlkem1024_p384::generate().unwrap();
        let (ct, _) = mlkem1024_p384::encapsulate(&ek).unwrap();
        let (other, _) = mlkem1024_p384::encapsulate(&ek).unwrap();
        let mut spliced = ct.clone();
        spliced[1568..].copy_from_slice(&other[1568..]);
        assert_ne!(ct[1568..], spliced[1568..]);
        let original = mlkem1024_p384::decapsulate(&seed, &ct).unwrap();
        let swapped = mlkem1024_p384::decapsulate(&seed, &spliced).unwrap();
        assert_ne!(*original, *swapped);
    }

    /// Likewise for X-Wing's X25519 half.
    #[test]
    fn the_x25519_half_contributes_to_the_secret() {
        let (seed, ek) = xwing::generate().unwrap();
        let (ct, _) = xwing::encapsulate(&ek).unwrap();
        let (other, _) = xwing::encapsulate(&ek).unwrap();
        let mut spliced = ct.clone();
        spliced[1088..].copy_from_slice(&other[1088..]);
        let original = xwing::decapsulate(&seed, &ct).unwrap();
        let swapped = xwing::decapsulate(&seed, &spliced).unwrap();
        assert_ne!(*original, *swapped);
    }

    #[test]
    fn wrong_lengths_are_errors_not_panics() {
        assert!(mlkem1024_p384::encapsulate(&[0u8; 10]).is_err());
        assert!(xwing::decapsulate(&[0u8; 32], &[0u8; 10]).is_err());
        assert!(mlkem768::decapsulate(&[0u8; 5], &[0u8; 1088]).is_err());
    }
}
