//! SHA-2 from IronCrypto's `ic-hash`, in the shape of the `sha2` crate's
//! `Digest` API that SPINE was written against: `Sha256::new()`, `update`,
//! `finalize`, and the one-shot `digest`. The output is a plain byte array, so
//! `let d: [u8; 32] = h.finalize();` is all a caller needs.

use ic_core::traits::Digest as IcDigest;

use crate::MODULE_ERROR;

/// The hashing interface. Import it with the hash type, as with `sha2`.
pub trait Digest: Sized {
    /// The digest, as an array.
    type Output;
    /// A fresh hasher.
    fn new() -> Self;
    /// Absorb `data`.
    fn update(&mut self, data: impl AsRef<[u8]>);
    /// The digest of everything absorbed.
    fn finalize(self) -> Self::Output;
    /// One-shot: the digest of `data`.
    fn digest(data: impl AsRef<[u8]>) -> Self::Output {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

macro_rules! sha2_adapter {
    ($name:ident, $inner:ty, $len:expr, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone, Default)]
        pub struct $name($inner);

        impl Digest for $name {
            type Output = [u8; $len];

            fn new() -> Self {
                Self(<$inner as IcDigest>::new())
            }

            fn update(&mut self, data: impl AsRef<[u8]>) {
                IcDigest::update(&mut self.0, data.as_ref());
            }

            fn finalize(self) -> [u8; $len] {
                let out = IcDigest::finalize(self.0).expect(MODULE_ERROR);
                let mut d = [0u8; $len];
                d.copy_from_slice(out.as_ref());
                d
            }
        }
    };
}

sha2_adapter!(Sha256, ic_hash::Sha256, 32, "SHA-256 (FIPS 180-4).");
sha2_adapter!(Sha384, ic_hash::Sha384, 48, "SHA-384 (FIPS 180-4).");
sha2_adapter!(Sha512, ic_hash::Sha512, 64, "SHA-512 (FIPS 180-4).");

/// SHA-256 of `data`, as an array.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data)
}

/// SHA-384 of `data`, as an array.
pub fn sha384(data: &[u8]) -> [u8; 48] {
    Sha384::digest(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    // FIPS 180-4 examples ("abc"), as published in NIST's "Cryptographic
    // Standards and Guidelines: Examples with Intermediate Values" for
    // SHA-256 and SHA-384.
    #[test]
    fn fips_180_4_abc() {
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed\
             8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    fn incremental_equals_one_shot() {
        let mut h = Sha256::new();
        h.update(b"a");
        h.update(b"bc");
        assert_eq!(h.finalize(), sha256(b"abc"));
    }
}
