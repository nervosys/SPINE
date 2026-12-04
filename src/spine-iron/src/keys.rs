//! Key custody for name signing: the IronKeys provider interface, with the
//! software provider as the default.
//!
//! IronKeys (the IronSecurity stack's key-custody crate) signs through
//! IronCrypto's [`Signer`] trait unchanged and re-exports it; a PKCS#11, TPM
//! or KMS key is a [`Signer`] whose private half never enters this process.
//! SPINE is written against that trait, so any IronKeys provider plugs in.
//! The default is [`software_p384`], IronCrypto's `ic_sig::SoftwareSigner`
//! holding the key in process memory.
//!
//! The `ironkeys` crate itself is not a dependency: 0.2.0 was not available
//! to this build (offline) and 0.1.2 is built on IronCrypto 0.2. Nothing is
//! lost, because the interface is the IronCrypto trait IronKeys re-exports.
//!
//! [`sign_p384`] adapts a provider's output to a name record's signature
//! form: providers emit the DER `Ecdsa-Sig-Value` X.509 uses, and records
//! carry fixed `r || s` in the low-`s` form (spec 02-names.md 3.4).

pub use ic_core::sig::{Custody, SignatureAlgorithm as ProviderAlgorithm, Signer};
pub use ic_sig::SoftwareSigner;

use ic_core::traits::SignatureScheme;
use ic_core::Zeroizing;

use crate::p384;

/// A provider could not sign as a name record needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyError(pub String);

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "key provider: {}", self.0)
    }
}

impl std::error::Error for KeyError {}

fn err(e: impl std::fmt::Display) -> KeyError {
    KeyError(e.to_string())
}

/// The software provider for a P-384 key: IronCrypto's `SoftwareSigner`,
/// loaded from the key's PKCS#8 encoding (RFC 5915 inside RFC 5958). The
/// encoding is built and dropped in wiped buffers.
pub fn software_p384(key: &p384::SigningKey) -> Result<SoftwareSigner, KeyError> {
    let scalar = key.to_bytes();
    let mut public = [0u8; 97];
    ic_ec::EcdsaP384Sha384::public_key(&scalar[..], &mut public).map_err(err)?;
    let info = ic_pkix::private_key::PrivateKeyInfo::Ec {
        algorithm: ic_pkix::oid::KeyAlgorithm::EcP384,
        private_key: &scalar[..],
        public_key: Some(&public),
    };
    let mut der = Zeroizing::new([0u8; 256]);
    let n = info.to_der(&mut der[..]).map_err(err)?;
    SoftwareSigner::from_pkcs8(&der[..n]).map_err(err)
}

/// The SEC1 compressed P-384 key of a provider, from its
/// `SubjectPublicKeyInfo`. `None` if the provider's key is not P-384.
pub fn p384_public_key(signer: &dyn Signer) -> Option<[u8; p384::PUBLIC_KEY_LENGTH]> {
    let info = ic_pkix::public_key::PublicKeyInfo::from_der(signer.public_key()).ok()?;
    let ic_pkix::public_key::PublicKeyInfo::Ec { algorithm, point } = info else {
        return None;
    };
    if algorithm != ic_pkix::oid::KeyAlgorithm::EcP384 {
        return None;
    }
    let mut out = [0u8; p384::PUBLIC_KEY_LENGTH];
    match point.len() {
        // Uncompressed: 0x04 || x || y. Compressed: 0x02 + parity of y, || x.
        97 if point[0] == 0x04 => {
            out[0] = 0x02 | (point[96] & 1);
            out[1..].copy_from_slice(&point[1..49]);
        }
        49 if point[0] == 0x02 || point[0] == 0x03 => out.copy_from_slice(point),
        _ => return None,
    }
    // Whatever the provider says, only a point on the curve is a key.
    p384::VerifyingKey::from_bytes(&out).ok()?;
    Some(out)
}

/// Sign `msg` with a provider's P-384 key, as a name record carries it: 96
/// bytes, `r || s`, low `s`. Refused unless the provider lists ECDSA P-384
/// with SHA-384.
pub fn sign_p384(
    signer: &dyn Signer,
    msg: &[u8],
) -> Result<[u8; p384::SIGNATURE_LENGTH], KeyError> {
    let algorithm = ProviderAlgorithm::EcdsaP384Sha384;
    if !signer.algorithms().contains(&algorithm) {
        return Err(KeyError(
            "the key does not sign ECDSA P-384 with SHA-384".into(),
        ));
    }
    let mut rng = ic_drbg::Rng::from_os().map_err(err)?;
    let mut der = [0u8; 160];
    let n = signer
        .sign(algorithm, msg, &mut rng, &mut der)
        .map_err(err)?;
    let mut fixed = [0u8; p384::SIGNATURE_LENGTH];
    ic_pkix::ecdsa_signature::from_der(&der[..n], &mut fixed).map_err(err)?;
    ic_ec::EcdsaP384Sha384::normalize_s(&mut fixed).map_err(err)?;
    Ok(fixed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex<const N: usize>(s: &str) -> [u8; N] {
        let s: String = s.split_whitespace().collect();
        let mut out = [0u8; N];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    // RFC 6979 A.2.6, the P-384 key pair.
    const X: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8
                     96d5724e4c70a825f872c9ea60d2edf5";

    #[test]
    fn software_provider_signs_as_the_direct_key_does() {
        let key = p384::SigningKey::from_bytes(&unhex::<48>(X)).unwrap();
        let provider = software_p384(&key).unwrap();
        assert_eq!(provider.custody(), Custody::Software);
        assert_eq!(
            p384_public_key(&provider),
            Some(key.verifying_key().to_bytes())
        );
        // Both are RFC 6979 deterministic and low-s, so the bytes agree.
        for msg in [&b"sample"[..], b"test", b""] {
            let via_provider = sign_p384(&provider, msg).unwrap();
            assert_eq!(via_provider, key.sign(msg).unwrap());
            key.verifying_key().verify(msg, &via_provider).unwrap();
        }
    }
}
