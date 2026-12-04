//! HKDF (RFC 5869) over IronCrypto's HMAC.

use ic_kdf::Hkdf;
use ic_mac::{HmacSha256, HmacSha384};

/// An HKDF call was given lengths RFC 5869 does not allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HkdfError(pub String);

impl std::fmt::Display for HkdfError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "hkdf: {}", self.0)
    }
}

impl std::error::Error for HkdfError {}

/// HKDF-SHA256: extract with `salt` (empty means the RFC's zero salt), then
/// expand once per `(info, out)` pair.
pub fn sha256(
    salt: &[u8],
    ikm: &[u8],
    outputs: &mut [(&[u8], &mut [u8])],
) -> Result<(), HkdfError> {
    let mut prk = ic_core::Zeroizing::new([0u8; 32]);
    Hkdf::<HmacSha256>::extract(salt, ikm, &mut prk[..]).map_err(|e| HkdfError(e.to_string()))?;
    for (info, out) in outputs.iter_mut() {
        Hkdf::<HmacSha256>::expand(&prk[..], info, out).map_err(|e| HkdfError(e.to_string()))?;
    }
    Ok(())
}

/// HKDF-SHA384, as [`sha256`].
pub fn sha384(
    salt: &[u8],
    ikm: &[u8],
    outputs: &mut [(&[u8], &mut [u8])],
) -> Result<(), HkdfError> {
    let mut prk = ic_core::Zeroizing::new([0u8; 48]);
    Hkdf::<HmacSha384>::extract(salt, ikm, &mut prk[..]).map_err(|e| HkdfError(e.to_string()))?;
    for (info, out) in outputs.iter_mut() {
        Hkdf::<HmacSha384>::expand(&prk[..], info, out).map_err(|e| HkdfError(e.to_string()))?;
    }
    Ok(())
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

    // RFC 5869 appendix A.1, test case 1 (SHA-256).
    #[test]
    fn rfc_5869_a1() {
        let ikm = [0x0bu8; 22];
        let salt = unhex("000102030405060708090a0b0c");
        let info = unhex("f0f1f2f3f4f5f6f7f8f9");
        let mut okm = [0u8; 42];
        sha256(&salt, &ikm, &mut [(&info, &mut okm)]).unwrap();
        assert_eq!(
            okm.to_vec(),
            unhex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf\
                 34007208d5b887185865"
            )
        );
    }
}
