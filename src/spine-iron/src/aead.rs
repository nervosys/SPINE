//! AES-256-GCM from IronCrypto's `ic-cipher`, for the mesh session.
//!
//! The nonce is the caller's: the mesh session's frame counter, which its
//! protocol dictates and which never repeats under one key (each direction
//! has its own key, and the session refuses to wrap the counter). That is the
//! one case where IronCrypto's rule allows a nonce passed by hand.

use ic_cipher::Aes256Gcm;
use ic_core::traits::Aead;

/// Key length.
pub const KEY_LEN: usize = 32;
/// Nonce length.
pub const NONCE_LEN: usize = 12;
/// Tag length, appended to the ciphertext.
pub const TAG_LEN: usize = 16;

/// Sealing or opening failed. Opening fails the same way whatever was wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AeadError;

impl std::fmt::Display for AeadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AES-256-GCM failed")
    }
}

impl std::error::Error for AeadError {}

/// Encrypt `plaintext`, returning ciphertext followed by the 16-byte tag.
pub fn aes256gcm_seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, AeadError> {
    let cipher = Aes256Gcm::new(key).map_err(|_| AeadError)?;
    let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
    out.extend_from_slice(plaintext);
    let mut tag = [0u8; TAG_LEN];
    cipher
        .seal_detached(nonce, aad, &mut out, &mut tag)
        .map_err(|_| AeadError)?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Verify and decrypt ciphertext-then-tag. Nothing is returned on failure.
pub fn aes256gcm_open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, AeadError> {
    if sealed.len() < TAG_LEN {
        return Err(AeadError);
    }
    let (body, tag) = sealed.split_at(sealed.len() - TAG_LEN);
    let cipher = Aes256Gcm::new(key).map_err(|_| AeadError)?;
    let mut out = body.to_vec();
    cipher
        .open_detached(nonce, aad, &mut out, tag)
        .map_err(|_| AeadError)?;
    Ok(out)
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

    // The GCM specification (McGrew and Viega, "The Galois/Counter Mode of
    // Operation", revised 2005), Appendix B, Test Case 16: AES-256, 96-bit IV,
    // with additional data.
    #[test]
    fn gcm_spec_test_case_16() {
        let key: [u8; 32] =
            unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = unhex("cafebabefacedbaddecaf888").try_into().unwrap();
        let pt = unhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let expected = unhex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662\
             76fc6ece0f4e1768cddf8853bb2d551b",
        );
        let sealed = aes256gcm_seal(&key, &nonce, &aad, &pt).unwrap();
        assert_eq!(sealed, expected);
        assert_eq!(aes256gcm_open(&key, &nonce, &aad, &sealed).unwrap(), pt);
        let mut bad = sealed.clone();
        bad[0] ^= 1;
        assert_eq!(aes256gcm_open(&key, &nonce, &aad, &bad), Err(AeadError));
        assert_eq!(
            aes256gcm_open(&key, &nonce, &aad, &[0u8; 3]),
            Err(AeadError)
        );
    }
}
