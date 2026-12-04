//! Ed25519 public keys: the one place that decides whether 32 bytes are a key.
//!
//! An Ed25519 public key is the little-endian encoding of a point's `y`
//! coordinate with the sign of `x` in the top bit. `y` is a number modulo
//! `p = 2^255 - 19`, so a `y` of `p` or more (a value in `[p, 2^255)`) is a
//! second spelling of a `y` below `p`. RFC 8032 section 5.1.3 says a decoder
//! must refuse it; the `ed25519-dalek` decoder reduces it instead, and a
//! signature then verifies under two different 32-byte keys. A key that is a
//! byte string compared for equality (a trusted root, an audience, an owner)
//! would then name one party in two ways.
//!
//! [`is_canonical`] is the check on the bytes alone (`y < p`) and [`parse`] is
//! that check followed by decoding the point. Every place that reads a key
//! from the wire or a file uses one of them, so there is one rule.

use ed25519_dalek::VerifyingKey;

/// `p = 2^255 - 19`, little-endian.
pub const FIELD_PRIME: [u8; 32] = {
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

/// Why 32 bytes are not an accepted public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The `y` coordinate is `p` or more (`y >= 2^255 - 19`).
    #[error("the public key is not in canonical form (y is not below 2^255 - 19)")]
    NonCanonical,
    /// The bytes are not the encoding of a point on the curve.
    #[error("the public key is not a point on the curve")]
    NotAPoint,
}

/// Whether `bytes` encode a `y` below `2^255 - 19`. The sign bit (the top bit
/// of the last byte) is not part of `y` and is ignored here. This is the
/// check on the bytes alone: it says nothing about whether the point exists
/// or has small order. It is the check for a key that is only compared, never
/// used to verify.
pub fn is_canonical(bytes: &[u8; 32]) -> bool {
    // Compare from the most significant byte down, with the sign bit masked.
    for index in (0..32).rev() {
        let byte = if index == 31 {
            bytes[index] & 0x7f
        } else {
            bytes[index]
        };
        let prime = FIELD_PRIME[index];
        if byte != prime {
            return byte < prime;
        }
    }
    // Equal to p: not below it.
    false
}

/// The key `bytes` encode: canonical ([`is_canonical`]) and a point on the
/// curve. A small-order key is returned as it is; `verify_strict` refuses it
/// at verification.
pub fn parse(bytes: &[u8; 32]) -> Result<VerifyingKey, KeyError> {
    if !is_canonical(bytes) {
        return Err(KeyError::NonCanonical);
    }
    VerifyingKey::from_bytes(bytes).map_err(|_| KeyError::NotAPoint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    /// `p + offset` as bytes (offset small, no carry out of byte 0 for 0..=18).
    fn p_plus(offset: u8) -> [u8; 32] {
        let mut bytes = FIELD_PRIME;
        bytes[0] = bytes[0].wrapping_add(offset);
        bytes
    }

    #[test]
    fn y_equal_to_p_is_refused() {
        // The prime as the encoding: 0xed, 0xff x 30, 0x7f.
        let mut bytes = [0xffu8; 32];
        bytes[0] = 0xed;
        bytes[31] = 0x7f;
        assert_eq!(bytes, FIELD_PRIME);
        assert!(!is_canonical(&bytes));
        assert_eq!(parse(&bytes).unwrap_err(), KeyError::NonCanonical);
    }

    #[test]
    fn y_above_p_is_refused() {
        // p + 1 is the second spelling of y = 1, the identity.
        let one = p_plus(1);
        assert_eq!(one[0], 0xee);
        assert!(!is_canonical(&one));
        assert_eq!(parse(&one).unwrap_err(), KeyError::NonCanonical);
        // The largest y, 2^255 - 1.
        let mut top = [0xffu8; 32];
        top[31] = 0x7f;
        assert!(!is_canonical(&top));
        // The sign bit does not rescue it, and does not condemn y below p.
        let mut signed = FIELD_PRIME;
        signed[31] |= 0x80;
        assert!(!is_canonical(&signed));
        assert!(is_canonical(&{
            let mut below = FIELD_PRIME;
            below[0] = 0xec;
            below[31] |= 0x80;
            below
        }));
    }

    #[test]
    fn y_just_below_p_is_canonical() {
        let mut below = FIELD_PRIME;
        below[0] = 0xec;
        assert!(is_canonical(&below));
        // The bound is on the whole number, not on one byte.
        let mut low_byte_large = [0u8; 32];
        low_byte_large[0] = 0xff;
        assert!(is_canonical(&low_byte_large));
        assert!(is_canonical(&[0u8; 32]));
    }

    #[test]
    fn a_valid_key_is_accepted() {
        for seed in [[1u8; 32], [0x71; 32], [0xfe; 32]] {
            let key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            assert!(is_canonical(&key));
            assert_eq!(parse(&key).unwrap().to_bytes(), key);
        }
    }

    #[test]
    fn a_non_canonical_alias_of_a_real_point_is_refused() {
        // y = 0 is a point of order 4 and p is its second spelling.
        let alias = FIELD_PRIME;
        assert_eq!(parse(&alias).unwrap_err(), KeyError::NonCanonical);
        // The same point spelled below p is not refused by this check.
        assert!(is_canonical(&[0u8; 32]));
    }
}
