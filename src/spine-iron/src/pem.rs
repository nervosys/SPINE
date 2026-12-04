//! PEM (RFC 7468) through IronCrypto's `ic-pkix`.
//!
//! `ic_pkix::pem::decode` reads the first block with a given label; a file
//! often holds several (a chain, a CA bundle), so [`decode_all`] cuts the text
//! at each block's END line and hands each block to it in turn. This module
//! frames text and nothing more: the base64 and the label checks are ic-pkix's.

/// Labels SPINE reads and writes.
pub use ic_pkix::pem::{CERTIFICATE, PRIVATE_KEY};
/// The label of a DER `CertificateList`.
pub const X509_CRL: &str = "X509 CRL";

/// Every block labelled `label`, in order. A block that does not decode is
/// skipped, as SPINE's earlier PEM reader did; a caller that needs at least
/// one checks for an empty result.
pub fn decode_all(label: &str, text: &[u8]) -> Vec<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = find(rest, begin.as_bytes()) {
        let after_begin = &rest[start..];
        let Some(end_at) = find(after_begin, end.as_bytes()) else {
            break;
        };
        let block_len = end_at + end.len();
        let block = &after_begin[..block_len];
        let mut der = vec![0u8; block.len()];
        if let Ok(n) = ic_pkix::pem::decode(label, block, &mut der) {
            der.truncate(n);
            out.push(der);
        }
        rest = &after_begin[block_len..];
    }
    out
}

/// The first block labelled `label`.
pub fn decode_first(label: &str, text: &[u8]) -> Option<Vec<u8>> {
    decode_all(label, text).into_iter().next()
}

/// Encode `der` under `label` in the strict RFC 7468 form.
pub fn encode(label: &str, der: &[u8]) -> Result<String, String> {
    let mut buf = vec![0u8; ic_pkix::pem::encoded_len(label, der.len())];
    let n = ic_pkix::pem::encode(label, der, &mut buf).map_err(|e| e.to_string())?;
    buf.truncate(n);
    String::from_utf8(buf).map_err(|e| e.to_string())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn several_blocks_round_trip_and_garbage_is_skipped() {
        let a = encode(CERTIFICATE, b"first").unwrap();
        let b = encode(CERTIFICATE, b"second block").unwrap();
        let key = encode(PRIVATE_KEY, b"not a cert").unwrap();
        let text = format!(
            "junk before\n{a}{key}-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n{b}"
        );
        let certs = decode_all(CERTIFICATE, text.as_bytes());
        assert_eq!(certs, vec![b"first".to_vec(), b"second block".to_vec()]);
        assert_eq!(
            decode_first(PRIVATE_KEY, text.as_bytes()),
            Some(b"not a cert".to_vec())
        );
        assert!(decode_all(X509_CRL, text.as_bytes()).is_empty());
    }
}
