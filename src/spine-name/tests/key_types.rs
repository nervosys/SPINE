//! Name records under both key types (spec 02-names.md 2.2, 3.4).
//!
//! ECDSA P-384 with SHA-384 is the default for new names; Ed25519 names keep
//! verifying as an explicit fallback with a diagnostic. The keys are the
//! published ones: RFC 6979 appendix A.2.6 for P-384 and RFC 8032 section
//! 7.1 TEST 1 for Ed25519. The primitives themselves are checked against
//! those documents' signatures in `spine-iron`; here the point is the record
//! rules around them.

use spine_iron::{ed25519, p384, SignatureAlgorithm};
use spine_name::{Authority, Endpoint, NameError, NameRecord, SpineUri};

fn unhex<const N: usize>(s: &str) -> [u8; N] {
    let s: String = s.split_whitespace().collect();
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

// RFC 6979 A.2.6: private key x and the x coordinate of U = xG. Uy ends in
// ...720, even, so the SEC1 compressed key is 0x02 || Ux.
const P384_X: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d8
                      96d5724e4c70a825f872c9ea60d2edf5";
const P384_UX: &str = "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64
                       def8f0ea9055866064a254515480bc13";
// RFC 8032 7.1 TEST 1.
const ED_SK: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const ED_PK: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

const NOW: u64 = 1_800_000_000;

fn p384_key() -> p384::SigningKey {
    p384::SigningKey::from_bytes(&unhex::<48>(P384_X)).unwrap()
}

fn p384_public() -> [u8; 49] {
    let mut k = [0u8; 49];
    k[0] = 0x02;
    k[1..].copy_from_slice(&unhex::<48>(P384_UX));
    k
}

fn ed_key() -> ed25519::SigningKey {
    ed25519::SigningKey::from_bytes(&unhex::<32>(ED_SK))
}

fn p384_record() -> NameRecord {
    let mut r = NameRecord::new(SpineUri::did_p384(p384_public()).with_path("/svc"), 1, NOW)
        .unwrap()
        .with_endpoint(Endpoint::new("tcp", "127.0.0.1:9440"));
    r.sign_p384(&p384_key()).unwrap();
    r
}

#[test]
fn rfc_6979_key_gives_the_published_public_key() {
    assert_eq!(p384_key().verifying_key().to_bytes(), p384_public());
    assert_eq!(ed_key().verifying_key().to_bytes(), unhex::<32>(ED_PK));
}

#[test]
fn p384_record_signs_and_verifies_with_no_notice() {
    let r = p384_record();
    assert_eq!(r.signature.len(), 96);
    r.verify().unwrap();
    assert_eq!(
        r.signature_algorithm(),
        Some(SignatureAlgorithm::EcdsaP384Sha384)
    );
    assert!(r.cnsa_notice().is_none());
    // RFC 6979 nonces: signing the same record again gives the same bytes.
    let mut again = r.clone();
    again.sign_p384(&p384_key()).unwrap();
    assert_eq!(again.signature, r.signature);
    // And the bytes survive JSON, as records travel.
    let back: NameRecord = serde_json::from_slice(&serde_json::to_vec(&r).unwrap()).unwrap();
    back.verify().unwrap();
}

#[test]
fn p384_record_tampering_is_refused() {
    let r = p384_record();
    let mut seq = r.clone();
    seq.seq += 1;
    assert_eq!(seq.verify(), Err(NameError::BadSignature));
    let mut sig = r.clone();
    sig.signature[50] ^= 1;
    assert_eq!(sig.verify(), Err(NameError::BadSignature));
    let mut short = r.clone();
    short.signature.truncate(64);
    assert_eq!(short.verify(), Err(NameError::BadSignature));
}

#[test]
fn p384_high_s_form_is_refused() {
    // n - s is the same ECDSA signature in its high-s form: valid to a lax
    // verifier, refused here so a signature has one encoding.
    const N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf
                     581a0db248b0a77aecec196accc52973";
    let r = p384_record();
    let n = unhex::<48>(N);
    let s = &r.signature[48..];
    let mut high = [0u8; 48];
    let mut borrow = 0i16;
    for i in (0..48).rev() {
        let d = n[i] as i16 - s[i] as i16 - borrow;
        high[i] = d.rem_euclid(256) as u8;
        borrow = (d < 0) as i16;
    }
    let mut flipped = r.clone();
    flipped.signature[48..].copy_from_slice(&high);
    assert_ne!(flipped.signature, r.signature);
    assert_eq!(flipped.verify(), Err(NameError::BadSignature));
}

#[test]
fn p384_did_names_round_trip_and_off_curve_bytes_are_refused() {
    let name = SpineUri::did_p384(p384_public()).with_path("/a");
    let text = name.to_string();
    let parsed: SpineUri = text.parse().unwrap();
    assert_eq!(parsed, name);
    assert!(matches!(parsed.authority(), Authority::DidP384(_)));
    assert!(
        parsed.public_key().is_none(),
        "no Ed25519 key in a P-384 name"
    );
    assert_ne!(parsed.owner_id(), None);
    // 49 bytes that are not a compressed point name nothing: a wrong prefix,
    // and x = Ux + 1, for which x^3 - 3x + b is not a square modulo p (Euler's
    // criterion, P-384's p and b from FIPS 186-4 D.1.2.4), so no point has
    // that x.
    let mut prefix = p384_public();
    prefix[0] = 0x04;
    let mut off_curve = p384_public();
    off_curve[48] = 0x14;
    for bad in [prefix, off_curve] {
        let bad_text = SpineUri::did_p384(bad).to_string();
        assert!(
            matches!(
                bad_text.parse::<SpineUri>(),
                Err(NameError::InvalidAuthority(_))
            ),
            "{bad_text}"
        );
    }
}

#[test]
fn signer_and_name_must_match() {
    let mut r = NameRecord::new(SpineUri::did_p384(p384_public()), 1, NOW).unwrap();
    // An Ed25519 key cannot sign a P-384 name...
    assert_eq!(r.sign(&ed_key()), Err(NameError::KeyMismatch));
    // ...nor a P-384 key an Ed25519 name.
    let mut e = NameRecord::new(SpineUri::did(unhex::<32>(ED_PK)), 1, NOW).unwrap();
    assert_eq!(e.sign_p384(&p384_key()), Err(NameError::KeyMismatch));
    // A different P-384 key is a mismatch too.
    let other = p384::SigningKey::generate().unwrap();
    assert_eq!(r.sign_p384(&other), Err(NameError::KeyMismatch));
    r.sign_p384(&p384_key()).unwrap();
}

#[test]
fn p384_record_with_a_succession_claim_is_refused() {
    let mut r = NameRecord::new(SpineUri::did_p384(p384_public()), 1, NOW).unwrap();
    r.meta.insert(
        spine_name::SUCCESSION_META_KEY.to_string(),
        "0:00".to_string(),
    );
    assert!(matches!(
        r.sign_p384(&p384_key()),
        Err(NameError::NotSignable(_))
    ));
    // Signed before the claim was added: still refused on verification.
    let mut signed = p384_record();
    signed.meta.insert(
        spine_name::SUCCESSION_META_KEY.to_string(),
        "0:00".to_string(),
    );
    assert!(matches!(signed.verify(), Err(NameError::NotSignable(_))));
}

#[test]
fn ed25519_record_verifies_as_the_explicit_fallback_with_a_notice() {
    let mut r = NameRecord::new(SpineUri::did(unhex::<32>(ED_PK)).with_path("/old"), 1, NOW)
        .unwrap()
        .with_endpoint(Endpoint::new("tcp", "127.0.0.1:9440"));
    r.sign(&ed_key()).unwrap();
    assert_eq!(r.signature.len(), 64);
    r.verify().unwrap();
    assert_eq!(r.signature_algorithm(), Some(SignatureAlgorithm::Ed25519));
    let notice = r.cnsa_notice().expect("an Ed25519 record carries a notice");
    let text = notice.to_string();
    assert!(text.starts_with("CNSA 2.0 not reached: "), "{text}");
    assert!(text.contains("Ed25519") && text.contains("P-384"), "{text}");
    // Ed25519 verification is still a real check.
    let mut bad = r.clone();
    bad.signature[0] ^= 1;
    assert_eq!(bad.verify(), Err(NameError::BadSignature));
}

#[test]
fn ed25519_signature_on_a_p384_name_is_refused() {
    // A 64-byte Ed25519 signature over the same bytes, put on a P-384 name:
    // the algorithm is fixed by the name, so it is never tried.
    let mut r = p384_record();
    let ed_sig = {
        use spine_iron::ed25519::Signer;
        ed_key().sign(&r.signing_bytes()).to_vec()
    };
    r.signature = ed_sig;
    assert_eq!(r.verify(), Err(NameError::BadSignature));
}

#[test]
fn p384_record_is_authorised_without_a_log_and_refused_with_one() {
    let r = p384_record();
    spine_name::authorise_record(&r, None).unwrap();
    let ed_state = spine_name::SuccessionState::inception(unhex::<32>(ED_PK));
    assert!(spine_name::authorise_record(&r, Some(&ed_state)).is_err());
}

#[test]
fn provider_signing_matches_direct_signing_and_checks_the_key() {
    // The IronKeys interface with the software provider gives the same
    // record as the key itself (RFC 6979, low s).
    let direct = p384_record();
    let mut via = direct.clone();
    via.signature.clear();
    via.sign_with(&spine_iron::keys::software_p384(&p384_key()).unwrap())
        .unwrap();
    assert_eq!(via.signature, direct.signature);
    via.verify().unwrap();
    // A provider holding another key is refused before anything is signed.
    let other = spine_iron::keys::software_p384(&p384::SigningKey::generate().unwrap()).unwrap();
    let mut wrong = direct.clone();
    assert_eq!(wrong.sign_with(&other), Err(NameError::KeyMismatch));
    assert_eq!(wrong.signature, direct.signature);
}
