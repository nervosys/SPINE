use super::*;

fn ed(seed: u8) -> MeshKey {
    MeshKey::Ed25519(ed25519::SigningKey::from_bytes(&[seed; 32]))
}

fn p384(seed: u8) -> MeshKey {
    let key = spine_iron::p384::SigningKey::from_bytes(&[seed; 48]).unwrap();
    MeshKey::from_p384(&key).unwrap()
}

fn default() -> HandshakePolicy {
    HandshakePolicy::default()
}

fn xwing_policy() -> HandshakePolicy {
    HandshakePolicy {
        suite: Suite::XWing,
        ..HandshakePolicy::default()
    }
}

fn cnsa2_with_legacy() -> HandshakePolicy {
    HandshakePolicy {
        accept_legacy_v1: true,
        ..HandshakePolicy::cnsa2()
    }
}

/// A full handshake: the initiator pins the responder's identity.
fn handshake(
    initiator: &MeshKey,
    initiator_policy: &HandshakePolicy,
    responder: &MeshKey,
    responder_policy: &HandshakePolicy,
) -> Result<(Session, Session), HandshakeError> {
    let (state, hello) = Initiator::start(initiator, initiator_policy)?;
    let accepted = Responder::accept(responder, &hello, responder_policy)?;
    let client = state.finish(&accepted.reply, Some(&responder.identity()))?;
    Ok((client, accepted.session))
}

/// The default: P-384 keys, MLKEM1024-P384.
fn establish() -> (Session, Session) {
    handshake(&p384(1), &default(), &p384(2), &default()).unwrap()
}

fn assert_round_trip(client: &mut Session, server: &mut Session) {
    let sealed = client.seal(b"resolve spine://did:...").unwrap();
    assert_eq!(server.open(&sealed).unwrap(), b"resolve spine://did:...");
    let sealed = server.seal(b"here is the record").unwrap();
    assert_eq!(client.open(&sealed).unwrap(), b"here is the record");
}

fn fields(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut cursor = 0;
    let mut out = Vec::new();
    while cursor < buf.len() {
        out.push(take_field(buf, &mut cursor).unwrap().to_vec());
    }
    out
}

fn join(fields: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields {
        put_field(&mut out, f);
    }
    out
}

// ───────────────────────── Suites and keys ─────────────────────────

#[test]
fn the_cnsa_suite_round_trips_with_p384_keys_and_says_so() {
    let (mut client, mut server) = establish();
    assert_round_trip(&mut client, &mut server);
    for report in [client.report(), server.report()] {
        assert_eq!(report.version, 2);
        assert_eq!(report.key_exchange, "MLKEM1024-P384");
        assert!(report.hybrid && report.cnsa2);
        assert_eq!(report.peer_auth, SignatureAlgorithm::EcdsaP384Sha384);
        assert!(report.notices.is_empty(), "{:?}", report.notices);
        assert!(report.summary().contains("CNSA 2.0 key establishment"));
    }
}

#[test]
fn the_xwing_fallback_round_trips_and_is_reported() {
    let (mut client, mut server) =
        handshake(&p384(1), &xwing_policy(), &p384(2), &default()).unwrap();
    assert_round_trip(&mut client, &mut server);
    for report in [client.report(), server.report()] {
        assert!(report.hybrid);
        assert!(!report.cnsa2);
        assert!(report.key_exchange.starts_with("X-Wing"));
        assert!(
            report.summary().contains("post-quantum hybrid fallback"),
            "{}",
            report.summary()
        );
    }
}

#[test]
fn ed25519_mesh_keys_keep_working_and_are_reported_not_quantum_safe() {
    let (mut client, mut server) = handshake(&ed(1), &default(), &ed(2), &default()).unwrap();
    assert_round_trip(&mut client, &mut server);
    // The identity of an Ed25519 node is its key, as before.
    assert_eq!(client.peer_identity(), &ed(2).identity());
    assert_eq!(server.peer_identity(), &ed(1).identity());
    for report in [client.report(), server.report()] {
        assert!(report.cnsa2, "the KEM and cipher are still the CNSA choice");
        assert_eq!(report.peer_auth, SignatureAlgorithm::Ed25519);
        assert!(
            report.summary().contains("not quantum-safe"),
            "{}",
            report.summary()
        );
    }
}

#[test]
fn a_p384_and_an_ed25519_node_reach_each_other_and_only_one_side_is_flagged() {
    let (client, server) = handshake(&p384(1), &default(), &ed(2), &default()).unwrap();
    assert!(
        !client.report().notices.is_empty(),
        "the client's peer used Ed25519"
    );
    assert!(
        server.report().notices.is_empty(),
        "the server's peer used P-384"
    );
}

#[test]
fn new_mesh_keys_are_p384_with_a_domain_separated_identity() {
    let key = MeshKey::generate().unwrap();
    assert_eq!(key.algorithm(), SignatureAlgorithm::EcdsaP384Sha384);
    assert_eq!(key.public_key().len(), 49);
    let public = key.public_key();
    assert_eq!(
        identity_of(SignatureAlgorithm::EcdsaP384Sha384, &public),
        Some(key.identity())
    );
    assert_ne!(key.identity()[..], public[..32]);
    assert_eq!(
        identity_of(SignatureAlgorithm::EcdsaP384Sha384, &public[..48]),
        None
    );
}

#[test]
fn handshake_sizes_are_as_documented() {
    let (_, hello) = Initiator::start(&p384(1), &default()).unwrap();
    let accepted = Responder::accept(&p384(2), &hello, &default()).unwrap();
    assert_eq!((hello.len(), accepted.reply.len()), (1840, 1837));

    let (_, hello) = Initiator::start(&p384(1), &xwing_policy()).unwrap();
    let accepted = Responder::accept(&p384(2), &hello, &default()).unwrap();
    assert_eq!((hello.len(), accepted.reply.len()), (1391, 1292));

    let (_, hello) = Initiator::start(&ed(1), &default()).unwrap();
    let accepted = Responder::accept(&ed(2), &hello, &default()).unwrap();
    assert_eq!((hello.len(), accepted.reply.len()), (1840 - 49, 1837 - 49));
}

// ───────────────────────── cnsa2 ─────────────────────────

#[test]
fn cnsa2_on_both_sides_completes() {
    let (client, server) = handshake(
        &p384(1),
        &HandshakePolicy::cnsa2(),
        &p384(2),
        &HandshakePolicy::cnsa2(),
    )
    .unwrap();
    assert!(client.report().cnsa2 && server.report().cnsa2);
}

#[test]
fn a_cnsa2_responder_refuses_the_fallback_and_ed25519() {
    let (_, hello) = Initiator::start(&p384(1), &xwing_policy()).unwrap();
    let err = Responder::accept(&p384(2), &hello, &HandshakePolicy::cnsa2()).unwrap_err();
    assert!(
        matches!(&err, HandshakeError::Refused(m) if m.contains("X-Wing")),
        "{err}"
    );

    let (_, hello) = Initiator::start(&ed(1), &default()).unwrap();
    let err = Responder::accept(&p384(2), &hello, &HandshakePolicy::cnsa2()).unwrap_err();
    assert!(
        matches!(&err, HandshakeError::Refused(m) if m.contains("ed25519")),
        "{err}"
    );
}

#[test]
fn a_cnsa2_initiator_refuses_the_fallback_and_an_ed25519_responder() {
    let policy = HandshakePolicy {
        suite: Suite::XWing,
        ..HandshakePolicy::cnsa2()
    };
    assert!(matches!(
        Initiator::start(&p384(1), &policy),
        Err(HandshakeError::Refused(_))
    ));
    assert!(matches!(
        Initiator::start(&ed(1), &HandshakePolicy::cnsa2()),
        Err(HandshakeError::Refused(_))
    ));

    let (state, hello) = Initiator::start(&p384(1), &HandshakePolicy::cnsa2()).unwrap();
    let accepted = Responder::accept(&ed(2), &hello, &default()).unwrap();
    assert!(matches!(
        state.finish(&accepted.reply, None),
        Err(HandshakeError::Refused(_))
    ));
}

// ───────────────────────── Version 1 compatibility ─────────────────────────

/// A version 1 handshake recorded at commit 09c8858 from the implementation
/// version 1 replaced (RustCrypto `ml-kem` 0.2 and `aes-gcm` 0.10, Ed25519
/// keys from seeds `[1; 32]` and `[2; 32]`, KEM randomness from
/// `StdRng::seed_from_u64(0x5101)` and `(0x5102)`): the initiator's
/// decapsulation key, both messages, and one frame each way. An interop
/// recording, not a published vector; ML-KEM-768 itself is checked against
/// NIST's ACVP vectors in `ic-mlkem`.
struct V1Recording {
    dk: Vec<u8>,
    hello: Vec<u8>,
    reply: Vec<u8>,
    initiator_frame: Vec<u8>,
    responder_frame: Vec<u8>,
}

fn v1_recording() -> V1Recording {
    let text = include_str!("../../tests/data/v1-compat.txt");
    let get = |name: &str| -> Vec<u8> {
        let line = text
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{name}=")))
            .unwrap();
        (0..line.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap())
            .collect()
    };
    V1Recording {
        dk: get("dk"),
        hello: get("hello"),
        reply: get("reply"),
        initiator_frame: get("f1"),
        responder_frame: get("f2"),
    }
}

#[test]
fn a_handshake_recorded_from_the_old_implementation_replays_byte_for_byte() {
    let r = v1_recording();
    let state = Initiator::legacy_from_parts(r.dk, r.hello, ed(1).identity());
    let mut session = state.finish(&r.reply, Some(&ed(2).identity())).unwrap();
    // The old responder's frame opens, and this side's first frame is the
    // old initiator's, byte for byte: same KEM secret, KDF, keys and AEAD.
    assert_eq!(
        session.open(&r.responder_frame).unwrap(),
        b"v1 responder frame"
    );
    assert_eq!(
        session.seal(b"v1 initiator frame").unwrap(),
        r.initiator_frame
    );
    assert_eq!(session.report().version, 1);
}

#[test]
fn an_old_version_peer_is_refused_without_compat_and_under_cnsa2() {
    let r = v1_recording();
    let err = Responder::accept(&ed(2), &r.hello, &default()).unwrap_err();
    assert!(
        matches!(&err, HandshakeError::Refused(m) if m.contains("accept_legacy_v1")),
        "{err}"
    );
    let err = Responder::accept(&ed(2), &r.hello, &cnsa2_with_legacy()).unwrap_err();
    assert!(
        matches!(&err, HandshakeError::Refused(m) if m.contains("cnsa2")),
        "{err}"
    );
    assert!(matches!(
        Initiator::start_legacy_v1(&ed(1), &default()),
        Err(HandshakeError::Refused(_))
    ));
    assert!(matches!(
        Initiator::start_legacy_v1(&ed(1), &cnsa2_with_legacy()),
        Err(HandshakeError::Refused(_))
    ));
}

#[test]
fn an_old_version_peer_works_with_compat_and_is_reported() {
    let r = v1_recording();
    let accepted = Responder::accept(&ed(2), &r.hello, &HandshakePolicy::with_legacy_v1()).unwrap();
    let mut server = accepted.session;
    let report = server.report().clone();
    assert_eq!(report.version, 1);
    assert!(!report.hybrid && !report.cnsa2);
    assert!(
        report.summary().contains("legacy mesh handshake v1"),
        "{}",
        report.summary()
    );
    assert!(report.summary().contains("not quantum-safe"));

    // The recorded old initiator completes against this responder's reply.
    let state = Initiator::legacy_from_parts(r.dk, r.hello, ed(1).identity());
    let mut client = state
        .finish(&accepted.reply, Some(&ed(2).identity()))
        .unwrap();
    assert_round_trip(&mut client, &mut server);

    // Version 1 knows only Ed25519: a P-384 node cannot answer it.
    assert!(matches!(
        Responder::accept(
            &p384(2),
            &v1_recording().hello,
            &HandshakePolicy::with_legacy_v1()
        ),
        Err(HandshakeError::Refused(_))
    ));
}

#[test]
fn a_legacy_initiator_under_compat_completes_and_is_reported() {
    let compat = HandshakePolicy::with_legacy_v1();
    let (state, hello) = Initiator::start_legacy_v1(&ed(1), &compat).unwrap();
    assert_eq!(hello.len(), 1304, "the old implementation's hello size");
    let accepted = Responder::accept(&ed(2), &hello, &compat).unwrap();
    let mut client = state
        .finish(&accepted.reply, Some(&ed(2).identity()))
        .unwrap();
    let mut server = accepted.session;
    assert_round_trip(&mut client, &mut server);
    assert_eq!(client.report().version, 1);
    // A v1 reply cannot complete a v2 initiator, nor the reverse.
    let (v2, _) = Initiator::start(&ed(1), &default()).unwrap();
    assert_eq!(
        v2.finish(&accepted.reply, None).unwrap_err(),
        HandshakeError::WrongProtocol
    );
}

// ───────────────────────── Tampering ─────────────────────────

#[test]
fn a_tampered_hello_is_refused() {
    let (_, hello) = Initiator::start(&p384(1), &default()).unwrap();
    let f = fields(&hello);
    // label, suite, ek, alg, public key, signature
    assert_eq!(f.len(), 6);
    for (index, expected) in [
        (2, HandshakeError::BadSignature), // the ephemeral key
        (5, HandshakeError::BadSignature), // the signature
    ] {
        let mut t = f.clone();
        t[index][7] ^= 0x01;
        assert_eq!(
            Responder::accept(&p384(2), &join(&t), &default()).unwrap_err(),
            expected
        );
    }
    // A different public key: no longer the signer, or not a point at all.
    let mut t = f.clone();
    t[4][20] ^= 0x01;
    assert!(Responder::accept(&p384(2), &join(&t), &default()).is_err());
    // A downgrade of the suite byte is caught (the key no longer fits, and
    // the byte is signed anyway), as is a changed algorithm byte.
    let mut t = f.clone();
    t[1] = vec![Suite::XWing.code()];
    assert!(Responder::accept(&p384(2), &join(&t), &default()).is_err());
    let mut t = f.clone();
    t[3] = vec![alg_code(SignatureAlgorithm::Ed25519)];
    assert!(Responder::accept(&p384(2), &join(&t), &default()).is_err());
    // Trailing bytes are not part of any message.
    let mut long = hello.clone();
    long.push(0);
    assert_eq!(
        Responder::accept(&p384(2), &long, &default()).unwrap_err(),
        HandshakeError::Malformed
    );
}

#[test]
fn a_tampered_reply_is_refused() {
    let (state, hello) = Initiator::start(&p384(1), &default()).unwrap();
    let accepted = Responder::accept(&p384(2), &hello, &default()).unwrap();
    let f = fields(&accepted.reply);
    // label, ciphertext, alg, public key, signature
    assert_eq!(f.len(), 5);
    let mut t = f.clone();
    t[1][1600] ^= 0x01; // inside the P-384 half of the ciphertext
    assert_eq!(
        state.finish(&join(&t), None).unwrap_err(),
        HandshakeError::BadSignature
    );

    let (state, hello) = Initiator::start(&p384(1), &default()).unwrap();
    let accepted = Responder::accept(&p384(2), &hello, &default()).unwrap();
    let mut t = fields(&accepted.reply);
    t[4][10] ^= 0x01;
    assert_eq!(
        state.finish(&join(&t), None).unwrap_err(),
        HandshakeError::BadSignature
    );
}

#[test]
fn a_forged_initiator_signature_is_rejected() {
    for key in [p384(1), ed(1)] {
        let (_, mut hello) = Initiator::start(&key, &default()).unwrap();
        let last = hello.len() - 1;
        hello[last] ^= 0xFF;
        assert_eq!(
            Responder::accept(&p384(2), &hello, &default()).unwrap_err(),
            HandshakeError::BadSignature
        );
    }
}

#[test]
fn a_forged_responder_signature_is_rejected() {
    for key in [p384(2), ed(2)] {
        let (state, hello) = Initiator::start(&p384(1), &default()).unwrap();
        let mut reply = Responder::accept(&key, &hello, &default()).unwrap().reply;
        let last = reply.len() - 1;
        reply[last] ^= 0xFF;
        assert_eq!(
            state.finish(&reply, None).unwrap_err(),
            HandshakeError::BadSignature
        );
    }
}

#[test]
fn a_swapped_ephemeral_key_is_rejected() {
    // A man in the middle substituting its own KEM key cannot re-sign it.
    let (_, hello_a) = Initiator::start(&p384(1), &default()).unwrap();
    let (_, hello_b) = Initiator::start(&p384(3), &default()).unwrap();
    let mut forged = fields(&hello_a);
    forged[2] = fields(&hello_b)[2].clone();
    assert_eq!(
        Responder::accept(&p384(2), &join(&forged), &default()).unwrap_err(),
        HandshakeError::BadSignature
    );
}

#[test]
fn a_responder_reply_cannot_be_replayed_into_another_session() {
    let bob = p384(2);
    let (_, hello1) = Initiator::start(&p384(1), &default()).unwrap();
    let accepted1 = Responder::accept(&bob, &hello1, &default()).unwrap();
    let (initiator2, _hello2) = Initiator::start(&p384(1), &default()).unwrap();
    let err = initiator2
        .finish(&accepted1.reply, Some(&bob.identity()))
        .unwrap_err();
    assert_eq!(err, HandshakeError::BadSignature);
}

// ───────────────────────── Pinning and parsing ─────────────────────────

#[test]
fn both_sides_agree_on_peer_identity() {
    let (client, server) = establish();
    assert_eq!(client.peer_identity(), &p384(2).identity());
    assert_eq!(server.peer_identity(), &p384(1).identity());
}

#[test]
fn a_dialer_refuses_a_peer_it_did_not_ask_for() {
    let (initiator, hello) = Initiator::start(&p384(1), &default()).unwrap();
    let accepted = Responder::accept(&p384(9), &hello, &default()).unwrap();
    let err = initiator
        .finish(&accepted.reply, Some(&p384(2).identity()))
        .unwrap_err();
    assert!(matches!(err, HandshakeError::WrongPeer { .. }));
}

#[test]
fn an_unpinned_dial_accepts_whoever_answers() {
    let (initiator, hello) = Initiator::start(&p384(1), &default()).unwrap();
    let accepted = Responder::accept(&p384(7), &hello, &default()).unwrap();
    let session = initiator.finish(&accepted.reply, None).unwrap();
    assert_eq!(session.peer_identity(), &p384(7).identity());
}

#[test]
fn a_wrong_protocol_label_is_refused() {
    let (initiator, _) = Initiator::start(&p384(1), &default()).unwrap();
    let reply = join(&[
        b"some-other-protocol".to_vec(),
        vec![0u8; mlkem1024_p384::CIPHERTEXT_LEN],
        vec![1],
        vec![0u8; 49],
        vec![0u8; 96],
    ]);
    assert_eq!(
        initiator.finish(&reply, None).unwrap_err(),
        HandshakeError::WrongProtocol
    );

    let hello = join(&[b"nope".to_vec()]);
    assert_eq!(
        Responder::accept(&p384(1), &hello, &default()).unwrap_err(),
        HandshakeError::WrongProtocol
    );
}

#[test]
fn malformed_handshakes_are_rejected_rather_than_panicking() {
    let (_, hello) = Initiator::start(&p384(1), &default()).unwrap();
    for cut in (0..hello.len()).step_by(7) {
        assert!(Responder::accept(&p384(2), &hello[..cut], &default()).is_err());
    }
    assert_eq!(
        Responder::accept(&p384(2), &vec![0u8; MAX_HANDSHAKE_BYTES + 1], &default()).unwrap_err(),
        HandshakeError::Malformed
    );
    let mut lying = Vec::new();
    put_field(&mut lying, PROTOCOL_LABEL);
    lying.extend_from_slice(&u16::MAX.to_be_bytes());
    lying.extend_from_slice(b"short");
    assert_eq!(
        Responder::accept(&p384(2), &lying, &default()).unwrap_err(),
        HandshakeError::Malformed
    );
    // Unknown suite and algorithm codes.
    let mut f = fields(&hello);
    f[1] = vec![0x7f];
    assert_eq!(
        Responder::accept(&p384(2), &join(&f), &default()).unwrap_err(),
        HandshakeError::Malformed
    );
    let mut f = fields(&hello);
    f[3] = vec![0x7f];
    assert_eq!(
        Responder::accept(&p384(2), &join(&f), &default()).unwrap_err(),
        HandshakeError::Malformed
    );
}

#[test]
fn wrong_sized_fields_are_rejected() {
    let (initiator, _) = Initiator::start(&p384(1), &default()).unwrap();
    let reply = join(&[
        PROTOCOL_LABEL.to_vec(),
        vec![0u8; 16], // not a valid ciphertext
        vec![1],
        vec![0u8; 49],
        vec![0u8; 96],
    ]);
    assert_eq!(
        initiator.finish(&reply, None).unwrap_err(),
        HandshakeError::Malformed
    );
}

// ───────────────────────── The session ─────────────────────────

#[test]
fn a_message_survives_a_round_trip_in_both_directions() {
    let (mut client, mut server) = establish();
    assert_round_trip(&mut client, &mut server);
}

#[test]
fn ciphertext_does_not_contain_the_plaintext() {
    let (mut client, _server) = establish();
    let secret = b"spine://cap:medical.diagnosis/";
    let sealed = client.seal(secret).unwrap();
    assert!(
        !sealed.windows(secret.len()).any(|w| w == secret),
        "the query an agent makes must not be readable on the wire"
    );
}

#[test]
fn many_frames_stream_in_order() {
    let (mut client, mut server) = establish();
    for i in 0..100u32 {
        let msg = format!("frame {i}");
        let sealed = client.seal(msg.as_bytes()).unwrap();
        assert_eq!(server.open(&sealed).unwrap(), msg.as_bytes());
    }
    assert_eq!(client.counters().0, 100);
    assert_eq!(server.counters().1, 100);
}

#[test]
fn every_frame_uses_a_distinct_nonce() {
    let (mut client, _server) = establish();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..1000 {
        let sealed = client.seal(b"identical plaintext").unwrap();
        assert!(seen.insert(sealed[..8].to_vec()), "nonce reused");
    }
}

#[test]
fn identical_plaintexts_produce_different_ciphertexts() {
    let (mut client, _server) = establish();
    let a = client.seal(b"same").unwrap();
    let b = client.seal(b"same").unwrap();
    assert_ne!(a[8..], b[8..]);
}

#[test]
fn a_tampered_frame_is_rejected() {
    let (mut client, mut server) = establish();
    let mut sealed = client.seal(b"authentic payload").unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 0x01;
    assert_eq!(server.open(&sealed), Err(HandshakeError::BadFrame));
}

#[test]
fn a_replayed_frame_is_rejected() {
    let (mut client, mut server) = establish();
    let sealed = client.seal(b"transfer once").unwrap();
    assert!(server.open(&sealed).is_ok());
    assert_eq!(server.open(&sealed), Err(HandshakeError::BadFrame));
}

#[test]
fn frames_delivered_out_of_order_are_rejected() {
    let (mut client, mut server) = establish();
    let first = client.seal(b"one").unwrap();
    let second = client.seal(b"two").unwrap();
    assert_eq!(server.open(&second), Err(HandshakeError::BadFrame));
    assert!(server.open(&first).is_ok());
    assert!(server.open(&second).is_ok());
}

#[test]
fn a_truncated_frame_is_rejected_rather_than_panicking() {
    let (mut client, mut server) = establish();
    let sealed = client.seal(b"payload").unwrap();
    for cut in 0..sealed.len().min(24) {
        assert!(server.open(&sealed[..cut]).is_err());
    }
}

#[test]
fn the_two_directions_use_different_keys() {
    let (mut client, mut server) = establish();
    let from_client = client.seal(b"probe").unwrap();
    assert!(client.open(&from_client).is_err());
    assert!(server.open(&from_client).is_ok());
}

#[test]
fn separate_connections_derive_independent_keys() {
    let (mut s1, mut server1) = establish();
    let (mut s2, mut server2) = establish();
    let from_one = s1.seal(b"session one traffic").unwrap();
    assert!(server2.open(&from_one).is_err());
    let from_two = s2.seal(b"session two traffic").unwrap();
    assert!(server1.open(&from_two).is_err());
    assert_eq!(server1.open(&from_one).unwrap(), b"session one traffic");
    assert_eq!(server2.open(&from_two).unwrap(), b"session two traffic");
}

#[test]
fn an_empty_payload_round_trips() {
    let (mut client, mut server) = establish();
    let sealed = client.seal(b"").unwrap();
    assert_eq!(server.open(&sealed).unwrap(), b"");
}

#[test]
fn an_exhausted_counter_is_an_error_not_a_panic() {
    let (mut client, mut server) = establish();
    client.tx_counter = u64::MAX;
    assert_eq!(
        client.seal(b"too late"),
        Err(HandshakeError::CounterExhausted)
    );
    assert_eq!(client.counters().0, u64::MAX);
    let mut frame = vec![0u8; 8 + 16];
    frame[..8].copy_from_slice(&u64::MAX.to_be_bytes());
    server.rx_counter = u64::MAX;
    assert_eq!(server.open(&frame), Err(HandshakeError::CounterExhausted));
}

#[test]
fn a_large_payload_round_trips() {
    let (mut client, mut server) = establish();
    let big = vec![0xAB; 1 << 20];
    let sealed = client.seal(&big).unwrap();
    assert_eq!(server.open(&sealed).unwrap(), big);
}

/// Every connection must draw a fresh ephemeral key pair. Ephemeral keys were
/// once generated from `StdRng::seed_from_u64(seed)` with a counter for a
/// seed, so the Nth connection after start-up always reused the same pair.
#[test]
fn every_handshake_generates_a_fresh_ephemeral_key() {
    let (_, first) = Initiator::start(&p384(1), &default()).unwrap();
    let (_, second) = Initiator::start(&p384(1), &default()).unwrap();
    assert_ne!(fields(&first)[2], fields(&second)[2]);
}

#[test]
fn a_responder_draws_fresh_randomness_for_every_connection() {
    let (_, hello) = Initiator::start(&p384(1), &default()).unwrap();
    let first = Responder::accept(&p384(2), &hello, &default()).unwrap();
    let second = Responder::accept(&p384(2), &hello, &default()).unwrap();
    assert_ne!(fields(&first.reply)[1], fields(&second.reply)[1]);
}
