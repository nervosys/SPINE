//! The TLS profiles, pinned by result rather than by code (owner decisions
//! D5, D5a; `spine_iron::tls`), and live in-memory handshakes in both
//! directions:
//!
//! * a SPINE client reaches a SPINE server with SecP384r1MLKEM1024 and
//!   AES-256-GCM, with nothing to report;
//! * a SPINE client reaches a classical-only server (TLS 1.3, and TLS 1.2 as
//!   the last resort), and the report says "not quantum-safe";
//! * a SPINE server refuses a classical-only client, and answers a
//!   browser-shaped client (X25519MLKEM768 first) with the PQ fallback;
//! * `cnsa2` refuses everything but the CNSA choice, in both roles.
//!
//! Every handshake here is IronCrypto on both ends: the "classical" and
//! "browser" peers are ic-rustls providers cut down to what such a peer
//! offers, so no other TLS library is involved.

use std::sync::Arc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore,
    ServerConfig, ServerConnection, SupportedCipherSuite,
};
use spine_iron::pki::{DevCa, Purpose, Request};
use spine_iron::tls::{self, Profile, Role};

const SERVER: &str = "spine.test";

fn group_codes(groups: &[&'static dyn SupportedKxGroup]) -> Vec<u16> {
    groups.iter().map(|g| u16::from(g.name())).collect()
}

fn suite_ids(suites: &[SupportedCipherSuite]) -> Vec<CipherSuite> {
    suites.iter().map(|s| s.suite()).collect()
}

fn is_classical(code: u16) -> bool {
    matches!(code, 0x0017..=0x0019 | 0x001D | 0x001E)
}

// ── The lists ──────────────────────────────────────────────────────────────

#[test]
fn default_server_offers_cnsa_then_pq_hybrid_and_nothing_classical() {
    let groups = group_codes(&tls::kx_groups(Profile::CnsaFirst, Role::Server));
    assert_eq!(groups, vec![0x11ED, 0x11EC]);
    assert!(!groups.iter().any(|&g| is_classical(g)));
    assert_eq!(
        suite_ids(&tls::cipher_suites(Profile::CnsaFirst, Role::Server)),
        vec![
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ]
    );
    let versions: Vec<_> = tls::protocol_versions(Profile::CnsaFirst, Role::Server)
        .iter()
        .map(|v| v.version)
        .collect();
    assert_eq!(versions, vec![ProtocolVersion::TLSv1_3]);
}

#[test]
fn default_client_prefers_hybrids_then_p384_x25519_p256() {
    let groups = group_codes(&tls::kx_groups(Profile::CnsaFirst, Role::Client));
    assert_eq!(
        groups,
        vec![0x11ED, 0x11EC, 0x11EB, 0x0018, 0x001D, 0x0017],
        "SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768, then secp384r1, X25519, secp256r1"
    );
    // Every hybrid precedes every classical group.
    let first_classical = groups.iter().position(|&g| is_classical(g)).unwrap();
    assert!(groups[..first_classical].iter().all(|&g| !is_classical(g)));
    assert!(groups[first_classical..].iter().all(|&g| is_classical(g)));
}

#[test]
fn default_client_prefers_tls13_and_keeps_tls12_to_ecdhe_aead() {
    let versions: Vec<_> = tls::protocol_versions(Profile::CnsaFirst, Role::Client)
        .iter()
        .map(|v| v.version)
        .collect();
    assert_eq!(
        versions,
        vec![ProtocolVersion::TLSv1_3, ProtocolVersion::TLSv1_2]
    );
    assert_eq!(
        suite_ids(&tls::cipher_suites(Profile::CnsaFirst, Role::Client)),
        vec![
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ]
    );
}

#[test]
fn no_profile_or_role_offers_aes_128() {
    for profile in [Profile::CnsaFirst, Profile::Cnsa2] {
        for role in [Role::Client, Role::Server] {
            for suite in tls::cipher_suites(profile, role) {
                let name = format!("{:?}", suite.suite());
                assert!(
                    !name.contains("AES_128"),
                    "{profile:?} {role:?} offers {name}"
                );
                assert!(!name.contains("CBC"), "{profile:?} {role:?} offers {name}");
                // Every TLS 1.2 suite is ECDHE (no RSA key transport).
                if let SupportedCipherSuite::Tls12(_) = suite {
                    assert!(name.starts_with("TLS_ECDHE_"), "{name}");
                }
            }
        }
    }
}

#[test]
fn cnsa2_is_exclusive_in_both_roles() {
    for role in [Role::Client, Role::Server] {
        assert_eq!(
            group_codes(&tls::kx_groups(Profile::Cnsa2, role)),
            vec![0x11ED]
        );
        assert_eq!(
            suite_ids(&tls::cipher_suites(Profile::Cnsa2, role)),
            vec![CipherSuite::TLS13_AES_256_GCM_SHA384]
        );
        assert_eq!(tls::protocol_versions(Profile::Cnsa2, role).len(), 1);
    }
    let sigs = tls::signature_verification_algorithms(Profile::Cnsa2);
    assert!(!sigs.mapping.is_empty());
    assert!(sigs
        .mapping
        .iter()
        .all(|(s, _)| *s == rustls::SignatureScheme::ECDSA_NISTP384_SHA384));
}

#[test]
fn profile_names_parse() {
    assert_eq!(Profile::parse("default"), Some(Profile::CnsaFirst));
    assert_eq!(Profile::parse(""), Some(Profile::CnsaFirst));
    assert_eq!(Profile::parse("CNSA2"), Some(Profile::Cnsa2));
    assert_eq!(Profile::parse("classical"), None);
}

// ── Live handshakes ────────────────────────────────────────────────────────

struct Pki {
    roots: RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivatePkcs8KeyDer<'static>,
}

fn pki() -> Pki {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ca = DevCa::new("spine-iron test CA", now - 300, now + 86_400).unwrap();
    let leaf = ca
        .issue(&Request {
            cn: SERVER.to_string(),
            sans: vec![SERVER.to_string()],
            not_before: now - 300,
            not_after: now + 86_400,
            is_ca: false,
            usage: vec![Purpose::TlsServer],
        })
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(ca.ca.cert_der.clone()))
        .unwrap();
    Pki {
        roots,
        chain: vec![CertificateDer::from(leaf.cert_der.clone())],
        key: PrivatePkcs8KeyDer::from(leaf.key_der.clone()),
    }
}

/// An ic-rustls provider cut down to `groups` and `suites`: a peer that
/// offers only these.
fn peer_provider(groups: &[NamedGroup], suites: &[CipherSuite]) -> Arc<CryptoProvider> {
    let mut p = ic_rustls_provider();
    let mut kx: Vec<&'static dyn SupportedKxGroup> = Vec::new();
    for g in groups {
        let found = tls::kx_groups(Profile::CnsaFirst, Role::Client)
            .into_iter()
            .find(|k| k.name() == *g)
            .expect("group known to the client role");
        kx.push(found);
    }
    p.kx_groups = kx;
    p.cipher_suites = ic_rustls_suites()
        .into_iter()
        .filter(|s| suites.contains(&s.suite()))
        .collect();
    Arc::new(p)
}

fn ic_rustls_provider() -> CryptoProvider {
    // IronCrypto's full provider; the peers below are cut down from it.
    ic_rustls::provider()
}

fn ic_rustls_suites() -> Vec<SupportedCipherSuite> {
    // Includes AES-128 so an AES-128-only server can be built.
    let mut all = tls::cipher_suites(Profile::CnsaFirst, Role::Client);
    all.extend(aes128_suites());
    all
}

fn aes128_suites() -> Vec<SupportedCipherSuite> {
    // Not in any SPINE profile: from ic-rustls's full suite list.
    ic_rustls::default_cipher_suites()
        .iter()
        .copied()
        .filter(|s| format!("{:?}", s.suite()).contains("AES_128"))
        .collect()
}

fn server_config(
    pki: &Pki,
    provider: Arc<CryptoProvider>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(pki.chain.clone(), PrivateKeyDer::Pkcs8(pki.key.clone_key()))
            .unwrap(),
    )
}

fn client_config(
    pki: &Pki,
    provider: Arc<CryptoProvider>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(pki.roots.clone())
            .with_no_client_auth(),
    )
}

/// Run a handshake in memory; the client connection on success.
fn handshake(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
) -> Result<ClientConnection, rustls::Error> {
    let mut c = ClientConnection::new(client, ServerName::try_from(SERVER).unwrap()).unwrap();
    let mut s = ServerConnection::new(server).unwrap();
    for _ in 0..32 {
        let mut moved = false;
        while c.wants_write() {
            let mut buf = Vec::new();
            c.write_tls(&mut buf).unwrap();
            s.read_tls(&mut &buf[..]).unwrap();
            let processed = s.process_new_packets();
            moved = true;
            if let Err(e) = processed {
                // Let the client read the alert, then report the server's error.
                let mut alert = Vec::new();
                let _ = s.write_tls(&mut alert);
                let _ = c.read_tls(&mut &alert[..]);
                let _ = c.process_new_packets();
                return Err(e);
            }
        }
        while s.wants_write() {
            let mut buf = Vec::new();
            s.write_tls(&mut buf).unwrap();
            c.read_tls(&mut &buf[..]).unwrap();
            c.process_new_packets()?;
            moved = true;
        }
        if !c.is_handshaking() && !s.is_handshaking() {
            return Ok(c);
        }
        if !moved {
            break;
        }
    }
    Err(rustls::Error::General("handshake stalled".into()))
}

/// A handshake that failed on negotiation (no common group, suite or
/// version), not on anything else in the harness.
#[track_caller]
fn assert_refused(result: Result<ClientConnection, rustls::Error>, what: &str) {
    match result {
        Ok(_) => panic!("{what}: handshake succeeded"),
        Err(rustls::Error::PeerIncompatible(_))
        | Err(rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure)) => {}
        Err(other) => panic!("{what}: refused for another reason: {other:?}"),
    }
}

fn spine_client(pki: &Pki, profile: Profile) -> Arc<ClientConfig> {
    client_config(
        pki,
        tls::arc_provider(profile, Role::Client),
        tls::protocol_versions(profile, Role::Client),
    )
}

fn spine_server(pki: &Pki, profile: Profile) -> Arc<ServerConfig> {
    server_config(
        pki,
        tls::arc_provider(profile, Role::Server),
        tls::protocol_versions(profile, Role::Server),
    )
}

#[test]
fn spine_to_spine_reaches_cnsa2_with_nothing_to_report() {
    let pki = pki();
    for (client, server) in [
        (Profile::CnsaFirst, Profile::CnsaFirst),
        (Profile::Cnsa2, Profile::CnsaFirst),
        (Profile::CnsaFirst, Profile::Cnsa2),
        (Profile::Cnsa2, Profile::Cnsa2),
    ] {
        let conn = handshake(spine_client(&pki, client), spine_server(&pki, server))
            .unwrap_or_else(|e| panic!("{client:?} -> {server:?}: {e}"));
        let report = tls::assess_connection(&conn);
        assert_eq!(report.protocol, "TLSv1_3");
        assert_eq!(report.key_exchange, "SecP384r1MLKEM1024");
        assert_eq!(report.cipher_suite, "TLS13_AES_256_GCM_SHA384");
        assert_eq!(report.peer_key, Some(tls::PeerKey::EcdsaP384));
        assert!(report.cnsa2 && report.quantum_safe, "{report:?}");
        assert!(report.notices.is_empty(), "{report:?}");
    }
}

#[test]
fn default_client_reaches_classical_tls13_server_flagged_not_quantum_safe() {
    let pki = pki();
    for group in [
        NamedGroup::secp384r1,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
    ] {
        let server = server_config(
            &pki,
            peer_provider(&[group], &[CipherSuite::TLS13_AES_256_GCM_SHA384]),
            &[&rustls::version::TLS13],
        );
        let conn = handshake(spine_client(&pki, Profile::CnsaFirst), server)
            .unwrap_or_else(|e| panic!("{group:?}: {e}"));
        let report = tls::assess_connection(&conn);
        assert_eq!(conn.negotiated_key_exchange_group().unwrap().name(), group);
        assert!(!report.quantum_safe && !report.cnsa2, "{report:?}");
        assert!(
            report.summary().starts_with("not quantum-safe: "),
            "{}",
            report.summary()
        );
        let kx = &report.notices[0];
        assert!(kx.used.ends_with("not quantum-safe"), "{kx:?}");
        assert!(kx.reason.contains("no post-quantum hybrid"), "{kx:?}");
        assert!(kx.recommendation.contains("SecP384r1MLKEM1024"), "{kx:?}");
    }
}

#[test]
fn default_client_falls_back_to_tls12_ecdhe_aead_flagged() {
    let pki = pki();
    let server = server_config(
        &pki,
        peer_provider(
            &[NamedGroup::secp384r1],
            &[
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            ],
        ),
        &[&rustls::version::TLS12],
    );
    let conn = handshake(spine_client(&pki, Profile::CnsaFirst), server).unwrap();
    let report = tls::assess_connection(&conn);
    assert_eq!(report.protocol, "TLSv1_2");
    assert_eq!(
        report.cipher_suite,
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
    );
    assert!(!report.quantum_safe, "{report:?}");
    assert!(report.summary().starts_with("not quantum-safe: "));
}

#[test]
fn default_client_refuses_an_aes_128_only_server() {
    let pki = pki();
    let only_128: Vec<CipherSuite> = aes128_suites().iter().map(|s| s.suite()).collect();
    for versions in [
        &[&rustls::version::TLS13][..],
        &[&rustls::version::TLS12][..],
    ] {
        let server = server_config(
            &pki,
            peer_provider(&[NamedGroup::secp384r1], &only_128),
            versions,
        );
        assert_refused(
            handshake(spine_client(&pki, Profile::CnsaFirst), server),
            "AES-128-only server",
        );
    }
}

#[test]
fn cnsa2_client_refuses_classical_and_pq_fallback_servers() {
    let pki = pki();
    for group in [
        NamedGroup::secp384r1,
        NamedGroup::X25519,
        NamedGroup::from(0x11EC),
    ] {
        let server = server_config(
            &pki,
            peer_provider(&[group], &[CipherSuite::TLS13_AES_256_GCM_SHA384]),
            &[&rustls::version::TLS13],
        );
        assert_refused(
            handshake(spine_client(&pki, Profile::Cnsa2), server),
            &format!("cnsa2 client against {group:?}"),
        );
    }
}

#[test]
fn spine_server_refuses_classical_only_clients() {
    let pki = pki();
    for profile in [Profile::CnsaFirst, Profile::Cnsa2] {
        for versions in [
            &[&rustls::version::TLS13][..],
            &[&rustls::version::TLS13, &rustls::version::TLS12][..],
        ] {
            let client = client_config(
                &pki,
                peer_provider(
                    &[
                        NamedGroup::X25519,
                        NamedGroup::secp256r1,
                        NamedGroup::secp384r1,
                    ],
                    &[
                        CipherSuite::TLS13_AES_256_GCM_SHA384,
                        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                    ],
                ),
                versions,
            );
            assert_refused(
                handshake(client, spine_server(&pki, profile)),
                &format!("{profile:?} server, classical-only client"),
            );
        }
    }
}

#[test]
fn spine_server_answers_a_browser_shaped_client_with_the_pq_fallback() {
    // What current browsers offer: X25519MLKEM768 first, then X25519.
    let pki = pki();
    let client = client_config(
        &pki,
        peer_provider(
            &[NamedGroup::from(0x11EC), NamedGroup::X25519],
            &[
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ],
        ),
        &[&rustls::version::TLS13, &rustls::version::TLS12],
    );
    let conn = handshake(client, spine_server(&pki, Profile::CnsaFirst)).unwrap();
    let report = tls::assess_connection(&conn);
    assert_eq!(report.key_exchange, "X25519MLKEM768");
    assert!(report.quantum_safe && !report.cnsa2, "{report:?}");
    assert!(
        report.notices[0].reason.contains("hybrid fallback"),
        "{report:?}"
    );
    assert!(!report.summary().starts_with("not quantum-safe"));
}
