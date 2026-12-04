//! SPINE's rustls profiles, over IronCrypto's `ic-rustls` provider, and the
//! diagnostics that say when a connection did not reach CNSA 2.0.
//!
//! Two profiles (owner decisions D5, "CNSA first, PQ fallback", and D5a,
//! "Allow, flagged"), and a role, because D5a lets a SPINE *client* reach a
//! server that offers no post-quantum hybrid while SPINE's own *servers* stay
//! post-quantum only:
//!
//! | | [`Profile::CnsaFirst`], [`Role::Server`] (default) | [`Profile::CnsaFirst`], [`Role::Client`] (default) | [`Profile::Cnsa2`], both roles (exclusive) |
//! |---|---|---|---|
//! | protocol | TLS 1.3 | TLS 1.3, then TLS 1.2 as a last resort | TLS 1.3 |
//! | key exchange, in offer order | SecP384r1MLKEM1024 (0x11ED), X25519MLKEM768 (0x11EC) | SecP384r1MLKEM1024, X25519MLKEM768, SecP256r1MLKEM768, then classical secp384r1, X25519, secp256r1 | SecP384r1MLKEM1024 |
//! | TLS 1.3 suites, in order | TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256 | the same | TLS_AES_256_GCM_SHA384 |
//! | TLS 1.2 suites, in order | none | ECDHE_ECDSA and ECDHE_RSA with AES-256-GCM, then with ChaCha20-Poly1305 | none |
//! | peer signatures verified | every ic-rustls algorithm (web PKI interop), reported by [`assess`] | the same | ECDSA P-384 with SHA-384 only |
//!
//! No profile offers ML-KEM alone, AES-128, CBC or RSA key transport. A
//! server never offers a classical-only group. A client connection that ends
//! on a classical group (only when the server offered no hybrid) is reported
//! by [`assess`] as **not quantum-safe**, with what was negotiated, why, and
//! the recommendation. The groups and suites are IronCrypto's (RFC 10024
//! hybrids, IronCrypto ECDH and AEADs); only the selection and order are
//! SPINE's.
//!
//! D5a allows AES-128 over TLS 1.2 "unless nothing else" is on offer. A
//! client cannot express "only if nothing else" in one ClientHello (servers
//! commonly choose by their own preference), so AES-128 is not offered at all:
//! a server that has nothing but AES-128 fails rather than silently winning
//! the weaker suite.
//!
//! The order is what SPINE *offers* as a client. As a server, rustls 0.23
//! takes the client's order, so a browser that offers X25519MLKEM768 first is
//! answered with X25519MLKEM768: that is the PQ fallback, and [`assess`] says
//! so.
//!
//! TODO(ironcrypto cnsa-default): IronCrypto's `cnsa-default` branch (not in
//! 0.5.0) builds this default into ic-rustls itself. When it is released,
//! replace [`provider`]'s composition with that provider and keep the tests in
//! `tests/tls_profile.rs`, which pin the result rather than the code. 0.5.0
//! already exposes everything the composition needs except a public
//! P-384-only verification set, which [`Profile::Cnsa2`] derives by filtering
//! `ic_rustls::SUPPORTED_SIG_ALGS`, and public classical groups, which
//! [`kx_groups`] takes from `ic_rustls::default_kx_groups` by name.

use std::sync::{Arc, OnceLock};

use ic_mlkem::{MlKem1024, MlKem768};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms};
use rustls::pki_types::alg_id;
use rustls::{CipherSuite, NamedGroup, ProtocolVersion, SignatureScheme, SupportedCipherSuite};

use crate::CnsaNotice;

/// `NamedGroup` code of SecP384r1MLKEM1024 (RFC 10024).
pub const SECP384R1_MLKEM1024: u16 = 0x11ED;
/// `NamedGroup` code of X25519MLKEM768 (RFC 10024).
pub const X25519_MLKEM768: u16 = 0x11EC;
/// `NamedGroup` code of SecP256r1MLKEM768 (RFC 10024).
pub const SECP256R1_MLKEM768: u16 = 0x11EB;

/// The protocol versions of every server, and of a [`Profile::Cnsa2`]
/// client: TLS 1.3 only.
pub static PROTOCOL_VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

/// The protocol versions of a [`Profile::CnsaFirst`] client: TLS 1.3, with
/// TLS 1.2 as the last resort (D5a). TLS 1.3's downgrade sentinel (RFC 8446
/// 4.1.3) keeps an attacker from forcing 1.2 against a 1.3 server.
pub static CLIENT_PROTOCOL_VERSIONS: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

/// Which profile to build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Profile {
    /// CNSA 2.0 first, other post-quantum hybrids as fallback; clients may
    /// fall back further to classical key exchange, flagged (D5a). The
    /// default.
    #[default]
    CnsaFirst,
    /// CNSA 2.0 only (CSA action 5's "exclusively"): SecP384r1MLKEM1024,
    /// AES-256-GCM, TLS 1.3, ECDSA P-384 peers, for both roles.
    Cnsa2,
}

impl Profile {
    /// Parse a configuration name: `default`/`cnsa-first`, or `cnsa2`
    /// (`cnsa-2` and `cnsa` are accepted spellings of the same profile).
    pub fn parse(name: &str) -> Option<Profile> {
        match name.trim().to_ascii_lowercase().as_str() {
            "" | "default" | "cnsa-first" | "cnsa_first" => Some(Profile::CnsaFirst),
            "cnsa2" | "cnsa-2" | "cnsa" => Some(Profile::Cnsa2),
            _ => None,
        }
    }

    /// The canonical configuration name.
    pub fn name(self) -> &'static str {
        match self {
            Profile::CnsaFirst => "default",
            Profile::Cnsa2 => "cnsa2",
        }
    }
}

/// Which end of the connection a configuration is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    /// A SPINE client (agent, CLI, outbound connector).
    Client,
    /// A SPINE server (daemon, gateway).
    Server,
}

/// The classical group of `ic_rustls::default_kx_groups` named `name`.
fn classical(name: NamedGroup) -> &'static dyn SupportedKxGroup {
    ic_rustls::default_kx_groups()
        .iter()
        .copied()
        .find(|g| g.name() == name)
        // ic-rustls 0.5.0 builds all three outside `ic_approved_only`, the
        // only configuration this crate supports (it uses X25519MLKEM768).
        .expect("ic-rustls provides secp384r1, X25519 and secp256r1")
}

/// The key exchange groups of `profile` in `role`, in offer order.
pub fn kx_groups(profile: Profile, role: Role) -> Vec<&'static dyn SupportedKxGroup> {
    match (profile, role) {
        (Profile::CnsaFirst, Role::Server) => vec![
            ic_rustls::secp384r1_mlkem1024::<MlKem1024>(),
            ic_rustls::x25519_mlkem768::<MlKem768>(),
        ],
        (Profile::CnsaFirst, Role::Client) => vec![
            ic_rustls::secp384r1_mlkem1024::<MlKem1024>(),
            ic_rustls::x25519_mlkem768::<MlKem768>(),
            ic_rustls::secp256r1_mlkem768::<MlKem768>(),
            // D5a: classical-only, only when the server offers no hybrid, and
            // reported as not quantum-safe. P-384 first.
            classical(NamedGroup::secp384r1),
            classical(NamedGroup::X25519),
            classical(NamedGroup::secp256r1),
        ],
        (Profile::Cnsa2, _) => vec![ic_rustls::secp384r1_mlkem1024::<MlKem1024>()],
    }
}

/// The cipher suites of `profile` in `role`, in preference order.
pub fn cipher_suites(profile: Profile, role: Role) -> Vec<SupportedCipherSuite> {
    use ic_rustls::suites as s;
    match (profile, role) {
        (Profile::CnsaFirst, Role::Server) => vec![
            s::TLS13_AES_256_GCM_SHA384,
            s::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        (Profile::CnsaFirst, Role::Client) => vec![
            s::TLS13_AES_256_GCM_SHA384,
            s::TLS13_CHACHA20_POLY1305_SHA256,
            // TLS 1.2, last resort: ECDHE with an AEAD only.
            s::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            s::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            s::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            s::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ],
        (Profile::Cnsa2, _) => vec![s::TLS13_AES_256_GCM_SHA384],
    }
}

/// The protocol versions of `profile` in `role`.
pub fn protocol_versions(
    profile: Profile,
    role: Role,
) -> &'static [&'static rustls::SupportedProtocolVersion] {
    match (profile, role) {
        (Profile::CnsaFirst, Role::Client) => CLIENT_PROTOCOL_VERSIONS,
        _ => PROTOCOL_VERSIONS,
    }
}

/// The peer signature algorithms `profile` verifies.
pub fn signature_verification_algorithms(profile: Profile) -> WebPkiSupportedAlgorithms {
    match profile {
        Profile::CnsaFirst => ic_rustls::SUPPORTED_SIG_ALGS,
        Profile::Cnsa2 => p384_only(),
    }
}

fn p384_only() -> WebPkiSupportedAlgorithms {
    static P384: OnceLock<WebPkiSupportedAlgorithms> = OnceLock::new();
    *P384.get_or_init(|| {
        let all: Vec<_> = ic_rustls::SUPPORTED_SIG_ALGS
            .all
            .iter()
            .copied()
            .filter(|a| {
                a.public_key_alg_id() == alg_id::ECDSA_P384
                    && a.signature_alg_id() == alg_id::ECDSA_SHA384
            })
            .collect();
        let mapping: Vec<_> = ic_rustls::SUPPORTED_SIG_ALGS
            .mapping
            .iter()
            .copied()
            .filter(|(scheme, _)| *scheme == SignatureScheme::ECDSA_NISTP384_SHA384)
            .collect();
        // Built once per process and kept for its life: rustls wants
        // `'static` slices.
        WebPkiSupportedAlgorithms {
            all: Box::leak(all.into_boxed_slice()),
            mapping: Box::leak(mapping.into_boxed_slice()),
        }
    })
}

/// The `CryptoProvider` for `profile` in `role`: IronCrypto's algorithms,
/// SPINE's selection.
pub fn provider(profile: Profile, role: Role) -> CryptoProvider {
    let mut p = ic_rustls::provider();
    p.cipher_suites = cipher_suites(profile, role);
    p.kx_groups = kx_groups(profile, role);
    p.signature_verification_algorithms = signature_verification_algorithms(profile);
    p
}

/// [`provider`], ready for a rustls builder.
pub fn arc_provider(profile: Profile, role: Role) -> Arc<CryptoProvider> {
    Arc::new(provider(profile, role))
}

/// A server configuration builder for `profile`: TLS 1.3, post-quantum key
/// exchange only.
pub fn server_config_builder(
    profile: Profile,
) -> Result<rustls::ConfigBuilder<rustls::ServerConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ServerConfig::builder_with_provider(arc_provider(profile, Role::Server))
        .with_protocol_versions(protocol_versions(profile, Role::Server))
}

/// A client configuration builder for `profile`. In the default profile it
/// can reach a classical-only server (D5a); check [`assess_connection`].
pub fn client_config_builder(
    profile: Profile,
) -> Result<rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>, rustls::Error> {
    rustls::ClientConfig::builder_with_provider(arc_provider(profile, Role::Client))
        .with_protocol_versions(protocol_versions(profile, Role::Client))
}

/// The algorithm of a peer's certified key, as far as diagnostics need it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerKey {
    /// ECDSA P-384: what CNSA 1.0 names and SPINE's default generates.
    EcdsaP384,
    /// Any other algorithm, named by its ic-pkix identifier.
    Classical(&'static str),
    /// The certificate could not be read.
    Unreadable,
}

/// What a finished handshake negotiated, judged against the CNSA choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsReport {
    /// `"TLSv1.3"` and so on, or `"unknown"`.
    pub protocol: String,
    /// The key exchange group's name, e.g. `"SecP384r1MLKEM1024"`.
    pub key_exchange: String,
    /// The cipher suite's name.
    pub cipher_suite: String,
    /// The peer's certified key, when it presented one.
    pub peer_key: Option<PeerKey>,
    /// True when key establishment and cipher are the CNSA 2.0 choice
    /// (SecP384r1MLKEM1024 with AES-256-GCM).
    pub cnsa2: bool,
    /// False when key establishment was classical-only: the connection is
    /// **not quantum-safe** (D5a). True for every RFC 10024 hybrid.
    pub quantum_safe: bool,
    /// One notice per thing that fell short, each with its reason and the
    /// recommendation. Empty when `cnsa2` holds and the peer key is P-384.
    pub notices: Vec<CnsaNotice>,
}

impl TlsReport {
    /// One line per notice, for a log.
    pub fn summary(&self) -> String {
        if self.notices.is_empty() {
            return format!(
                "{} {} {}: CNSA 2.0 key establishment and cipher",
                self.protocol, self.key_exchange, self.cipher_suite
            );
        }
        let notices = self
            .notices
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(" | ");
        if self.quantum_safe {
            notices
        } else {
            format!("not quantum-safe: {notices}")
        }
    }
}

fn group_name(code: u16) -> String {
    match code {
        SECP384R1_MLKEM1024 => "SecP384r1MLKEM1024".to_string(),
        X25519_MLKEM768 => "X25519MLKEM768".to_string(),
        SECP256R1_MLKEM768 => "SecP256r1MLKEM768".to_string(),
        0x001D => "X25519".to_string(),
        0x0017 => "secp256r1".to_string(),
        0x0018 => "secp384r1".to_string(),
        other => format!("group 0x{other:04x}"),
    }
}

/// Classify a peer's end-entity certificate (DER) by its key algorithm.
pub fn peer_key_of(leaf_der: &[u8]) -> PeerKey {
    let Ok(cert) = ironpki::x509::Certificate::parse(leaf_der) else {
        return PeerKey::Unreadable;
    };
    match ic_pkix::public_key::PublicKeyInfo::from_der(cert.spki_der()) {
        Ok(info) => match info.algorithm() {
            ic_pkix::oid::KeyAlgorithm::EcP384 => PeerKey::EcdsaP384,
            other => PeerKey::Classical(other.id()),
        },
        Err(_) => PeerKey::Unreadable,
    }
}

/// Judge negotiated parameters. `peer_leaf` is the peer's end-entity
/// certificate when it sent one. Pure, so it is testable without a socket;
/// [`assess_connection`] feeds it from a live connection.
pub fn assess(
    protocol: Option<ProtocolVersion>,
    group: Option<NamedGroup>,
    suite: Option<CipherSuite>,
    peer_leaf: Option<&[u8]>,
) -> TlsReport {
    let code = group.map(u16::from);
    let key_exchange = code.map(group_name).unwrap_or_else(|| "none".to_string());
    let cipher_suite = suite
        .map(|s| format!("{s:?}"))
        .unwrap_or_else(|| "none".to_string());
    let protocol = protocol
        .map(|p| format!("{p:?}"))
        .unwrap_or_else(|| "unknown".to_string());
    let peer_key = peer_leaf.map(peer_key_of);

    let mut notices = Vec::new();
    let kx_ok = code == Some(SECP384R1_MLKEM1024);
    let hybrid = matches!(
        code,
        Some(SECP384R1_MLKEM1024) | Some(X25519_MLKEM768) | Some(SECP256R1_MLKEM768)
    );
    let quantum_safe = hybrid;
    if !kx_ok {
        let (used, reason) = if hybrid {
            (
                format!("key exchange {key_exchange}"),
                "the peer did not offer or accept SecP384r1MLKEM1024, so the post-quantum \
                 hybrid fallback was used"
                    .to_string(),
            )
        } else {
            (
                format!("key exchange {key_exchange} over {protocol}: not quantum-safe"),
                "the peer offered no post-quantum hybrid group, so the client fell back to \
                 classical-only key exchange; traffic recorded now could be decrypted by a \
                 future quantum computer"
                    .to_string(),
            )
        };
        notices.push(CnsaNotice {
            used,
            reason,
            recommendation:
                "The peer can enable SecP384r1MLKEM1024 (RFC 10024), as IronSocketLayer, \
                             rustls with IronCrypto's ic-rustls, and OpenSSL 3.5+ do."
                    .to_string(),
        });
    }
    let suite_ok = suite == Some(CipherSuite::TLS13_AES_256_GCM_SHA384);
    if !suite_ok {
        notices.push(CnsaNotice {
            used: format!("cipher suite {cipher_suite}"),
            reason: "the peer preferred another suite to TLS_AES_256_GCM_SHA384".to_string(),
            recommendation: "The peer can prefer TLS_AES_256_GCM_SHA384 over TLS 1.3.".to_string(),
        });
    }
    if let Some(key) = peer_key {
        if key != PeerKey::EcdsaP384 {
            let used = match key {
                PeerKey::Classical(id) => format!("peer certificate key {id}"),
                _ => "peer certificate key unreadable".to_string(),
            };
            notices.push(CnsaNotice {
                used,
                reason: "the peer's certificate is not ECDSA P-384; it was accepted for web PKI \
                         interoperability (classical signatures are open to forgery by a future \
                         quantum computer, not to harvest-now-decrypt-later)"
                    .to_string(),
                recommendation: "The peer can present an ECDSA P-384 certificate, which IronPKI \
                                 issues; profile `cnsa2` refuses any other."
                    .to_string(),
            });
        }
    }
    TlsReport {
        protocol,
        key_exchange,
        cipher_suite,
        peer_key,
        cnsa2: kx_ok && suite_ok,
        quantum_safe,
        notices,
    }
}

/// [`assess`] a connection after its handshake.
pub fn assess_connection(conn: &rustls::CommonState) -> TlsReport {
    assess(
        conn.protocol_version(),
        conn.negotiated_key_exchange_group().map(|g| g.name()),
        conn.negotiated_cipher_suite().map(|s| s.suite()),
        conn.peer_certificates()
            .and_then(|c| c.first())
            .map(|c| c.as_ref()),
    )
}
