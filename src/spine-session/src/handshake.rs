//! An authenticated, forward-secret channel for the mesh.
//!
//! The mesh socket layer carries signed envelopes, so records could never be
//! forged over it — but it was plaintext, which leaks the thing agents most
//! need kept private: *what they are looking for*. A passive observer of
//! resolution traffic learns which names an agent resolves and which
//! capabilities it hunts for, and that is a direct read on the agent's task.
//! Confidentiality here is not defence-in-depth; it is the point.
//!
//! ## The construction (handshake version 2)
//!
//! A signed ephemeral KEM exchange — "sign your ephemeral key" — where every
//! primitive is IronCrypto's (through `spine_iron`) and the defaults follow
//! NSA's CNSA 2.0 recommendations:
//!
//! | | default | named fallback |
//! |---|---|---|
//! | KEM | MLKEM1024-P384 (ML-KEM-1024 + ECDH P-384, `ic_hpke::mlkem1024_p384`) | X-Wing (ML-KEM-768 + X25519, `ic_hpke::xwing`), only for a peer that cannot use P-384 |
//! | authentication | ECDSA P-384 with SHA-384, through the IronKeys `Signer` interface | Ed25519, for existing mesh keys, verified and reported |
//! | transcript hash, KDF | SHA-384, HKDF-SHA-384 | — |
//! | frames | AES-256-GCM | — |
//!
//! Both KEMs are hybrids, combiner included, from IronCrypto: the session
//! key stays secret while either the lattice half or the elliptic-curve half
//! does. SPINE writes no combiner of its own.
//!
//! ```text
//! Initiator                                            Responder
//!   ephemeral (seed, ek) ← KEM.generate()
//!   ── hello { "spine-mesh-hs-v2", suite, ek, alg_i, pk_i, sig_i } ──►
//!            sig_i over "spine-mesh-hs-v2/initiator" ‖ hello-before-sig_i
//!                                    (ct, ss) ← KEM.Encapsulate(ek)
//!   ◄── reply { "spine-mesh-hs-v2", ct, alg_r, pk_r, sig_r } ──
//!            sig_r over "spine-mesh-hs-v2/responder" ‖ SHA-384(hello)
//!                       ‖ reply-before-sig_r
//!   ss ← KEM.Decapsulate(seed, ct)
//!
//!   HKDF-SHA-384(salt = SHA-384(hello ‖ reply), ikm = ss)
//!     ├─ "spine-mesh-v2-i2r" → initiator→responder key (32 bytes)
//!     └─ "spine-mesh-v2-r2i" → responder→initiator key (32 bytes)
//! ```
//!
//! The suite and both signature algorithms are inside the signed bytes, so a
//! man in the middle cannot change the KEM the initiator chose or the key type
//! either side proved. There is no negotiation to downgrade: the initiator
//! picks the KEM ([`HandshakePolicy::suite`]) and the responder accepts it or
//! refuses. Under [`MeshProfile::Cnsa2`] both sides refuse anything but
//! MLKEM1024-P384 with ECDSA P-384.
//!
//! **Sizes.** With MLKEM1024-P384 and P-384 keys the hello is 1840 bytes and
//! the reply 1837; with X-Wing the hello is 1391 and the reply 1292. Ed25519
//! authentication makes each 49 bytes shorter.
//!
//! **Identity.** A node's 32-byte mesh identity — what [`Session::peer_identity`]
//! returns and what a dialer pins — is its Ed25519 key itself, or for a P-384
//! key SHA-256 over `"spine-mesh-p384-id-v1" 0x00 ‖ compressed key`
//! ([`identity_of`]). The domain prefix keeps a P-384 identity from equalling
//! any Ed25519 key.
//!
//! **Forward secrecy** comes from the KEM key pair being ephemeral per
//! connection: recovering a node's long-term signing key later reveals nothing
//! about past traffic, because that key only ever signed, never decrypted. The
//! ephemeral key and every encapsulation come from IronCrypto's OS-seeded DRBG
//! and from nothing else.
//!
//! **Session binding.** The responder's signature covers a hash of the
//! initiator's message, which contains a fresh ephemeral key, so a recorded
//! reply cannot be replayed into a different session.
//!
//! ## Version 1, for compatibility only
//!
//! Version 1 (`"spine-mesh-hs-v1"`) was ML-KEM-768 *alone*, Ed25519, SHA-256 and
//! HKDF-SHA-256. A lattice scheme with no classical half is not a default
//! anywhere in SPINE, so a node answers or starts a version 1 handshake only
//! when [`HandshakePolicy::accept_legacy_v1`] is set, never under
//! [`MeshProfile::Cnsa2`], and every such session says so in its
//! [`HandshakeReport`]. It is implemented on IronCrypto too (ML-KEM-768 from
//! `ic-mlkem`), and is wire-compatible with the RustCrypto implementation it
//! replaces: a test replays a handshake recorded from that implementation.
//!
//! ## What this is not
//!
//! A recorded hello *can* be replayed to a responder, which will complete a
//! handshake with it. This gains an attacker nothing: without the ephemeral
//! decapsulation key it cannot derive the session key.
//!
//! This construction uses standard primitives in a standard arrangement, but it
//! **has not had external cryptographic review**. It is appropriate for a mesh
//! whose payloads are independently signed; it is not a substitute for TLS in a
//! setting where the transport is the only thing standing between an adversary
//! and unauthenticated data. IronCrypto is not CMVP validated.
//!
//! That warning has already been earned once. Until Phase 42 the ephemeral
//! keypair came from `StdRng::seed_from_u64(n)`, where the listener passed a
//! counter starting at zero — so the Nth connection a node accepted after
//! start-up always used the same keypair. The arrangement was standard; the
//! randomness was not.

use std::sync::Arc;

use spine_iron::ed25519::{self, Signer as _};
use spine_iron::kem::{mlkem1024_p384, mlkem768, xwing};
use spine_iron::keys::Signer;
use spine_iron::sha2::{Digest, Sha256, Sha384};
use spine_iron::{aead, CnsaNotice, SignatureAlgorithm, Zeroizing};

/// Version 2's label. Changing it makes old and new implementations refuse to
/// talk rather than silently negotiate something neither intended.
pub const PROTOCOL_LABEL: &[u8] = b"spine-mesh-hs-v2";
/// Version 1's label, answered only with [`HandshakePolicy::accept_legacy_v1`].
pub const LEGACY_PROTOCOL_LABEL: &[u8] = b"spine-mesh-hs-v1";

const V2_INITIATOR: &[u8] = b"spine-mesh-hs-v2/initiator";
const V2_RESPONDER: &[u8] = b"spine-mesh-hs-v2/responder";
const V2_I2R: &[u8] = b"spine-mesh-v2-i2r";
const V2_R2I: &[u8] = b"spine-mesh-v2-r2i";

const V1_INITIATOR: &[u8] = b"spine-mesh-hs-v1/initiator";
const V1_RESPONDER: &[u8] = b"spine-mesh-hs-v1/responder";
const V1_I2R: &[u8] = b"spine-mesh-i2r";
const V1_R2I: &[u8] = b"spine-mesh-r2i";

const P384_IDENTITY_DOMAIN: &[u8] = b"spine-mesh-p384-id-v1\0";

const ED25519_PUB: usize = 32;
const ED25519_SIG: usize = 64;
const P384_PUB: usize = 49;
const P384_SIG: usize = 96;

/// Largest handshake message accepted, bounding an allocation before it is made.
pub const MAX_HANDSHAKE_BYTES: usize = 4096;

/// What can go wrong establishing or using a secure channel.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HandshakeError {
    #[error("malformed handshake message")]
    Malformed,

    #[error("unsupported or mismatched protocol label")]
    WrongProtocol,

    #[error("peer signature did not verify")]
    BadSignature,

    #[error("peer identity {got} is not the expected {expected}")]
    WrongPeer { expected: String, got: String },

    #[error("key encapsulation failed")]
    KemFailure,

    /// The handshake policy does not allow what was offered or asked for: a
    /// fallback or Ed25519 under `cnsa2`, or version 1 without compatibility.
    #[error("refused by the handshake policy: {0}")]
    Refused(String),

    /// A signing key could not be used, or IronCrypto refused an operation
    /// (its module error state).
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("frame failed authentication — corrupted, replayed, or tampered with")]
    BadFrame,

    #[error("session frame counter exhausted — the channel must be re-established")]
    CounterExhausted,
}

fn hex16(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

// ───────────────────────────────── Policy ─────────────────────────────────

/// The KEM of a version 2 handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Suite {
    /// MLKEM1024-P384: the CNSA 2.0 choice, and the default.
    MlKem1024P384,
    /// X-Wing (ML-KEM-768 + X25519): the post-quantum hybrid fallback, for a
    /// peer that cannot use P-384.
    XWing,
}

impl Suite {
    fn code(self) -> u8 {
        match self {
            Suite::MlKem1024P384 => 0x01,
            Suite::XWing => 0x02,
        }
    }

    fn from_code(code: u8) -> Result<Self, HandshakeError> {
        match code {
            0x01 => Ok(Suite::MlKem1024P384),
            0x02 => Ok(Suite::XWing),
            _ => Err(HandshakeError::Malformed),
        }
    }

    /// The KEM's name, as reports print it.
    pub fn name(self) -> &'static str {
        match self {
            Suite::MlKem1024P384 => "MLKEM1024-P384",
            Suite::XWing => "X-Wing (ML-KEM-768 + X25519)",
        }
    }

    fn ek_len(self) -> usize {
        match self {
            Suite::MlKem1024P384 => mlkem1024_p384::ENCAPS_KEY_LEN,
            Suite::XWing => xwing::ENCAPS_KEY_LEN,
        }
    }

    fn ct_len(self) -> usize {
        match self {
            Suite::MlKem1024P384 => mlkem1024_p384::CIPHERTEXT_LEN,
            Suite::XWing => xwing::CIPHERTEXT_LEN,
        }
    }

    fn generate(self) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), HandshakeError> {
        match self {
            Suite::MlKem1024P384 => mlkem1024_p384::generate(),
            Suite::XWing => xwing::generate(),
        }
        .map_err(|_| HandshakeError::KemFailure)
    }

    fn encapsulate(self, ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), HandshakeError> {
        match self {
            Suite::MlKem1024P384 => mlkem1024_p384::encapsulate(ek),
            Suite::XWing => xwing::encapsulate(ek),
        }
        .map_err(|_| HandshakeError::KemFailure)
    }

    fn decapsulate(
        self,
        seed: &[u8; 32],
        ct: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, HandshakeError> {
        match self {
            Suite::MlKem1024P384 => mlkem1024_p384::decapsulate(seed, ct),
            Suite::XWing => xwing::decapsulate(seed, ct),
        }
        .map_err(|_| HandshakeError::KemFailure)
    }
}

/// Which profile a node holds its mesh handshakes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum MeshProfile {
    /// CNSA 2.0 first: MLKEM1024-P384 by default, X-Wing and Ed25519 accepted
    /// from peers that need them, each reported.
    #[default]
    CnsaFirst,
    /// CNSA 2.0 only: MLKEM1024-P384 with ECDSA P-384 on both sides, version 2
    /// only. Everything else is refused.
    Cnsa2,
}

/// How a node conducts its mesh handshakes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakePolicy {
    /// The profile.
    pub profile: MeshProfile,
    /// The KEM this node offers when it dials.
    pub suite: Suite,
    /// Answer (and allow starting) a version 1 handshake: ML-KEM-768 alone,
    /// Ed25519, for peers that have not upgraded. Off by default, refused
    /// under [`MeshProfile::Cnsa2`] even when set, and reported every time.
    pub accept_legacy_v1: bool,
}

impl Default for HandshakePolicy {
    fn default() -> Self {
        Self {
            profile: MeshProfile::CnsaFirst,
            suite: Suite::MlKem1024P384,
            accept_legacy_v1: false,
        }
    }
}

impl HandshakePolicy {
    /// The exclusive CNSA 2.0 profile.
    pub fn cnsa2() -> Self {
        Self {
            profile: MeshProfile::Cnsa2,
            ..Self::default()
        }
    }

    /// The default profile with version 1 compatibility switched on.
    pub fn with_legacy_v1() -> Self {
        Self {
            accept_legacy_v1: true,
            ..Self::default()
        }
    }

    fn legacy_allowed(&self) -> Result<(), HandshakeError> {
        if self.profile == MeshProfile::Cnsa2 {
            return Err(HandshakeError::Refused(
                "handshake v1 (ML-KEM-768 alone) is refused under cnsa2".into(),
            ));
        }
        if !self.accept_legacy_v1 {
            return Err(HandshakeError::Refused(
                "handshake v1 (ML-KEM-768 alone) is accepted only with accept_legacy_v1".into(),
            ));
        }
        Ok(())
    }

    fn check_v2(
        &self,
        suite: Suite,
        alg: SignatureAlgorithm,
        whose: &str,
    ) -> Result<(), HandshakeError> {
        if self.profile != MeshProfile::Cnsa2 {
            return Ok(());
        }
        if suite != Suite::MlKem1024P384 {
            return Err(HandshakeError::Refused(format!(
                "{} is refused under cnsa2",
                suite.name()
            )));
        }
        if alg != SignatureAlgorithm::EcdsaP384Sha384 {
            return Err(HandshakeError::Refused(format!(
                "{whose} {} key is refused under cnsa2",
                alg.id()
            )));
        }
        Ok(())
    }
}

// ───────────────────────────────── Keys ─────────────────────────────────

/// A node's mesh signing key: ECDSA P-384 through the IronKeys `Signer`
/// interface (new keys), or Ed25519 (existing keys, reported as a fallback).
#[derive(Clone)]
pub enum MeshKey {
    /// ECDSA P-384 with SHA-384, through any IronKeys provider; the software
    /// provider by default.
    P384 {
        /// The provider.
        signer: Arc<dyn Signer>,
        /// Its SEC1 compressed public key.
        public: [u8; P384_PUB],
    },
    /// Ed25519.
    Ed25519(ed25519::SigningKey),
}

impl std::fmt::Debug for MeshKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshKey")
            .field("algorithm", &self.algorithm())
            .field("identity", &hex16(&self.identity()))
            .finish_non_exhaustive()
    }
}

impl From<ed25519::SigningKey> for MeshKey {
    fn from(key: ed25519::SigningKey) -> Self {
        MeshKey::Ed25519(key)
    }
}

impl From<&ed25519::SigningKey> for MeshKey {
    fn from(key: &ed25519::SigningKey) -> Self {
        MeshKey::Ed25519(key.clone())
    }
}

impl MeshKey {
    /// A new mesh key: ECDSA P-384, held by IronCrypto's software provider.
    pub fn generate() -> Result<Self, HandshakeError> {
        let key = spine_iron::p384::SigningKey::generate()
            .map_err(|e| HandshakeError::Crypto(e.to_string()))?;
        Self::from_p384(&key)
    }

    /// A P-384 key, loaded into IronCrypto's software provider.
    pub fn from_p384(key: &spine_iron::p384::SigningKey) -> Result<Self, HandshakeError> {
        let signer = spine_iron::keys::software_p384(key)
            .map_err(|e| HandshakeError::Crypto(e.to_string()))?;
        Self::from_signer(Arc::new(signer))
    }

    /// Any IronKeys provider whose key is P-384 and which signs ECDSA P-384
    /// with SHA-384 (a device or service key, for instance).
    pub fn from_signer(signer: Arc<dyn Signer>) -> Result<Self, HandshakeError> {
        let public = spine_iron::keys::p384_public_key(signer.as_ref())
            .ok_or_else(|| HandshakeError::Crypto("the provider's key is not P-384".into()))?;
        if !signer
            .algorithms()
            .contains(&spine_iron::keys::ProviderAlgorithm::EcdsaP384Sha384)
        {
            return Err(HandshakeError::Crypto(
                "the provider does not sign ECDSA P-384 with SHA-384".into(),
            ));
        }
        Ok(MeshKey::P384 { signer, public })
    }

    /// The signature algorithm.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        match self {
            MeshKey::P384 { .. } => SignatureAlgorithm::EcdsaP384Sha384,
            MeshKey::Ed25519(_) => SignatureAlgorithm::Ed25519,
        }
    }

    /// The public key as the handshake carries it: 49 bytes (P-384,
    /// compressed) or 32 (Ed25519).
    pub fn public_key(&self) -> Vec<u8> {
        match self {
            MeshKey::P384 { public, .. } => public.to_vec(),
            MeshKey::Ed25519(k) => k.verifying_key().to_bytes().to_vec(),
        }
    }

    /// The 32-byte mesh identity ([`identity_of`]).
    pub fn identity(&self) -> [u8; 32] {
        match self {
            MeshKey::P384 { public, .. } => p384_identity(public),
            MeshKey::Ed25519(k) => k.verifying_key().to_bytes(),
        }
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, HandshakeError> {
        match self {
            MeshKey::P384 { signer, .. } => spine_iron::keys::sign_p384(signer.as_ref(), msg)
                .map(|s| s.to_vec())
                .map_err(|e| HandshakeError::Crypto(e.to_string())),
            MeshKey::Ed25519(k) => Ok(k.sign(msg).to_bytes().to_vec()),
        }
    }
}

fn p384_identity(public: &[u8; P384_PUB]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(P384_IDENTITY_DOMAIN);
    h.update(public);
    h.finalize()
}

/// The 32-byte mesh identity of a public key: the Ed25519 key itself, or
/// SHA-256 over `"spine-mesh-p384-id-v1" 0x00 ‖ key` for a compressed P-384
/// key. `None` if the key has the wrong length for its algorithm.
pub fn identity_of(algorithm: SignatureAlgorithm, public: &[u8]) -> Option<[u8; 32]> {
    match algorithm {
        SignatureAlgorithm::Ed25519 => public.try_into().ok(),
        SignatureAlgorithm::EcdsaP384Sha384 => {
            let key: &[u8; P384_PUB] = public.try_into().ok()?;
            Some(p384_identity(key))
        }
    }
}

fn alg_code(alg: SignatureAlgorithm) -> u8 {
    match alg {
        SignatureAlgorithm::EcdsaP384Sha384 => 0x01,
        SignatureAlgorithm::Ed25519 => 0x02,
    }
}

fn alg_from_code(code: u8) -> Result<SignatureAlgorithm, HandshakeError> {
    match code {
        0x01 => Ok(SignatureAlgorithm::EcdsaP384Sha384),
        0x02 => Ok(SignatureAlgorithm::Ed25519),
        _ => Err(HandshakeError::Malformed),
    }
}

fn check_auth_lengths(
    alg: SignatureAlgorithm,
    public: &[u8],
    sig: &[u8],
) -> Result<(), HandshakeError> {
    let (pk, sg) = match alg {
        SignatureAlgorithm::EcdsaP384Sha384 => (P384_PUB, P384_SIG),
        SignatureAlgorithm::Ed25519 => (ED25519_PUB, ED25519_SIG),
    };
    if public.len() != pk || sig.len() != sg {
        return Err(HandshakeError::Malformed);
    }
    Ok(())
}

/// Verify `sig` over `msg` under `public`, returning the signer's identity.
fn verify(
    alg: SignatureAlgorithm,
    public: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> Result<[u8; 32], HandshakeError> {
    check_auth_lengths(alg, public, sig)?;
    match alg {
        SignatureAlgorithm::Ed25519 => {
            let key: [u8; ED25519_PUB] =
                public.try_into().map_err(|_| HandshakeError::Malformed)?;
            let sig: [u8; ED25519_SIG] = sig.try_into().map_err(|_| HandshakeError::Malformed)?;
            ed25519::VerifyingKey::from_bytes(&key)
                .map_err(|_| HandshakeError::BadSignature)?
                .verify_strict(msg, &ed25519::Signature::from_bytes(&sig))
                .map_err(|_| HandshakeError::BadSignature)?;
        }
        SignatureAlgorithm::EcdsaP384Sha384 => {
            spine_iron::p384::VerifyingKey::from_slice(public)
                .map_err(|_| HandshakeError::BadSignature)?
                .verify(msg, sig)
                .map_err(|_| HandshakeError::BadSignature)?;
        }
    }
    identity_of(alg, public).ok_or(HandshakeError::Malformed)
}

// ───────────────────────────────── Report ─────────────────────────────────

/// What a handshake established, judged against CNSA 2.0 (the D6 diagnostic).
/// Diagnostics only: nothing in it changes a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeReport {
    /// 2, or 1 for the legacy handshake.
    pub version: u8,
    /// The KEM, e.g. `"MLKEM1024-P384"`.
    pub key_exchange: &'static str,
    /// Whether the KEM has a classical half as well as a lattice one.
    pub hybrid: bool,
    /// True when key establishment and cipher are the CNSA 2.0 choice
    /// (MLKEM1024-P384 with AES-256-GCM).
    pub cnsa2: bool,
    /// The algorithm the peer authenticated with.
    pub peer_auth: SignatureAlgorithm,
    /// One notice per thing that fell short, with reason and recommendation.
    pub notices: Vec<CnsaNotice>,
}

impl HandshakeReport {
    fn new(version: u8, suite: Option<Suite>, peer_auth: SignatureAlgorithm) -> Self {
        let mut notices = Vec::new();
        let (key_exchange, hybrid, cnsa2) = match (version, suite) {
            (2, Some(Suite::MlKem1024P384)) => ("MLKEM1024-P384", true, true),
            (2, Some(Suite::XWing)) => {
                notices.push(CnsaNotice {
                    used: "mesh key exchange X-Wing (ML-KEM-768 + X25519)".into(),
                    reason: "the initiator could not use MLKEM1024-P384, so the post-quantum \
                             hybrid fallback was used"
                        .into(),
                    recommendation: "Let both nodes use MLKEM1024-P384, the default \
                                     (IronCrypto's ic-hpke)."
                        .into(),
                });
                ("X-Wing (ML-KEM-768 + X25519)", true, false)
            }
            _ => {
                notices.push(CnsaNotice {
                    used: "legacy mesh handshake v1: ML-KEM-768 alone, with no classical half"
                        .into(),
                    reason: "the peer speaks only handshake v1, accepted because \
                             accept_legacy_v1 is set"
                        .into(),
                    recommendation: "Upgrade the peer to handshake v2 (MLKEM1024-P384) and turn \
                                     accept_legacy_v1 off."
                        .into(),
                });
                ("ML-KEM-768 (legacy v1)", false, false)
            }
        };
        if peer_auth == SignatureAlgorithm::Ed25519 {
            notices.push(CnsaNotice {
                used: "mesh peer authenticated with Ed25519".into(),
                reason: "Ed25519 is classical, not quantum-safe, and outside CNSA 2.0; it is \
                         verified as an explicit fallback"
                    .into(),
                recommendation: "Give the node an ECDSA P-384 mesh key (MeshKey::generate, the \
                                 default for new keys)."
                    .into(),
            });
        }
        Self {
            version,
            key_exchange,
            hybrid,
            cnsa2,
            peer_auth,
            notices,
        }
    }

    /// One line: what was negotiated, or each notice.
    pub fn summary(&self) -> String {
        if self.notices.is_empty() {
            format!(
                "mesh handshake v{}: {}, AES-256-GCM, peer {}: CNSA 2.0 key establishment and \
                 cipher",
                self.version,
                self.key_exchange,
                self.peer_auth.id()
            )
        } else {
            self.notices
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" | ")
        }
    }
}

// ───────────────────────────────── Encoding ─────────────────────────────────

fn put_field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Read one length-prefixed field, advancing `cursor`.
fn take_field<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], HandshakeError> {
    if *cursor + 2 > buf.len() {
        return Err(HandshakeError::Malformed);
    }
    let len = u16::from_be_bytes([buf[*cursor], buf[*cursor + 1]]) as usize;
    *cursor += 2;
    if *cursor + len > buf.len() {
        return Err(HandshakeError::Malformed);
    }
    let field = &buf[*cursor..*cursor + len];
    *cursor += len;
    Ok(field)
}

fn take_byte(buf: &[u8], cursor: &mut usize) -> Result<u8, HandshakeError> {
    match take_field(buf, cursor)? {
        [b] => Ok(*b),
        _ => Err(HandshakeError::Malformed),
    }
}

fn finish_fields(buf: &[u8], cursor: usize) -> Result<(), HandshakeError> {
    if cursor == buf.len() {
        Ok(())
    } else {
        Err(HandshakeError::Malformed)
    }
}

fn concat(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

// ──────────────────────────────── Initiator ────────────────────────────────

enum Pending {
    V2 {
        suite: Suite,
        seed: Zeroizing<[u8; 32]>,
    },
    V1 {
        dk: Zeroizing<Vec<u8>>,
    },
}

/// The dialing half of a handshake, awaiting the responder's reply.
///
/// Holds the ephemeral decapsulation key in a wiped buffer — the whole
/// forward-secrecy argument rests on that key not outliving the connection.
pub struct Initiator {
    pending: Pending,
    hello: Vec<u8>,
    identity: [u8; 32],
    policy: HandshakePolicy,
}

impl std::fmt::Debug for Initiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Initiator").finish_non_exhaustive()
    }
}

impl Initiator {
    /// Begin a version 2 handshake with `policy.suite`, returning the state and
    /// the bytes to send. The ephemeral key pair comes from IronCrypto's
    /// OS-seeded DRBG.
    pub fn start(
        key: &MeshKey,
        policy: &HandshakePolicy,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        policy.check_v2(policy.suite, key.algorithm(), "this node's")?;
        let suite = policy.suite;
        let (seed, ek) = suite.generate()?;

        let mut hello = Vec::with_capacity(MAX_HANDSHAKE_BYTES);
        put_field(&mut hello, PROTOCOL_LABEL);
        put_field(&mut hello, &[suite.code()]);
        put_field(&mut hello, &ek);
        put_field(&mut hello, &[alg_code(key.algorithm())]);
        put_field(&mut hello, &key.public_key());
        let sig = key.sign(&concat(&[V2_INITIATOR, &hello]))?;
        put_field(&mut hello, &sig);

        Ok((
            Self {
                pending: Pending::V2 { suite, seed },
                hello: hello.clone(),
                identity: key.identity(),
                policy: policy.clone(),
            },
            hello,
        ))
    }

    /// Begin a legacy version 1 handshake (ML-KEM-768 alone, Ed25519), to
    /// reach a peer that has not upgraded. Refused unless
    /// [`HandshakePolicy::accept_legacy_v1`] is set, under `cnsa2`, and for a
    /// P-384 key (version 1 knows only Ed25519).
    pub fn start_legacy_v1(
        key: &MeshKey,
        policy: &HandshakePolicy,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        policy.legacy_allowed()?;
        let MeshKey::Ed25519(signing) = key else {
            return Err(HandshakeError::Refused(
                "handshake v1 authenticates with Ed25519 only".into(),
            ));
        };
        let (dk, ek) = mlkem768::generate().map_err(|_| HandshakeError::KemFailure)?;
        let identity = signing.verifying_key().to_bytes();
        let sig = signing
            .sign(&concat(&[V1_INITIATOR, &ek, &identity]))
            .to_bytes();

        let mut hello = Vec::with_capacity(MAX_HANDSHAKE_BYTES);
        put_field(&mut hello, LEGACY_PROTOCOL_LABEL);
        put_field(&mut hello, &ek);
        put_field(&mut hello, &identity);
        put_field(&mut hello, &sig);
        Ok((
            Self {
                pending: Pending::V1 { dk },
                hello: hello.clone(),
                identity,
                policy: policy.clone(),
            },
            hello,
        ))
    }

    /// Consume the responder's reply and derive the session.
    ///
    /// `expected_peer` pins the far end to a known mesh identity. Passing `None`
    /// accepts whoever answers — appropriate only when dialing a bootstrap
    /// address whose identity is genuinely not yet known.
    pub fn finish(
        self,
        reply: &[u8],
        expected_peer: Option<&[u8; 32]>,
    ) -> Result<Session, HandshakeError> {
        if reply.len() > MAX_HANDSHAKE_BYTES {
            return Err(HandshakeError::Malformed);
        }
        let mut cursor = 0;
        let label = take_field(reply, &mut cursor)?;
        match &self.pending {
            Pending::V2 { suite, seed } => {
                if label != PROTOCOL_LABEL {
                    return Err(HandshakeError::WrongProtocol);
                }
                let ct = take_field(reply, &mut cursor)?;
                let alg = alg_from_code(take_byte(reply, &mut cursor)?)?;
                let public = take_field(reply, &mut cursor)?;
                let signed_len = cursor;
                let sig = take_field(reply, &mut cursor)?;
                finish_fields(reply, cursor)?;
                if ct.len() != suite.ct_len() {
                    return Err(HandshakeError::Malformed);
                }
                check_auth_lengths(alg, public, sig)?;
                self.policy.check_v2(*suite, alg, "the responder's")?;
                let claimed = identity_of(alg, public).ok_or(HandshakeError::Malformed)?;
                pin(expected_peer, &claimed)?;
                let signed = concat(&[
                    V2_RESPONDER,
                    &Sha384::digest(&self.hello),
                    &reply[..signed_len],
                ]);
                let peer = verify(alg, public, &signed, sig)?;
                let shared = suite.decapsulate(seed, ct)?;
                Session::derive(
                    2,
                    &shared,
                    &self.hello,
                    reply,
                    peer,
                    Role::Initiator,
                    HandshakeReport::new(2, Some(*suite), alg),
                )
            }
            Pending::V1 { dk } => {
                if label != LEGACY_PROTOCOL_LABEL {
                    return Err(HandshakeError::WrongProtocol);
                }
                let ct = take_field(reply, &mut cursor)?;
                let identity = take_field(reply, &mut cursor)?;
                let sig = take_field(reply, &mut cursor)?;
                finish_fields(reply, cursor)?;
                if ct.len() != mlkem768::CIPHERTEXT_LEN
                    || identity.len() != ED25519_PUB
                    || sig.len() != ED25519_SIG
                {
                    return Err(HandshakeError::Malformed);
                }
                let claimed: [u8; 32] =
                    identity.try_into().map_err(|_| HandshakeError::Malformed)?;
                pin(expected_peer, &claimed)?;
                let signed = concat(&[V1_RESPONDER, &Sha256::digest(&self.hello), ct, identity]);
                let peer = verify(SignatureAlgorithm::Ed25519, identity, &signed, sig)?;
                let shared =
                    mlkem768::decapsulate(dk, ct).map_err(|_| HandshakeError::KemFailure)?;
                Session::derive(
                    1,
                    &shared,
                    &self.hello,
                    reply,
                    peer,
                    Role::Initiator,
                    HandshakeReport::new(1, None, SignatureAlgorithm::Ed25519),
                )
            }
        }
    }

    /// This side's own mesh identity.
    pub fn identity(&self) -> [u8; 32] {
        self.identity
    }

    /// A version 1 initiator rebuilt from recorded parts, to replay a
    /// handshake recorded from the implementation version 1 replaced.
    #[cfg(test)]
    fn legacy_from_parts(dk: Vec<u8>, hello: Vec<u8>, identity: [u8; 32]) -> Self {
        Self {
            pending: Pending::V1 {
                dk: Zeroizing::new(dk),
            },
            hello,
            identity,
            policy: HandshakePolicy::with_legacy_v1(),
        }
    }
}

/// Pin before verifying: refusing an unexpected peer outright is clearer than
/// verifying a signature we were never going to accept.
fn pin(expected: Option<&[u8; 32]>, claimed: &[u8; 32]) -> Result<(), HandshakeError> {
    if let Some(expected) = expected {
        if claimed != expected {
            return Err(HandshakeError::WrongPeer {
                expected: hex16(expected),
                got: hex16(claimed),
            });
        }
    }
    Ok(())
}

// ──────────────────────────────── Responder ────────────────────────────────

/// The accepting half. Stateless: one call consumes the hello and produces both
/// the reply and the established session.
pub struct Responder;

/// A completed responder handshake.
#[derive(Debug)]
pub struct Accepted {
    /// Bytes to send back to the initiator.
    pub reply: Vec<u8>,
    /// The established channel.
    pub session: Session,
}

impl Responder {
    /// Answer an initiator's hello under `policy`. Encapsulation draws from
    /// IronCrypto's OS-seeded DRBG.
    pub fn accept(
        key: &MeshKey,
        hello: &[u8],
        policy: &HandshakePolicy,
    ) -> Result<Accepted, HandshakeError> {
        if hello.len() > MAX_HANDSHAKE_BYTES {
            return Err(HandshakeError::Malformed);
        }
        let mut cursor = 0;
        let label = take_field(hello, &mut cursor)?;
        if label == PROTOCOL_LABEL {
            Self::accept_v2(key, hello, cursor, policy)
        } else if label == LEGACY_PROTOCOL_LABEL {
            policy.legacy_allowed()?;
            Self::accept_v1(key, hello, cursor)
        } else {
            Err(HandshakeError::WrongProtocol)
        }
    }

    fn accept_v2(
        key: &MeshKey,
        hello: &[u8],
        mut cursor: usize,
        policy: &HandshakePolicy,
    ) -> Result<Accepted, HandshakeError> {
        let suite = Suite::from_code(take_byte(hello, &mut cursor)?)?;
        let ek = take_field(hello, &mut cursor)?;
        let alg = alg_from_code(take_byte(hello, &mut cursor)?)?;
        let public = take_field(hello, &mut cursor)?;
        let signed_len = cursor;
        let sig = take_field(hello, &mut cursor)?;
        finish_fields(hello, cursor)?;
        if ek.len() != suite.ek_len() {
            return Err(HandshakeError::Malformed);
        }
        check_auth_lengths(alg, public, sig)?;
        policy.check_v2(suite, alg, "the initiator's")?;
        policy.check_v2(suite, key.algorithm(), "this node's")?;

        let peer = verify(
            alg,
            public,
            &concat(&[V2_INITIATOR, &hello[..signed_len]]),
            sig,
        )?;
        let (ct, shared) = suite.encapsulate(ek)?;

        let mut reply = Vec::with_capacity(MAX_HANDSHAKE_BYTES);
        put_field(&mut reply, PROTOCOL_LABEL);
        put_field(&mut reply, &ct);
        put_field(&mut reply, &[alg_code(key.algorithm())]);
        put_field(&mut reply, &key.public_key());
        // Signing over a hash of the initiator's message binds this reply to
        // this session — a recorded reply cannot be replayed into another.
        let our_sig = key.sign(&concat(&[V2_RESPONDER, &Sha384::digest(hello), &reply]))?;
        put_field(&mut reply, &our_sig);

        let session = Session::derive(
            2,
            &shared,
            hello,
            &reply,
            peer,
            Role::Responder,
            HandshakeReport::new(2, Some(suite), alg),
        )?;
        Ok(Accepted { reply, session })
    }

    fn accept_v1(
        key: &MeshKey,
        hello: &[u8],
        mut cursor: usize,
    ) -> Result<Accepted, HandshakeError> {
        let MeshKey::Ed25519(signing) = key else {
            return Err(HandshakeError::Refused(
                "handshake v1 authenticates with Ed25519 only, and this node's key is P-384".into(),
            ));
        };
        let ek = take_field(hello, &mut cursor)?;
        let identity = take_field(hello, &mut cursor)?;
        let sig = take_field(hello, &mut cursor)?;
        finish_fields(hello, cursor)?;
        if ek.len() != mlkem768::ENCAPS_KEY_LEN
            || identity.len() != ED25519_PUB
            || sig.len() != ED25519_SIG
        {
            return Err(HandshakeError::Malformed);
        }
        let peer = verify(
            SignatureAlgorithm::Ed25519,
            identity,
            &concat(&[V1_INITIATOR, ek, identity]),
            sig,
        )?;
        let (ct, shared) = mlkem768::encapsulate(ek).map_err(|_| HandshakeError::KemFailure)?;
        let our_identity = signing.verifying_key().to_bytes();
        let our_sig = signing
            .sign(&concat(&[
                V1_RESPONDER,
                &Sha256::digest(hello),
                &ct,
                &our_identity,
            ]))
            .to_bytes();

        let mut reply = Vec::with_capacity(MAX_HANDSHAKE_BYTES);
        put_field(&mut reply, LEGACY_PROTOCOL_LABEL);
        put_field(&mut reply, &ct);
        put_field(&mut reply, &our_identity);
        put_field(&mut reply, &our_sig);

        let session = Session::derive(
            1,
            &shared,
            hello,
            &reply,
            peer,
            Role::Responder,
            HandshakeReport::new(1, None, SignatureAlgorithm::Ed25519),
        )?;
        Ok(Accepted { reply, session })
    }
}

// ───────────────────────────────── Session ─────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Initiator,
    Responder,
}

/// An established channel: two directional keys and their frame counters.
///
/// Directions get separate keys so their nonce counters can never collide,
/// which is the failure that turns AES-GCM from secure into catastrophic.
pub struct Session {
    tx_key: Zeroizing<[u8; 32]>,
    rx_key: Zeroizing<[u8; 32]>,
    tx_counter: u64,
    rx_counter: u64,
    peer: [u8; 32],
    report: HandshakeReport,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("peer", &hex16(&self.peer))
            .field("sent", &self.tx_counter)
            .field("received", &self.rx_counter)
            .field("version", &self.report.version)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Salting with the full transcript means any disagreement about what was
    /// exchanged produces different keys, and the connection simply fails to
    /// decrypt rather than proceeding on a mismatched view. Version 2 uses
    /// SHA-384 and HKDF-SHA-384; version 1 keeps its SHA-256 and HKDF-SHA-256.
    fn derive(
        version: u8,
        shared: &[u8; 32],
        msg1: &[u8],
        msg2: &[u8],
        peer: [u8; 32],
        role: Role,
        report: HandshakeReport,
    ) -> Result<Self, HandshakeError> {
        let transcript = concat(&[msg1, msg2]);
        let mut i2r = Zeroizing::new([0u8; 32]);
        let mut r2i = Zeroizing::new([0u8; 32]);
        let derived = if version == 2 {
            spine_iron::hkdf::sha384(
                &Sha384::digest(&transcript),
                shared,
                &mut [(V2_I2R, &mut i2r[..]), (V2_R2I, &mut r2i[..])],
            )
        } else {
            spine_iron::hkdf::sha256(
                &Sha256::digest(&transcript),
                shared,
                &mut [(V1_I2R, &mut i2r[..]), (V1_R2I, &mut r2i[..])],
            )
        };
        derived.map_err(|e| HandshakeError::Crypto(e.to_string()))?;
        let (tx_key, rx_key) = match role {
            Role::Initiator => (i2r, r2i),
            Role::Responder => (r2i, i2r),
        };
        Ok(Self {
            tx_key,
            rx_key,
            tx_counter: 0,
            rx_counter: 0,
            peer,
            report,
        })
    }

    /// The authenticated mesh identity of the far end ([`identity_of`]).
    pub fn peer_identity(&self) -> &[u8; 32] {
        &self.peer
    }

    /// What the handshake established, judged against CNSA 2.0.
    pub fn report(&self) -> &HandshakeReport {
        &self.report
    }

    /// Frames sent and received so far.
    pub fn counters(&self) -> (u64, u64) {
        (self.tx_counter, self.rx_counter)
    }

    /// Encrypt one frame.
    ///
    /// The frame counter is the nonce and is also authenticated as associated
    /// data, so a frame cannot be reordered or replayed into a different
    /// position in the stream without the tag failing.
    ///
    /// Fails with [`HandshakeError::CounterExhausted`] once the counter can no
    /// longer advance; reusing a nonce under AES-GCM is catastrophic, so the
    /// session must be re-established instead.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, HandshakeError> {
        let counter = self.tx_counter;
        let next = counter
            .checked_add(1)
            .ok_or(HandshakeError::CounterExhausted)?;
        let ciphertext = aead::aes256gcm_seal(
            &self.tx_key,
            &Self::nonce(counter),
            &counter.to_be_bytes(),
            plaintext,
        )
        .map_err(|e| HandshakeError::Crypto(e.to_string()))?;
        self.tx_counter = next;

        let mut out = Vec::with_capacity(8 + ciphertext.len());
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt one frame, enforcing that it is the next one expected.
    pub fn open(&mut self, frame: &[u8]) -> Result<Vec<u8>, HandshakeError> {
        if frame.len() < 8 + aead::TAG_LEN {
            return Err(HandshakeError::BadFrame);
        }
        let (head, body) = frame.split_at(8);
        let counter = u64::from_be_bytes(head.try_into().map_err(|_| HandshakeError::BadFrame)?);
        // Strict ordering. A stream cipher over a reliable transport has no
        // reason to skip or repeat, so anything out of order is an attack or a
        // bug — either way, not something to silently accept.
        if counter != self.rx_counter {
            return Err(HandshakeError::BadFrame);
        }
        let next = counter
            .checked_add(1)
            .ok_or(HandshakeError::CounterExhausted)?;
        let plaintext = aead::aes256gcm_open(
            &self.rx_key,
            &Self::nonce(counter),
            &counter.to_be_bytes(),
            body,
        )
        .map_err(|_| HandshakeError::BadFrame)?;
        self.rx_counter = next;
        Ok(plaintext)
    }

    fn nonce(counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        nonce
    }
}

#[cfg(test)]
mod tests;
