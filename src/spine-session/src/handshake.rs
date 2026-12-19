//! Authenticated, forward-secret hybrid session channel (`spine-mesh-noise-v2`).
//!
//! ## Construction: signed hybrid X25519 + ML-KEM-768 exchange
//!
//! Replaces the earlier 2-message ML-KEM-only handshake (`spine-mesh-hs-v1`)
//! with a 3-message signed exchange over a Noise-like symmetric state,
//! combining classical X25519 (RFC 7748) and post-quantum ML-KEM-768
//! (FIPS 203), authenticated by strict Ed25519 signatures over canonical
//! public keys.
//!
//! Naming: this is not the Noise XX pattern. There is no static
//! Diffie-Hellman key and no `s`, `es` or `se` token; authentication is an
//! Ed25519 signature over the transcript hash, carried inside an AEAD payload
//! (a SIGMA-I style signed exchange). Published analyses of Noise XX do not
//! transfer to it. The label keeps the word `noise` because it is on the wire.
//!
//! Message flow:
//!
//! ```text
//! SymmetricState initialized with:
//!   h_0  = SHA-256(PROTOCOL_LABEL || prologue_channel_binding)
//!   ck_0 = h_0
//!
//! Initiator                                            Responder
//!   e_i ← X25519.ephemeral()
//!   (dk, ek) ← ML-KEM-768.generate()
//!   ── Msg 1: [label, E_i, ek] ─────────────────────────────►
//!                                    h ← MixHash(msg1)
//!                                    e_r ← X25519.ephemeral()
//!                                    x_ss ← X25519(e_r, E_i)  [reject 0]
//!                                    (ct, pq_ss) ← ML-KEM-768.encaps(ek)
//!                                    h ← MixHash(E_r); h ← MixHash(ct)
//!                                    (ck, k2) ← MixKey(x_ss || pq_ss)
//!                                    sig_r ← Ed25519.sign(RESP_SIG || h || id_r)
//!                                    enc_r ← AEAD(k2, n=0, aad=h, id_r || sig_r)
//!                                    h ← MixHash(enc_r)
//!   ◄─────────────── Msg 2: [label, E_r, ct, enc_r] ────────
//!   verify E_r, ct, decrypt enc_r, check canonical id_r + expected_peer + sig_r
//!   (ck, k3) ← MixKey(MSG3_DOMAIN)
//!   confirm_i ← HKDF(ck, CONFIRM_DOMAIN || h)
//!   sig_i ← Ed25519.sign(INIT_SIG || h || id_i)
//!   enc_i ← AEAD(k3, n=0, aad=h, id_i || sig_i || confirm_i)
//!   h ← MixHash(enc_i)
//!   ── Msg 3: [label, enc_i] ───────────────────────────────►
//!                                    decrypt enc_i, check canonical id_i + sig_i
//!                                    constant-time verify confirm_i
//!                                    h ← MixHash(enc_i)
//!
//! Both sides split (ck, h) via HKDF-SHA256(salt = h, ikm = ck):
//!   ├─ INFO_I2R      → initiator→responder AES-256-GCM key
//!   ├─ INFO_R2I      → responder→initiator AES-256-GCM key
//!   └─ INFO_EXPORTER → 32-byte session exporter secret
//! ```
//!
//! ## Security properties
//!
//! - **Hybrid forward secrecy**: traffic remains confidential if either X25519
//!   or ML-KEM-768 remains secure, and recovering long-term Ed25519 signing
//!   keys compromises neither past handshakes nor past frames.
//! - **Identity hiding**: neither `id_i` nor `id_r` appears in cleartext; both
//!   are encrypted under the hybrid ephemeral secret.
//! - **Channel binding**: callers running over TLS/QUIC supply an RFC 5705
//!   exporter value as the handshake prologue so a TLS-terminating relay
//!   cannot splice a handshake across channels.
//! - **Replay protection & key confirmation**: Msg 3 binds initiator
//!   identity and a 32-byte key confirmation tag to responder freshness (`E_r`,
//!   `ct`), so replaying Msg 1 cannot complete a session.
//! - **Forward-secret key ratcheting**: directional traffic keys ratchet
//!   deterministically via HKDF-SHA256 every `rekey_interval` frames (default
//!   `2^20`), wiping previous keys immediately.
//!
//! Provisional: the owner's to overturn (tracked for independent review in
//! `HANDSHAKE-REVIEW.md`).

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use curve25519_dalek::constants::X25519_BASEPOINT;
use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey};
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768, MlKem768Params};
use rand::rngs::OsRng;
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Domain separator for the hybrid handshake (`v2`).
pub const PROTOCOL_LABEL: &[u8] = b"spine-mesh-noise-v2\0";

/// Domain separator for HKDF chaining-key mixing.
pub const DOMAIN_MIX_KEY: &[u8] = b"spine-session-mixkey-v2\0";

/// Domain separator for responder Ed25519 transcript signature.
pub const DOMAIN_RESP_SIG: &[u8] = b"spine-session-resp-sig-v2\0";

/// Domain separator for initiator Ed25519 transcript signature.
pub const DOMAIN_INIT_SIG: &[u8] = b"spine-session-init-sig-v2\0";

/// Domain separator for Message 3 AEAD key derivation.
pub const DOMAIN_MSG3_KEY: &[u8] = b"spine-session-msg3-v2\0";

/// Domain separator for Message 3 initiator key confirmation tag.
pub const DOMAIN_CONFIRM: &[u8] = b"spine-session-confirm-v2\0";

/// Domain separator for initiator-to-responder traffic key derivation.
pub const DOMAIN_INFO_I2R: &[u8] = b"spine-session-i2r-v2\0";

/// Domain separator for responder-to-initiator traffic key derivation.
pub const DOMAIN_INFO_R2I: &[u8] = b"spine-session-r2i-v2\0";

/// Domain separator for session exporter root derivation.
pub const DOMAIN_INFO_EXPORTER: &[u8] = b"spine-session-exporter-root-v2\0";

/// Domain separator for directional key ratcheting (`Session::rekey`).
pub const DOMAIN_REKEY: &[u8] = b"spine-session-rekey-v2\0";

/// Domain separator for [`Session::export_keying_material`].
pub const DOMAIN_EXPORT: &[u8] = b"spine-session-export-v2\0";

/// X25519 public key size (RFC 7748).
const X25519_LEN: usize = 32;
/// ML-KEM-768 encapsulation key size (FIPS 203).
const EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext size (FIPS 203).
const CT_LEN: usize = 1088;
const ED25519_PUB: usize = 32;
const ED25519_SIG: usize = 64;
const AEAD_TAG: usize = 16;
const CONFIRM_LEN: usize = 32;
const ENC_RESP_LEN: usize = ED25519_PUB + ED25519_SIG + AEAD_TAG;
const ENC_INIT_LEN: usize = ED25519_PUB + ED25519_SIG + CONFIRM_LEN + AEAD_TAG;

/// Default frame interval between automatic forward-secret key ratchets (2^20 frames).
pub const DEFAULT_REKEY_INTERVAL: u64 = 1 << 20;

/// Largest handshake message accepted, bounding an allocation before it is made.
pub const MAX_HANDSHAKE_BYTES: usize = 4096;

/// Largest channel-binding prologue accepted.
pub const MAX_CHANNEL_CONTEXT_BYTES: usize = 256;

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

    #[error("key encapsulation or exchange failed")]
    KemFailure,

    #[error("weak or contributory-zero X25519 ephemeral key rejected")]
    WeakKey,

    #[error("key confirmation tag did not verify")]
    KeyConfirmationFailed,

    #[error("frame failed authentication — corrupted, replayed, or tampered with")]
    BadFrame,

    #[error("session frame counter exhausted — the channel must be re-established")]
    CounterExhausted,
}

fn hex16(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Constant-time check that `bytes` is all-zero (RFC 7748 small-order check),
/// backed by `subtle::ConstantTimeEq` compiler barriers.
fn is_all_zero_ct(bytes: &[u8; 32]) -> bool {
    bool::from(bytes.ct_eq(&[0u8; 32]))
}

/// Constant-time equality for 32-byte tags, backed by `subtle::ConstantTimeEq`.
fn eq_ct(a: &[u8; 32], b: &[u8; 32]) -> bool {
    bool::from(a.ct_eq(b))
}

/// RFC 8032 section 5.1.3 canonical Ed25519 `y < 2^255 - 19` check (P62).
fn is_canonical_ed25519(bytes: &[u8; 32]) -> bool {
    // Field prime p = 2^255 - 19 in little-endian:
    // bytes[0] = 0xed, bytes[1..31] = 0xff, bytes[31] = 0x7f.
    // The top bit of byte 31 is the sign bit of x, so mask it off for y.
    const P_MINUS_1: [u8; 32] = [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    let mut y = *bytes;
    y[31] &= 0x7f;
    for i in (0..32).rev() {
        if y[i] < P_MINUS_1[i] {
            return true;
        }
        if y[i] > P_MINUS_1[i] {
            return false;
        }
    }
    true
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

fn verifying_key(bytes: &[u8]) -> Result<VerifyingKey, HandshakeError> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| HandshakeError::Malformed)?;
    if !is_canonical_ed25519(&arr) {
        return Err(HandshakeError::BadSignature);
    }
    VerifyingKey::from_bytes(&arr).map_err(|_| HandshakeError::BadSignature)
}

fn check_signature(vk: &VerifyingKey, message: &[u8], sig: &[u8]) -> Result<(), HandshakeError> {
    let arr: [u8; 64] = sig.try_into().map_err(|_| HandshakeError::Malformed)?;
    vk.verify_strict(message, &Signature::from_bytes(&arr))
        .map_err(|_| HandshakeError::BadSignature)
}

// ──────────────────────────── Noise SymmetricState ──────────────────────────

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
}

impl SymmetricState {
    fn initialize(channel_context: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(PROTOCOL_LABEL);
        hasher.update((channel_context.len() as u32).to_be_bytes());
        hasher.update(channel_context);
        let h: [u8; 32] = hasher.finalize().into();
        Self { ck: h, h }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = Sha256::new();
        hasher.update(self.h);
        hasher.update((data.len() as u32).to_be_bytes());
        hasher.update(data);
        self.h = hasher.finalize().into();
    }

    fn mix_key(&mut self, ikm: &[u8]) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(Some(&self.ck), ikm);
        let mut okm = [0u8; 64];
        hk.expand(DOMAIN_MIX_KEY, &mut okm).expect("HKDF expand 64");
        self.ck.copy_from_slice(&okm[..32]);
        let mut temp_k = [0u8; 32];
        temp_k.copy_from_slice(&okm[32..]);
        okm.zeroize();
        temp_k
    }

    fn confirm_tag(&self) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(Some(&self.h), &self.ck);
        let mut tag = [0u8; 32];
        hk.expand(DOMAIN_CONFIRM, &mut tag).expect("HKDF expand 32");
        tag
    }

    fn encrypt_and_hash(&mut self, key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
        let nonce = [0u8; 12];
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &self.h,
                },
            )
            .expect("AES-GCM encrypt");
        self.mix_hash(&ct);
        ct
    }

    fn decrypt_and_hash(
        &mut self,
        key: &[u8; 32],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, HandshakeError> {
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
        let nonce = [0u8; 12];
        let pt = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad: &self.h,
                },
            )
            .map_err(|_| HandshakeError::BadFrame)?;
        self.mix_hash(ciphertext);
        Ok(pt)
    }

    fn split(&self, peer: [u8; 32], role: Role) -> Session {
        let hk = Hkdf::<Sha256>::new(Some(&self.h), &self.ck);
        // The local copies are wiped on drop; the `Session` owns its own.
        let mut i2r = Zeroizing::new([0u8; 32]);
        let mut r2i = Zeroizing::new([0u8; 32]);
        let mut exporter_secret = Zeroizing::new([0u8; 32]);
        hk.expand(DOMAIN_INFO_I2R, &mut i2r[..])
            .expect("HKDF expand");
        hk.expand(DOMAIN_INFO_R2I, &mut r2i[..])
            .expect("HKDF expand");
        hk.expand(DOMAIN_INFO_EXPORTER, &mut exporter_secret[..])
            .expect("HKDF expand");
        let (tx_key, rx_key) = match role {
            Role::Initiator => (*i2r, *r2i),
            Role::Responder => (*r2i, *i2r),
        };
        Session {
            tx_key,
            rx_key,
            exporter_secret: *exporter_secret,
            handshake_hash: self.h,
            tx_counter: 0,
            rx_counter: 0,
            tx_epoch: 0,
            rx_epoch: 0,
            rekey_interval: DEFAULT_REKEY_INTERVAL,
            peer,
        }
    }
}

fn sign_transcript(signing: &SigningKey, domain: &[u8], h: &[u8; 32]) -> [u8; 64] {
    let id = signing.verifying_key().to_bytes();
    let mut msg = Vec::with_capacity(domain.len() + 32 + ED25519_PUB);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(h);
    msg.extend_from_slice(&id);
    signing.sign(&msg).to_bytes()
}

fn verify_transcript(
    vk: &VerifyingKey,
    domain: &[u8],
    h: &[u8; 32],
    id: &[u8],
    sig: &[u8],
) -> Result<(), HandshakeError> {
    let mut msg = Vec::with_capacity(domain.len() + 32 + ED25519_PUB);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(h);
    msg.extend_from_slice(id);
    check_signature(vk, &msg, sig)
}

// ──────────────────────────────── Initiator ────────────────────────────────

/// The dialing half of a hybrid handshake, awaiting Msg 2.
///
/// Holds the ephemeral X25519 secret and ML-KEM-768 decapsulation key, both
/// wiped on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Initiator {
    x25519_secret: [u8; 32],
    dk_bytes: Vec<u8>,
    state: SymmetricState,
    #[zeroize(skip)]
    signing: SigningKey,
}

impl std::fmt::Debug for Initiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Initiator").finish_non_exhaustive()
    }
}

/// Result of the initiator processing Msg 2: the established [`Session`] and
/// Msg 3 bytes to send to the responder for mutual authentication and key
/// confirmation.
#[derive(Debug)]
pub struct InitiatorFinished {
    /// Msg 3 bytes to send to the responder.
    pub confirm: Vec<u8>,
    /// The established encrypted channel.
    pub session: Session,
}

impl Initiator {
    /// Begin a handshake with an empty channel-binding context (bare TCP/WS).
    pub fn start(signing: &SigningKey) -> (Self, Vec<u8>) {
        Self::start_with_context(signing, &[])
    }

    /// Begin a handshake bound to `channel_context` (e.g. RFC 5705 TLS 1.3
    /// exporter over QUIC) using the OS CSPRNG.
    ///
    /// Prefer [`Initiator::try_start_with_context`] when `channel_context` length
    /// is caller-supplied and must be checked against [`MAX_CHANNEL_CONTEXT_BYTES`].
    pub fn start_with_context(signing: &SigningKey, channel_context: &[u8]) -> (Self, Vec<u8>) {
        Self::start_with_rng_and_context(signing, channel_context, &mut OsRng)
    }

    /// Checked variant of [`Initiator::start_with_context`] that refuses
    /// channel-binding prologues exceeding [`MAX_CHANNEL_CONTEXT_BYTES`].
    pub fn try_start_with_context(
        signing: &SigningKey,
        channel_context: &[u8],
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        Self::try_start_with_rng_and_context(signing, channel_context, &mut OsRng)
    }

    /// Deterministic test seam bounded on [`CryptoRng`], with empty channel context.
    pub fn start_with_rng<R: CryptoRng + RngCore>(
        signing: &SigningKey,
        rng: &mut R,
    ) -> (Self, Vec<u8>) {
        Self::start_with_rng_and_context(signing, &[], rng)
    }

    /// Checked deterministic test seam enforcing [`MAX_CHANNEL_CONTEXT_BYTES`].
    pub fn try_start_with_rng_and_context<R: CryptoRng + RngCore>(
        signing: &SigningKey,
        channel_context: &[u8],
        rng: &mut R,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        if channel_context.len() > MAX_CHANNEL_CONTEXT_BYTES {
            return Err(HandshakeError::Malformed);
        }
        Ok(Self::start_with_rng_and_context(
            signing,
            channel_context,
            rng,
        ))
    }

    /// Deterministic test seam bounded on [`CryptoRng`], with caller-supplied
    /// channel-binding context.
    pub fn start_with_rng_and_context<R: CryptoRng + RngCore>(
        signing: &SigningKey,
        channel_context: &[u8],
        rng: &mut R,
    ) -> (Self, Vec<u8>) {
        let mut x25519_secret = [0u8; 32];
        rng.fill_bytes(&mut x25519_secret);
        let x25519_pub = X25519_BASEPOINT.mul_clamped(x25519_secret).to_bytes();

        let (dk, ek) = MlKem768::generate(rng);
        let ek_bytes = ek.as_bytes().to_vec();

        // Message 1 carries NO initiator identity (identity hiding).
        let mut msg1 = Vec::with_capacity(64 + X25519_LEN + EK_LEN);
        put_field(&mut msg1, PROTOCOL_LABEL);
        put_field(&mut msg1, &x25519_pub);
        put_field(&mut msg1, &ek_bytes);

        let mut state = SymmetricState::initialize(channel_context);
        state.mix_hash(&msg1);

        (
            Self {
                x25519_secret,
                dk_bytes: dk.as_bytes().to_vec(),
                state,
                signing: signing.clone(),
            },
            msg1,
        )
    }

    /// Consume Msg 2 from the responder, verify responder identity (and
    /// optional `expected_peer` pin), produce Msg 3 (`confirm`), and derive
    /// the established [`Session`].
    pub fn respond(
        mut self,
        msg2: &[u8],
        expected_peer: Option<&[u8; 32]>,
    ) -> Result<InitiatorFinished, HandshakeError> {
        if msg2.len() > MAX_HANDSHAKE_BYTES {
            return Err(HandshakeError::Malformed);
        }
        let mut cursor = 0;
        let label = take_field(msg2, &mut cursor)?;
        if label != PROTOCOL_LABEL {
            return Err(HandshakeError::WrongProtocol);
        }
        let resp_x25519 = take_field(msg2, &mut cursor)?;
        let ct = take_field(msg2, &mut cursor)?;
        let enc_resp = take_field(msg2, &mut cursor)?;
        if cursor != msg2.len()
            || resp_x25519.len() != X25519_LEN
            || ct.len() != CT_LEN
            || enc_resp.len() != ENC_RESP_LEN
        {
            return Err(HandshakeError::Malformed);
        }

        self.state.mix_hash(resp_x25519);
        self.state.mix_hash(ct);

        let peer_point: [u8; 32] = resp_x25519
            .try_into()
            .map_err(|_| HandshakeError::Malformed)?;
        // Held in `Zeroizing` so every return path wipes it.
        let x25519_ss = Zeroizing::new(
            MontgomeryPoint(peer_point)
                .mul_clamped(self.x25519_secret)
                .to_bytes(),
        );
        if is_all_zero_ct(&x25519_ss) {
            return Err(HandshakeError::WeakKey);
        }

        let mut dk_encoded =
            <Encoded<DecapsulationKey<MlKem768Params>>>::try_from(self.dk_bytes.as_slice())
                .map_err(|_| HandshakeError::KemFailure)?;
        let dk = DecapsulationKey::<MlKem768Params>::from_bytes(&dk_encoded);
        // The encoded copy is no longer needed once `dk` exists.
        dk_encoded.zeroize();
        let ct_typed =
            <ml_kem::Ciphertext<MlKem768>>::try_from(ct).map_err(|_| HandshakeError::Malformed)?;
        let mut mlkem_ss = dk
            .decapsulate(&ct_typed)
            .map_err(|_| HandshakeError::KemFailure)?;

        let mut hybrid_ikm = [0u8; 64];
        hybrid_ikm[..32].copy_from_slice(&x25519_ss[..]);
        hybrid_ikm[32..].copy_from_slice(mlkem_ss.as_slice());
        drop(x25519_ss);
        mlkem_ss.zeroize();

        let k2 = Zeroizing::new(self.state.mix_key(&hybrid_ikm));
        hybrid_ikm.zeroize();

        let h_before_resp = self.state.h;
        let resp_plain = Zeroizing::new(self.state.decrypt_and_hash(&k2, enc_resp)?);
        drop(k2);
        if resp_plain.len() != ED25519_PUB + ED25519_SIG {
            return Err(HandshakeError::Malformed);
        }
        let resp_id = &resp_plain[..ED25519_PUB];
        let resp_sig = &resp_plain[ED25519_PUB..];

        // Verify the peer's key and signature first; the pin is compared only
        // against a key the peer has actually proved.
        let resp_vk = verifying_key(resp_id)?;
        verify_transcript(&resp_vk, DOMAIN_RESP_SIG, &h_before_resp, resp_id, resp_sig)?;
        if let Some(expected) = expected_peer {
            if resp_id != expected.as_slice() {
                return Err(HandshakeError::WrongPeer {
                    expected: hex16(expected),
                    got: hex16(resp_id),
                });
            }
        }

        // Derive Msg 3 key, key confirmation tag, and initiator signature over transcript.
        let mut k3 = self.state.mix_key(DOMAIN_MSG3_KEY);
        let confirm_tag = self.state.confirm_tag();
        let our_id = self.signing.verifying_key().to_bytes();
        let our_sig = sign_transcript(&self.signing, DOMAIN_INIT_SIG, &self.state.h);

        let mut init_plain = Vec::with_capacity(ED25519_PUB + ED25519_SIG + CONFIRM_LEN);
        init_plain.extend_from_slice(&our_id);
        init_plain.extend_from_slice(&our_sig);
        init_plain.extend_from_slice(&confirm_tag);
        let enc_init = self.state.encrypt_and_hash(&k3, &init_plain);
        k3.zeroize();
        init_plain.zeroize();

        let mut msg3 = Vec::with_capacity(64 + ENC_INIT_LEN);
        put_field(&mut msg3, PROTOCOL_LABEL);
        put_field(&mut msg3, &enc_init);

        let peer: [u8; 32] = resp_id.try_into().map_err(|_| HandshakeError::Malformed)?;
        let session = self.state.split(peer, Role::Initiator);

        Ok(InitiatorFinished {
            confirm: msg3,
            session,
        })
    }

    /// This side's own mesh identity.
    pub fn identity(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }
}

// ──────────────────────────────── Responder ────────────────────────────────

/// The accepting half of the hybrid handshake.
pub struct Responder;

/// Intermediate responder state after producing Msg 2, awaiting Msg 3
/// (`confirm`) for initiator authentication and key confirmation.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct ResponderPending {
    state: SymmetricState,
    k3: [u8; 32],
    expected_confirm: [u8; 32],
}

impl std::fmt::Debug for ResponderPending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponderPending").finish_non_exhaustive()
    }
}

/// Output of [`Responder::accept`]: Msg 2 bytes to send to the initiator plus
/// the pending state that verifies Msg 3.
#[derive(Debug)]
pub struct ResponderReply {
    /// Msg 2 bytes to send to the initiator.
    pub reply: Vec<u8>,
    /// Pending responder state awaiting Msg 3.
    pub pending: ResponderPending,
}

impl Responder {
    /// Answer an initiator's Msg 1 with an empty channel-binding context.
    pub fn accept(signing: &SigningKey, msg1: &[u8]) -> Result<ResponderReply, HandshakeError> {
        Self::accept_with_context(signing, msg1, &[])
    }

    /// Answer an initiator's Msg 1 bound to `channel_context`.
    pub fn accept_with_context(
        signing: &SigningKey,
        msg1: &[u8],
        channel_context: &[u8],
    ) -> Result<ResponderReply, HandshakeError> {
        Self::accept_with_rng_and_context(signing, msg1, channel_context, &mut OsRng)
    }

    /// Deterministic test seam bounded on [`CryptoRng`], with empty channel context.
    pub fn accept_with_rng<R: CryptoRng + RngCore>(
        signing: &SigningKey,
        msg1: &[u8],
        rng: &mut R,
    ) -> Result<ResponderReply, HandshakeError> {
        Self::accept_with_rng_and_context(signing, msg1, &[], rng)
    }

    /// Deterministic test seam bounded on [`CryptoRng`], with caller-supplied
    /// channel-binding context.
    pub fn accept_with_rng_and_context<R: CryptoRng + RngCore>(
        signing: &SigningKey,
        msg1: &[u8],
        channel_context: &[u8],
        rng: &mut R,
    ) -> Result<ResponderReply, HandshakeError> {
        if msg1.len() > MAX_HANDSHAKE_BYTES || channel_context.len() > MAX_CHANNEL_CONTEXT_BYTES {
            return Err(HandshakeError::Malformed);
        }
        let mut cursor = 0;
        let label = take_field(msg1, &mut cursor)?;
        if label != PROTOCOL_LABEL {
            return Err(HandshakeError::WrongProtocol);
        }
        let init_x25519 = take_field(msg1, &mut cursor)?;
        let ek_bytes = take_field(msg1, &mut cursor)?;
        if cursor != msg1.len() || init_x25519.len() != X25519_LEN || ek_bytes.len() != EK_LEN {
            return Err(HandshakeError::Malformed);
        }

        let mut state = SymmetricState::initialize(channel_context);
        state.mix_hash(msg1);

        let mut x25519_secret = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut x25519_secret[..]);
        let resp_x25519 = X25519_BASEPOINT.mul_clamped(*x25519_secret).to_bytes();

        let peer_point: [u8; 32] = init_x25519
            .try_into()
            .map_err(|_| HandshakeError::Malformed)?;
        let x25519_ss = Zeroizing::new(
            MontgomeryPoint(peer_point)
                .mul_clamped(*x25519_secret)
                .to_bytes(),
        );
        drop(x25519_secret);
        if is_all_zero_ct(&x25519_ss) {
            return Err(HandshakeError::WeakKey);
        }

        let ek_encoded = <Encoded<EncapsulationKey<MlKem768Params>>>::try_from(ek_bytes)
            .map_err(|_| HandshakeError::KemFailure)?;
        let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_encoded);
        let (ct, mut mlkem_ss) = ek
            .encapsulate(rng)
            .map_err(|_| HandshakeError::KemFailure)?;
        let ct_bytes = ct.to_vec();

        state.mix_hash(&resp_x25519);
        state.mix_hash(&ct_bytes);

        let mut hybrid_ikm = [0u8; 64];
        hybrid_ikm[..32].copy_from_slice(&x25519_ss[..]);
        hybrid_ikm[32..].copy_from_slice(mlkem_ss.as_slice());
        drop(x25519_ss);
        mlkem_ss.zeroize();

        let k2 = Zeroizing::new(state.mix_key(&hybrid_ikm));
        hybrid_ikm.zeroize();

        let our_id = signing.verifying_key().to_bytes();
        let our_sig = sign_transcript(signing, DOMAIN_RESP_SIG, &state.h);
        let mut resp_plain = Vec::with_capacity(ED25519_PUB + ED25519_SIG);
        resp_plain.extend_from_slice(&our_id);
        resp_plain.extend_from_slice(&our_sig);
        let enc_resp = state.encrypt_and_hash(&k2, &resp_plain);
        drop(k2);
        resp_plain.zeroize();

        let k3 = state.mix_key(DOMAIN_MSG3_KEY);
        let expected_confirm = state.confirm_tag();

        let mut reply = Vec::with_capacity(64 + X25519_LEN + CT_LEN + ENC_RESP_LEN);
        put_field(&mut reply, PROTOCOL_LABEL);
        put_field(&mut reply, &resp_x25519);
        put_field(&mut reply, &ct_bytes);
        put_field(&mut reply, &enc_resp);

        Ok(ResponderReply {
            reply,
            pending: ResponderPending {
                state,
                k3,
                expected_confirm,
            },
        })
    }
}

impl ResponderPending {
    /// Verify Msg 3 (`confirm`) from the initiator (encrypted identity, strict
    /// Ed25519 signature over full transcript, and constant-time key
    /// confirmation tag) and return the established [`Session`].
    pub fn finish(
        mut self,
        msg3: &[u8],
        expected_initiator: Option<&[u8; 32]>,
    ) -> Result<Session, HandshakeError> {
        if msg3.len() > MAX_HANDSHAKE_BYTES {
            return Err(HandshakeError::Malformed);
        }
        let mut cursor = 0;
        let label = take_field(msg3, &mut cursor)?;
        if label != PROTOCOL_LABEL {
            return Err(HandshakeError::WrongProtocol);
        }
        let enc_init = take_field(msg3, &mut cursor)?;
        if cursor != msg3.len() || enc_init.len() != ENC_INIT_LEN {
            return Err(HandshakeError::Malformed);
        }

        let h_before_init = self.state.h;
        let init_plain = Zeroizing::new(self.state.decrypt_and_hash(&self.k3, enc_init)?);
        if init_plain.len() != ED25519_PUB + ED25519_SIG + CONFIRM_LEN {
            return Err(HandshakeError::Malformed);
        }
        let init_id = &init_plain[..ED25519_PUB];
        let init_sig = &init_plain[ED25519_PUB..ED25519_PUB + ED25519_SIG];
        let confirm: [u8; 32] = init_plain[ED25519_PUB + ED25519_SIG..]
            .try_into()
            .map_err(|_| HandshakeError::Malformed)?;

        if !eq_ct(&confirm, &self.expected_confirm) {
            return Err(HandshakeError::KeyConfirmationFailed);
        }
        // Verify the peer's key and signature first; the pin is compared only
        // against a key the peer has actually proved.
        let init_vk = verifying_key(init_id)?;
        verify_transcript(&init_vk, DOMAIN_INIT_SIG, &h_before_init, init_id, init_sig)?;
        if let Some(expected) = expected_initiator {
            if init_id != expected.as_slice() {
                return Err(HandshakeError::WrongPeer {
                    expected: hex16(expected),
                    got: hex16(init_id),
                });
            }
        }

        let peer: [u8; 32] = init_id.try_into().map_err(|_| HandshakeError::Malformed)?;
        Ok(self.state.split(peer, Role::Responder))
    }
}

// ───────────────────────────────── Session ─────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Initiator,
    Responder,
}

/// An established channel: directional AES-256-GCM keys, exporter secret,
/// handshake hash, frame counters, and forward-secret key ratcheting epochs.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Session {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    exporter_secret: [u8; 32],
    #[zeroize(skip)]
    handshake_hash: [u8; 32],
    #[zeroize(skip)]
    tx_counter: u64,
    #[zeroize(skip)]
    rx_counter: u64,
    #[zeroize(skip)]
    tx_epoch: u64,
    #[zeroize(skip)]
    rx_epoch: u64,
    #[zeroize(skip)]
    rekey_interval: u64,
    #[zeroize(skip)]
    peer: [u8; 32],
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("peer", &hex16(&self.peer))
            .field("sent", &self.tx_counter)
            .field("received", &self.rx_counter)
            .field("tx_epoch", &self.tx_epoch)
            .field("rx_epoch", &self.rx_epoch)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// The authenticated mesh identity of the far end.
    pub fn peer_identity(&self) -> &[u8; 32] {
        &self.peer
    }

    /// Final Noise transcript hash `h` covering the prologue and all three
    /// handshake messages. Identical on both peers.
    pub fn handshake_hash(&self) -> &[u8; 32] {
        &self.handshake_hash
    }

    /// Frames sent and received so far.
    pub fn counters(&self) -> (u64, u64) {
        (self.tx_counter, self.rx_counter)
    }

    /// Current `(tx_epoch, rx_epoch)` key-ratchet generation numbers.
    pub fn epochs(&self) -> (u64, u64) {
        (self.tx_epoch, self.rx_epoch)
    }

    /// Override the automatic key-ratchet interval (must be >= 1; both peers
    /// must agree if changed from [`DEFAULT_REKEY_INTERVAL`]).
    pub fn set_rekey_interval(&mut self, interval: u64) {
        self.rekey_interval = interval.max(1);
    }

    /// Explicitly advance the transmit key via one-way HKDF ratcheting, wiping
    /// the previous key material immediately.
    pub fn rekey_tx(&mut self) {
        self.tx_epoch = self.tx_epoch.saturating_add(1);
        ratchet_key(&mut self.tx_key, self.tx_epoch);
    }

    /// Explicitly advance the receive key via one-way HKDF ratcheting, wiping
    /// the previous key material immediately.
    pub fn rekey_rx(&mut self) {
        self.rx_epoch = self.rx_epoch.saturating_add(1);
        ratchet_key(&mut self.rx_key, self.rx_epoch);
    }

    /// Derive channel-bound keying material (up to 255 * 32 bytes) from the
    /// session exporter secret, bound to `label`, `context`, and the full
    /// handshake transcript.
    pub fn export_keying_material(&self, label: &[u8], context: &[u8], out: &mut [u8]) {
        let hk = Hkdf::<Sha256>::new(Some(&self.handshake_hash), &self.exporter_secret);
        let mut info =
            Vec::with_capacity(DOMAIN_EXPORT.len() + 4 + label.len() + 4 + context.len());
        info.extend_from_slice(DOMAIN_EXPORT);
        info.extend_from_slice(&(label.len() as u32).to_be_bytes());
        info.extend_from_slice(label);
        info.extend_from_slice(&(context.len() as u32).to_be_bytes());
        info.extend_from_slice(context);
        hk.expand(&info, out).expect("HKDF exporter length <= 8160");
    }

    /// Encrypt one frame. Automatically ratchets the transmit key every
    /// `rekey_interval` frames for forward secrecy.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, HandshakeError> {
        let counter = self.tx_counter;
        let next = counter
            .checked_add(1)
            .ok_or(HandshakeError::CounterExhausted)?;
        if counter > 0 && counter.is_multiple_of(self.rekey_interval) {
            self.rekey_tx();
        }
        self.tx_counter = next;

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&self.tx_key));
        let nonce_bytes = Self::nonce(counter);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &counter.to_be_bytes(),
                },
            )
            .expect("AES-GCM encryption cannot fail with a valid key and nonce");

        let mut out = Vec::with_capacity(8 + ciphertext.len());
        out.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt one frame, enforcing strict sequence ordering and synchronized
    /// key ratcheting.
    pub fn open(&mut self, frame: &[u8]) -> Result<Vec<u8>, HandshakeError> {
        if frame.len() < 8 + AEAD_TAG {
            return Err(HandshakeError::BadFrame);
        }
        let counter = u64::from_be_bytes(frame[..8].try_into().unwrap());
        if counter != self.rx_counter {
            return Err(HandshakeError::BadFrame);
        }
        let next = counter
            .checked_add(1)
            .ok_or(HandshakeError::CounterExhausted)?;
        let should_rekey = counter > 0 && counter.is_multiple_of(self.rekey_interval);

        let mut candidate_key = self.rx_key;
        let candidate_epoch = if should_rekey {
            let e = self.rx_epoch.saturating_add(1);
            ratchet_key(&mut candidate_key, e);
            e
        } else {
            self.rx_epoch
        };

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&candidate_key));
        let nonce_bytes = Self::nonce(counter);
        let decrypted = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &frame[8..],
                    aad: &counter.to_be_bytes(),
                },
            )
            .map_err(|_| HandshakeError::BadFrame);
        if decrypted.is_err() {
            candidate_key.zeroize();
            return Err(HandshakeError::BadFrame);
        }

        self.rx_key = candidate_key;
        candidate_key.zeroize();
        self.rx_epoch = candidate_epoch;
        self.rx_counter = next;
        decrypted
    }

    fn nonce(counter: u64) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_be_bytes());
        nonce
    }
}

fn ratchet_key(key: &mut [u8; 32], epoch: u64) {
    let hk = Hkdf::<Sha256>::new(Some(DOMAIN_REKEY), key);
    let mut next = [0u8; 32];
    hk.expand(&epoch.to_be_bytes(), &mut next)
        .expect("HKDF ratchet");
    key.zeroize();
    *key = next;
    next.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn establish_with_context(ctx: &[u8]) -> (Session, Session) {
        let alice = key(1);
        let bob = key(2);
        let (initiator, msg1) = Initiator::start_with_context(&alice, ctx);
        let rep = Responder::accept_with_context(&bob, &msg1, ctx).unwrap();
        let fin = initiator
            .respond(&rep.reply, Some(&bob.verifying_key().to_bytes()))
            .unwrap();
        let server = rep.pending.finish(&fin.confirm, None).unwrap();
        (fin.session, server)
    }

    fn establish() -> (Session, Session) {
        establish_with_context(&[])
    }

    #[test]
    fn both_sides_agree_on_peer_identity_transcript_and_exporter() {
        let (client, server) = establish_with_context(b"tls-exporter-binding-32-bytes!!!");
        assert_eq!(client.peer_identity(), &key(2).verifying_key().to_bytes());
        assert_eq!(server.peer_identity(), &key(1).verifying_key().to_bytes());
        assert_eq!(client.handshake_hash(), server.handshake_hash());

        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        client.export_keying_material(b"channel-binding", b"ctx", &mut a);
        server.export_keying_material(b"channel-binding", b"ctx", &mut b);
        assert_eq!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn identities_are_hidden_from_passive_wire_observers() {
        let alice = key(1);
        let bob = key(2);
        let alice_pub = alice.verifying_key().to_bytes();
        let bob_pub = bob.verifying_key().to_bytes();

        let (initiator, msg1) = Initiator::start(&alice);
        let rep = Responder::accept(&bob, &msg1).unwrap();
        let fin = initiator.respond(&rep.reply, Some(&bob_pub)).unwrap();

        for wire in [&msg1, &rep.reply, &fin.confirm] {
            assert!(
                !wire.windows(32).any(|w| w == alice_pub),
                "initiator identity leaked in cleartext"
            );
            assert!(
                !wire.windows(32).any(|w| w == bob_pub),
                "responder identity leaked in cleartext"
            );
        }
    }

    #[test]
    fn mismatched_channel_binding_context_fails_handshake() {
        let alice = key(1);
        let bob = key(2);
        let (initiator, msg1) = Initiator::start_with_context(&alice, b"channel-A");
        let rep = Responder::accept_with_context(&bob, &msg1, b"channel-B").unwrap();
        let err = initiator
            .respond(&rep.reply, Some(&bob.verifying_key().to_bytes()))
            .unwrap_err();
        assert_eq!(err, HandshakeError::BadFrame);
    }

    #[test]
    fn replayed_msg1_cannot_complete_without_initiator_ephemeral_keys() {
        let alice = key(1);
        let bob = key(2);
        let (init1, msg1) = Initiator::start(&alice);
        let rep1 = Responder::accept(&bob, &msg1).unwrap();
        let fin1 = init1
            .respond(&rep1.reply, Some(&bob.verifying_key().to_bytes()))
            .unwrap();
        assert!(rep1.pending.finish(&fin1.confirm, None).is_ok());

        // An attacker replays msg1 to Bob, getting a fresh reply with fresh E_r/ct,
        // and tries to finish with the captured msg3 from the first handshake.
        let rep2 = Responder::accept(&bob, &msg1).unwrap();
        assert_eq!(
            rep2.pending.finish(&fin1.confirm, None).unwrap_err(),
            HandshakeError::BadFrame
        );
    }

    #[test]
    fn small_order_x25519_key_is_rejected() {
        let alice = key(1);
        let bob = key(2);
        let (_init, mut msg1) = Initiator::start(&alice);
        // Replace E_i field (immediately after protocol label field) with all-zero point.
        let label_total = 2 + PROTOCOL_LABEL.len();
        for b in &mut msg1[label_total + 2..label_total + 2 + X25519_LEN] {
            *b = 0;
        }
        assert_eq!(
            Responder::accept(&bob, &msg1).unwrap_err(),
            HandshakeError::WeakKey
        );
    }

    #[test]
    fn wrong_peer_pin_is_refused() {
        let alice = key(1);
        let bob = key(2);
        let carol = key(3);
        let (init, msg1) = Initiator::start(&alice);
        let rep = Responder::accept(&bob, &msg1).unwrap();
        let err = init
            .respond(&rep.reply, Some(&carol.verifying_key().to_bytes()))
            .unwrap_err();
        assert!(matches!(err, HandshakeError::WrongPeer { .. }), "{err:?}");
    }

    /// Build a Msg 2 exactly as `Responder::accept` does, but carrying the
    /// given identity bytes and signature instead of a real signature.
    fn forged_msg2(msg1: &[u8], id: &[u8; 32], sig: &[u8; 64]) -> Vec<u8> {
        let mut cursor = 0;
        let _label = take_field(msg1, &mut cursor).unwrap();
        let init_x25519 = take_field(msg1, &mut cursor).unwrap();
        let ek_bytes = take_field(msg1, &mut cursor).unwrap();
        let mut state = SymmetricState::initialize(&[]);
        state.mix_hash(msg1);
        let mut rng = ChaCha20Rng::from_seed([0x55; 32]);
        let mut secret = [0u8; 32];
        rng.fill_bytes(&mut secret);
        let resp_x25519 = X25519_BASEPOINT.mul_clamped(secret).to_bytes();
        let peer_point: [u8; 32] = init_x25519.try_into().unwrap();
        let x25519_ss = MontgomeryPoint(peer_point).mul_clamped(secret).to_bytes();
        let ek_encoded = <Encoded<EncapsulationKey<MlKem768Params>>>::try_from(ek_bytes).unwrap();
        let ek = EncapsulationKey::<MlKem768Params>::from_bytes(&ek_encoded);
        let (ct, mlkem_ss) = ek.encapsulate(&mut rng).unwrap();
        let ct_bytes = ct.to_vec();
        state.mix_hash(&resp_x25519);
        state.mix_hash(&ct_bytes);
        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(&x25519_ss);
        ikm[32..].copy_from_slice(mlkem_ss.as_slice());
        let k2 = state.mix_key(&ikm);
        let mut plain = Vec::new();
        plain.extend_from_slice(id);
        plain.extend_from_slice(sig);
        let enc_resp = state.encrypt_and_hash(&k2, &plain);
        let mut reply = Vec::new();
        put_field(&mut reply, PROTOCOL_LABEL);
        put_field(&mut reply, &resp_x25519);
        put_field(&mut reply, &ct_bytes);
        put_field(&mut reply, &enc_resp);
        reply
    }

    #[test]
    fn unproven_responder_key_is_not_reported_as_wrong_peer() {
        let alice = key(1);
        let bob = key(2);
        let carol = key(3);
        let pinned = carol.verifying_key().to_bytes();
        let bob_id = bob.verifying_key().to_bytes();

        // Junk signature over a non-pinned identity: authentication error.
        let (init, msg1) = Initiator::start(&alice);
        let msg2 = forged_msg2(&msg1, &bob_id, &[0xA5; 64]);
        let err = init.respond(&msg2, Some(&pinned)).unwrap_err();
        assert_eq!(err, HandshakeError::BadSignature, "{err:?}");

        // Junk identity bytes: also not WrongPeer.
        let (init, msg1) = Initiator::start(&alice);
        let msg2 = forged_msg2(&msg1, &[0xFF; 32], &[0xA5; 64]);
        let err = init.respond(&msg2, Some(&pinned)).unwrap_err();
        assert!(!matches!(err, HandshakeError::WrongPeer { .. }), "{err:?}");
    }

    #[test]
    fn unproven_initiator_key_is_not_reported_as_wrong_peer() {
        let alice = key(1);
        let bob = key(2);
        let carol = key(3);
        let pinned = carol.verifying_key().to_bytes();

        let (_init, msg1) = Initiator::start(&alice);
        let rep = Responder::accept(&bob, &msg1).unwrap();
        // Msg 3 with a correct confirmation tag but a junk signature.
        let mut plain = Vec::new();
        plain.extend_from_slice(&alice.verifying_key().to_bytes());
        plain.extend_from_slice(&[0xA5; 64]);
        plain.extend_from_slice(&rep.pending.expected_confirm);
        let mut state = rep.pending.state.clone();
        let enc_init = state.encrypt_and_hash(&rep.pending.k3, &plain);
        let mut msg3 = Vec::new();
        put_field(&mut msg3, PROTOCOL_LABEL);
        put_field(&mut msg3, &enc_init);
        let err = rep.pending.finish(&msg3, Some(&pinned)).unwrap_err();
        assert_eq!(err, HandshakeError::BadSignature, "{err:?}");
    }

    #[test]
    fn proven_initiator_with_other_key_is_wrong_peer() {
        let alice = key(1);
        let bob = key(2);
        let carol = key(3);
        let (init, msg1) = Initiator::start(&alice);
        let rep = Responder::accept(&bob, &msg1).unwrap();
        let fin = init.respond(&rep.reply, None).unwrap();
        let err = rep
            .pending
            .finish(&fin.confirm, Some(&carol.verifying_key().to_bytes()))
            .unwrap_err();
        assert!(matches!(err, HandshakeError::WrongPeer { .. }), "{err:?}");
    }

    #[test]
    fn automatic_and_explicit_rekeying_preserve_sync_and_reject_old_frames() {
        let (mut client, mut server) = establish();
        client.set_rekey_interval(3);
        server.set_rekey_interval(3);

        for i in 0..10u32 {
            let msg = format!("frame-{i}");
            let sealed = client.seal(msg.as_bytes()).unwrap();
            assert_eq!(server.open(&sealed).unwrap(), msg.as_bytes());
        }
        assert_eq!(client.epochs(), (3, 0));
        assert_eq!(server.epochs(), (0, 3));

        // Explicit synchronized rekey.
        client.rekey_tx();
        server.rekey_rx();
        let sealed = client.seal(b"post-rekey").unwrap();
        assert_eq!(server.open(&sealed).unwrap(), b"post-rekey");
    }

    #[test]
    fn messages_survive_round_trip_and_tampering_or_replay_fails() {
        let (mut client, mut server) = establish();
        let s1 = client.seal(b"hello").unwrap();
        let s2 = client.seal(b"world").unwrap();

        // Out of order refused.
        assert_eq!(server.open(&s2).unwrap_err(), HandshakeError::BadFrame);
        assert_eq!(server.open(&s1).unwrap(), b"hello");
        // Replay refused.
        assert_eq!(server.open(&s1).unwrap_err(), HandshakeError::BadFrame);
        // Bit flip refused.
        let mut flipped = s2.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert_eq!(server.open(&flipped).unwrap_err(), HandshakeError::BadFrame);
        assert_eq!(server.open(&s2).unwrap(), b"world");
    }

    #[test]
    fn ml_kem_decapsulation_key_implements_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<DecapsulationKey<MlKem768Params>>();
    }

    #[test]
    fn deterministic_handshake_matches_pinned_vector() {
        let alice = SigningKey::from_bytes(&[0x11; 32]);
        let bob = SigningKey::from_bytes(&[0x22; 32]);
        let mut init_rng = ChaCha20Rng::from_seed([0x33; 32]);
        let mut resp_rng = ChaCha20Rng::from_seed([0x44; 32]);
        let ctx = b"spine-session-vector-channel-v2";

        let (init, msg1) = Initiator::start_with_rng_and_context(&alice, ctx, &mut init_rng);
        let rep = Responder::accept_with_rng_and_context(&bob, &msg1, ctx, &mut resp_rng).unwrap();
        let fin = init
            .respond(&rep.reply, Some(&bob.verifying_key().to_bytes()))
            .unwrap();
        let mut server = rep
            .pending
            .finish(&fin.confirm, Some(&alice.verifying_key().to_bytes()))
            .unwrap();
        let mut client = fin.session;

        let mut exporter = [0u8; 32];
        client.export_keying_material(b"test-export", b"v2", &mut exporter);
        let ct0 = client.seal(b"deterministic frame 0").unwrap();
        assert_eq!(server.open(&ct0).unwrap(), b"deterministic frame 0");

        // Verify stability across identical runs.
        let mut init_rng2 = ChaCha20Rng::from_seed([0x33; 32]);
        let mut resp_rng2 = ChaCha20Rng::from_seed([0x44; 32]);
        let (init2, msg1_b) = Initiator::start_with_rng_and_context(&alice, ctx, &mut init_rng2);
        let rep2 =
            Responder::accept_with_rng_and_context(&bob, &msg1_b, ctx, &mut resp_rng2).unwrap();
        let fin2 = init2
            .respond(&rep2.reply, Some(&bob.verifying_key().to_bytes()))
            .unwrap();
        assert_eq!(msg1, msg1_b);
        assert_eq!(rep.reply, rep2.reply);
        assert_eq!(fin.confirm, fin2.confirm);
        assert_eq!(client.handshake_hash(), fin2.session.handshake_hash());

        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/spec/01-session.vectors.json");
        let hex = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
        let computed = serde_json::json!({
            "spec": "docs/spec/01-session.md",
            "status": "provisional",
            "protocol_label": "spine-mesh-noise-v2\\0",
            "initiator_seed_hex": hex(&[0x11u8; 32]),
            "responder_seed_hex": hex(&[0x22u8; 32]),
            "initiator_rng_seed_hex": hex(&[0x33u8; 32]),
            "responder_rng_seed_hex": hex(&[0x44u8; 32]),
            "channel_context_utf8": "spine-session-vector-channel-v2",
            "msg1_len": msg1.len(),
            "msg2_len": rep.reply.len(),
            "msg3_len": fin.confirm.len(),
            "msg1_sha256": hex(&Sha256::digest(&msg1)),
            "msg2_sha256": hex(&Sha256::digest(&rep.reply)),
            "msg3_sha256": hex(&Sha256::digest(&fin.confirm)),
            "handshake_hash_hex": hex(client.handshake_hash()),
            "exporter_label_utf8": "test-export",
            "exporter_context_utf8": "v2",
            "exporter_hex": hex(&exporter),
            "frame0_plaintext_utf8": "deterministic frame 0",
            "frame0_ct_hex": hex(&ct0),
        });
        if std::env::var("SPINE_WRITE_SESSION_VECTOR").as_deref() == Ok("1") {
            let mut text = serde_json::to_string_pretty(&computed).unwrap();
            text.push('\n');
            std::fs::write(&path, text.replace("\r\n", "\n")).unwrap();
        }
        assert!(
            path.exists(),
            "missing golden session vector at {}",
            path.display()
        );
        let raw = std::fs::read_to_string(&path).unwrap();
        let v: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["protocol_label"], computed["protocol_label"]);
        assert_eq!(v["handshake_hash_hex"], computed["handshake_hash_hex"]);
        assert_eq!(v["exporter_hex"], computed["exporter_hex"]);
        assert_eq!(v["frame0_ct_hex"], computed["frame0_ct_hex"]);
        assert_eq!(v["msg1_sha256"], computed["msg1_sha256"]);
        assert_eq!(v["msg2_sha256"], computed["msg2_sha256"]);
        assert_eq!(v["msg3_sha256"], computed["msg3_sha256"]);
    }

    #[test]
    fn counter_exhausted_refuses_seal_and_open_without_wrapping() {
        let mut a = Session {
            tx_key: [0x11u8; 32],
            rx_key: [0x22u8; 32],
            tx_counter: u64::MAX,
            rx_counter: u64::MAX,
            tx_epoch: 0,
            rx_epoch: 0,
            rekey_interval: DEFAULT_REKEY_INTERVAL,
            handshake_hash: [0u8; 32],
            exporter_secret: [0u8; 32],
            peer: [0x33u8; 32],
        };
        assert!(matches!(
            a.seal(b"cannot wrap"),
            Err(HandshakeError::CounterExhausted)
        ));
        assert_eq!(a.tx_counter, u64::MAX);

        let mut frame = Vec::with_capacity(8 + AEAD_TAG);
        frame.extend_from_slice(&u64::MAX.to_be_bytes());
        frame.extend_from_slice(&[0u8; AEAD_TAG]);
        assert!(matches!(
            a.open(&frame),
            Err(HandshakeError::CounterExhausted)
        ));
        assert_eq!(a.rx_counter, u64::MAX);
    }

    #[test]
    fn oversized_channel_context_is_rejected_at_max_bound() {
        let alice = key(1);
        let bob = key(2);
        let exact = [0x5au8; MAX_CHANNEL_CONTEXT_BYTES];
        let (init, msg1) = Initiator::try_start_with_context(&alice, &exact).unwrap();
        let rep = Responder::accept_with_context(&bob, &msg1, &exact).unwrap();
        let fin = init
            .respond(&rep.reply, Some(&bob.verifying_key().to_bytes()))
            .unwrap();
        assert!(rep.pending.finish(&fin.confirm, None).is_ok());

        let too_long = [0x5au8; MAX_CHANNEL_CONTEXT_BYTES + 1];
        assert_eq!(
            Initiator::try_start_with_context(&alice, &too_long).unwrap_err(),
            HandshakeError::Malformed
        );
        assert_eq!(
            Responder::accept_with_context(&bob, &msg1, &too_long).unwrap_err(),
            HandshakeError::Malformed
        );
    }
}
