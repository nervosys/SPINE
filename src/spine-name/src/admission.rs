//! An optional admission cost for publishing a capability: a proof of work.
//!
//! A signature proves a publisher holds the key for a name, and minting a
//! `did:` name costs one key generation, so by itself nothing makes advertising
//! a capability cost anything. This module is the price a node may ask: a
//! *stamp*, mined once per publisher key per day, carried in the record's signed
//! `meta` map under [`ADMISSION_META_KEY`]. Nothing about the record format, the
//! signing bytes or any wire message changes: a node that does not ask ignores
//! the entry, which is an ordinary metadata value to it.
//!
//! # What a stamp binds
//!
//! The key in the record's `did:` name (the inception key the name is derived
//! from, so a rotated name keeps one admission identity) and a time epoch. It
//! does *not* bind the record's contents, so one stamp admits every record that
//! key publishes in the epoch: renewals and sequence bumps do not re-mine. It
//! cannot be moved to another key, because the key is in the hash input.
//!
//! # Derivation
//!
//! ```text
//! epoch   = floor(unix_seconds / EPOCH_SECS)          EPOCH_SECS = 86_400
//! input   = "spine-admission-pow-v1\0"                (23 bytes, NUL included)
//!        || publisher_public_key                      (32 bytes)
//!        || epoch  (u64, big-endian)
//!        || nonce  (u64, big-endian)
//! digest  = Argon2id(password = input,
//!                    salt     = "spine-admission-pow-v1",   (22 bytes)
//!                    m = 19_456 KiB, t = 2, p = 1, version 0x13, 32-byte output)
//! valid  iff the digest has at least `difficulty` leading zero bits
//! meta["spine.pow"] = "v1:<epoch, decimal>:<nonce, 16 lowercase hex digits>"
//! ```
//!
//! The difficulty is not in the stamp. The verifier counts the digest's leading
//! zero bits and compares them with its own configured requirement, so each node
//! sets its own price and one stamp may satisfy several nodes.
//!
//! # Where this started, and how it differs
//!
//! `research/spine-cluster/src/sybil.rs` was the starting point: the same
//! memory-hard Argon2id proof of work, with a nonce counted in leading zero
//! bytes. It differs in what the work is bound to and in its cost: that proof
//! binds a node id and has no epoch, so one proof is valid forever; this one
//! binds a publisher key and a day, so the price recurs. It uses
//! m = 19 456 KiB, t = 2 (the minimum Argon2id setting OWASP
//! recommends, which makes a verification cost about 19 MiB for a moment) where that
//! one uses m = 4096 KiB, t = 3; it counts leading zero *bits*, so the price can
//! be set in steps of a factor of two rather than 256; and its salt is fixed
//! rather than derived from the input.
//!
//! # Off means off
//!
//! With a requirement of 0 (the default) nothing here looks at a record: a
//! malformed stamp is ignored like any other metadata. A record that advertises
//! no capability is never asked for a stamp at any requirement.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::Duration;

use argon2::{Algorithm, Argon2, Params, Version};

use crate::record::NameRecord;

/// The reserved `meta` key that carries the stamp.
pub const ADMISSION_META_KEY: &str = "spine.pow";

/// Seconds in an admission epoch: one day. `epoch = floor(unix_seconds / this)`.
pub const EPOCH_SECS: u64 = 86_400;

/// The domain-separation prefix of the hash input, NUL included.
pub const ADMISSION_DOMAIN: &[u8] = b"spine-admission-pow-v1\0";

/// The fixed Argon2id salt (at least 8 bytes, as Argon2 requires).
pub const ADMISSION_SALT: &[u8] = b"spine-admission-pow-v1";

/// Argon2id memory cost in KiB: 19 MiB.
pub const ARGON2_MEMORY_KIB: u32 = 19_456;

/// Argon2id passes.
pub const ARGON2_ITERATIONS: u32 = 2;

/// Argon2id lanes.
pub const ARGON2_LANES: u32 = 1;

/// Argon2id output length in bytes.
pub const DIGEST_LEN: usize = 32;

/// The stamp format version, the first field of its text.
pub const STAMP_VERSION: &str = "v1";

/// Longest stamp text there is: `v1:` + 20 digits (a `u64`) + `:` + 16 hex.
pub const MAX_STAMP_LEN: usize = 3 + 20 + 1 + 16;

/// The highest difficulty, in leading zero bits, a node may require or a
/// publisher mine. Above this a stamp would take years to mine, and a larger
/// setting is a typo.
pub const MAX_DIFFICULTY_BITS: u8 = 32;

/// How many verified stamps a policy remembers, as (key, epoch, nonce) to bits.
/// Oldest first out. A publisher's renewals within an epoch cost one evaluation.
pub const VERIFY_CACHE_CAPACITY: usize = 4_096;

/// How many Argon2id evaluations a policy runs at once (about 19 MiB each).
pub const VERIFY_PERMITS: usize = 2;

/// How long an evaluation waits for one of the [`VERIFY_PERMITS`] before the
/// record is refused as [`AdmissionError::Busy`] rather than queued.
pub const VERIFY_PERMIT_WAIT: Duration = Duration::from_millis(250);

/// How many attempts `mine` is allowed for `bits` of difficulty when the caller
/// has no better bound: sixteen times the expected number, `2^(bits + 4)`, so a
/// miner gives up only after a streak of bad luck of probability about `e^-16`.
pub fn default_max_attempts(bits: u8) -> u64 {
    1u64 << (u32::from(bits.min(MAX_DIFFICULTY_BITS)) + 4)
}

/// Why a record was not admitted, or a stamp could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AdmissionError {
    /// The node requires a stamp and the record has none.
    #[error("capability admission: the record carries no `spine.pow` stamp")]
    Missing,

    /// The `spine.pow` value is not a stamp of the exact shape.
    #[error("capability admission: malformed stamp: {0}")]
    Malformed(&'static str),

    /// The stamp is for an epoch the verifier does not accept.
    #[error(
        "capability admission: stamp epoch {stamp} is outside the accepted window around \
         the current epoch {current}"
    )]
    WrongEpoch { stamp: u64, current: u64 },

    /// The stamp is well formed and current but the work is too little.
    #[error("capability admission: insufficient work: {got} leading zero bits, {need} required")]
    Insufficient { got: u8, need: u8 },

    /// No verification permit was free within [`VERIFY_PERMIT_WAIT`].
    #[error("capability admission: verifier busy, try again")]
    Busy,

    /// A difficulty above [`MAX_DIFFICULTY_BITS`].
    #[error("capability admission: difficulty {0} exceeds the maximum of 32 bits")]
    DifficultyTooHigh(u8),

    /// The record's name carries no key to bind a stamp to.
    #[error("capability admission: the record's name has no key")]
    NoKey,

    /// Mining used all its attempts without a stamp of the difficulty.
    #[error("capability admission: no stamp of {bits} bits found in {attempts} attempts")]
    MiningExhausted { bits: u8, attempts: u64 },

    /// The hash could not be computed.
    #[error("capability admission: hash failed: {0}")]
    Hash(String),
}

impl AdmissionError {
    /// The fixed label of this refusal, for metrics: one of [`REFUSAL_REASONS`].
    pub fn reason(&self) -> &'static str {
        match self {
            AdmissionError::Missing => "missing",
            AdmissionError::Malformed(_) | AdmissionError::NoKey => "malformed",
            AdmissionError::WrongEpoch { .. } => "epoch",
            AdmissionError::Insufficient { .. } => "insufficient_work",
            AdmissionError::Busy => "busy",
            _ => "error",
        }
    }
}

/// Every value [`AdmissionError::reason`] can take, in the order of
/// [`AdmissionCounts::refused`].
pub const REFUSAL_REASONS: [&str; 6] = [
    "missing",
    "malformed",
    "epoch",
    "insufficient_work",
    "busy",
    "error",
];

/// The epoch containing `unix_seconds`.
pub fn epoch_of(unix_seconds: u64) -> u64 {
    unix_seconds / EPOCH_SECS
}

/// A proof of work for one publisher key in one epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AdmissionStamp {
    /// The epoch the work was done for.
    pub epoch: u64,
    /// The nonce that was found.
    pub nonce: u64,
}

fn argon2() -> Result<Argon2<'static>, AdmissionError> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_LANES,
        Some(DIGEST_LEN),
    )
    .map_err(|e| AdmissionError::Hash(e.to_string()))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Leading zero bits of a digest, saturating at 255.
fn leading_zero_bits(digest: &[u8]) -> u8 {
    let mut bits = 0u32;
    for byte in digest {
        if *byte == 0 {
            bits += 8;
        } else {
            bits += byte.leading_zeros();
            break;
        }
    }
    bits.min(255) as u8
}

impl AdmissionStamp {
    /// The Argon2id digest of this stamp for `key`: one evaluation (about 19 MiB
    /// and, on a release build, a few tens of milliseconds).
    fn digest(key: &[u8; 32], epoch: u64, nonce: u64) -> Result<[u8; DIGEST_LEN], AdmissionError> {
        let mut input = Vec::with_capacity(ADMISSION_DOMAIN.len() + 32 + 16);
        input.extend_from_slice(ADMISSION_DOMAIN);
        input.extend_from_slice(key);
        input.extend_from_slice(&epoch.to_be_bytes());
        input.extend_from_slice(&nonce.to_be_bytes());
        let mut out = [0u8; DIGEST_LEN];
        argon2()?
            .hash_password_into(&input, ADMISSION_SALT, &mut out)
            .map_err(|e| AdmissionError::Hash(e.to_string()))?;
        Ok(out)
    }

    /// Search for a stamp for `key` and `epoch` with at least `difficulty`
    /// leading zero bits, trying nonces `0, 1, 2, ...` and giving up after
    /// `max_attempts` evaluations (so it never loops forever). `None` when no
    /// nonce in the range works, when `difficulty` is above
    /// [`MAX_DIFFICULTY_BITS`], or when the hash cannot be computed. The expected
    /// number of evaluations is `2^difficulty`; see [`default_max_attempts`].
    ///
    /// Blocking and memory-hungry: from async code call it in `spawn_blocking`.
    pub fn mine(key: &[u8; 32], epoch: u64, difficulty: u8, max_attempts: u64) -> Option<Self> {
        if difficulty > MAX_DIFFICULTY_BITS {
            return None;
        }
        for nonce in 0..max_attempts {
            let digest = Self::digest(key, epoch, nonce).ok()?;
            if leading_zero_bits(&digest) >= difficulty {
                return Some(Self { epoch, nonce });
            }
        }
        None
    }

    /// The number of leading zero bits this stamp earns for `key`. One Argon2id
    /// evaluation.
    pub fn bits(&self, key: &[u8; 32]) -> Result<u8, AdmissionError> {
        Self::digest(key, self.epoch, self.nonce).map(|d| leading_zero_bits(&d))
    }

    /// Parse the text of a stamp, `v1:<epoch decimal>:<nonce 16 lowercase hex>`.
    ///
    /// Strict: exactly that shape, no whitespace, no sign, no leading zeros in
    /// the epoch (except the epoch `0`), lowercase hex only, an epoch that fits
    /// a `u64`, and at most [`MAX_STAMP_LEN`] bytes. Nothing is hashed.
    pub fn parse(s: &str) -> Result<Self, AdmissionError> {
        if s.len() > MAX_STAMP_LEN {
            return Err(AdmissionError::Malformed("too long"));
        }
        let mut parts = s.split(':');
        let (Some(version), Some(epoch), Some(nonce), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AdmissionError::Malformed("expected v1:<epoch>:<nonce>"));
        };
        if version != STAMP_VERSION {
            return Err(AdmissionError::Malformed("unknown version"));
        }
        if epoch.is_empty()
            || epoch.len() > 20
            || !epoch.bytes().all(|b| b.is_ascii_digit())
            || (epoch.len() > 1 && epoch.starts_with('0'))
        {
            return Err(AdmissionError::Malformed(
                "epoch is not a canonical decimal",
            ));
        }
        let epoch: u64 = epoch
            .parse()
            .map_err(|_| AdmissionError::Malformed("epoch overflows"))?;
        if nonce.len() != 16
            || !nonce
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(AdmissionError::Malformed(
                "nonce is not 16 lowercase hex digits",
            ));
        }
        let nonce = u64::from_str_radix(nonce, 16)
            .map_err(|_| AdmissionError::Malformed("nonce is not hex"))?;
        Ok(Self { epoch, nonce })
    }

    /// The stamp of `record`: `Ok(None)` when it carries none,
    /// [`AdmissionError::Malformed`] when its `spine.pow` value is not a stamp.
    pub fn from_record(record: &NameRecord) -> Result<Option<Self>, AdmissionError> {
        record
            .meta
            .get(ADMISSION_META_KEY)
            .map(|value| Self::parse(value))
            .transpose()
    }

    /// `record` with this stamp in its `meta`. The stamp is signed with the
    /// record, so attach it *before* signing, or sign again after.
    pub fn attach(&self, mut record: NameRecord) -> NameRecord {
        record
            .meta
            .insert(ADMISSION_META_KEY.to_string(), self.to_string());
        record
    }

    /// Whether a verifier whose clock reads `now_secs` accepts this stamp's
    /// epoch: the current one, the one before it (so a stamp does not die in
    /// flight at midnight and a publisher has a day to re-mine) or the one after
    /// (clock skew between publisher and verifier). Nothing is hashed.
    pub fn epoch_acceptable(&self, now_secs: u64) -> Result<(), AdmissionError> {
        let current = epoch_of(now_secs);
        if (current.saturating_sub(1)..=current.saturating_add(1)).contains(&self.epoch) {
            Ok(())
        } else {
            Err(AdmissionError::WrongEpoch {
                stamp: self.epoch,
                current,
            })
        }
    }
}

impl fmt::Display for AdmissionStamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{STAMP_VERSION}:{}:{:016x}", self.epoch, self.nonce)
    }
}

/// Whether `record` is admitted by a node that requires `required_bits` leading
/// zero bits, judged at the verifier's clock `now_secs`, with no cache and no
/// limit on concurrent evaluations (see [`AdmissionPolicy`] for what a node
/// uses).
///
/// - A requirement of 0 admits everything, a malformed stamp included.
/// - A record that advertises no capability is admitted at any requirement.
/// - Otherwise the record needs a well-formed stamp for the epoch window of
///   `now_secs`, and the evaluation of it must reach `required_bits`. A
///   malformed stamp or a wrong epoch is refused before any hashing.
///
/// The stamp is bound to the key in the record's `did:` name.
pub fn check_admission(
    record: &NameRecord,
    now_secs: u64,
    required_bits: u8,
) -> Result<(), AdmissionError> {
    if required_bits > MAX_DIFFICULTY_BITS {
        return Err(AdmissionError::DifficultyTooHigh(required_bits));
    }
    if required_bits == 0 || record.capabilities.is_empty() {
        return Ok(());
    }
    let stamp = AdmissionStamp::from_record(record)?.ok_or(AdmissionError::Missing)?;
    let key = record.name.public_key().ok_or(AdmissionError::NoKey)?;
    stamp.epoch_acceptable(now_secs)?;
    let got = stamp.bits(key)?;
    if got < required_bits {
        return Err(AdmissionError::Insufficient {
            got,
            need: required_bits,
        });
    }
    Ok(())
}

/// Make `record` meet a requirement of `required_bits` at `now_secs`: keep its
/// stamp if it is current and strong enough, else mine a new one and put it in
/// `meta`. Returns whether the record changed, in which case the caller must
/// sign it again. A record with no capability, or a requirement of 0, is left
/// alone. Blocking: it evaluates a hash and may mine.
pub fn ensure_stamp(
    record: &mut NameRecord,
    now_secs: u64,
    required_bits: u8,
) -> Result<bool, AdmissionError> {
    if required_bits > MAX_DIFFICULTY_BITS {
        return Err(AdmissionError::DifficultyTooHigh(required_bits));
    }
    if required_bits == 0 || record.capabilities.is_empty() {
        return Ok(false);
    }
    let key = *record.name.public_key().ok_or(AdmissionError::NoKey)?;
    if let Ok(Some(stamp)) = AdmissionStamp::from_record(record) {
        if stamp.epoch_acceptable(now_secs).is_ok() && stamp.bits(&key)? >= required_bits {
            return Ok(false);
        }
    }
    let attempts = default_max_attempts(required_bits);
    let stamp = AdmissionStamp::mine(&key, epoch_of(now_secs), required_bits, attempts).ok_or(
        AdmissionError::MiningExhausted {
            bits: required_bits,
            attempts,
        },
    )?;
    record
        .meta
        .insert(ADMISSION_META_KEY.to_string(), stamp.to_string());
    Ok(true)
}

type CacheKey = ([u8; 32], u64, u64);

/// A bounded map of verified stamps, oldest out first.
#[derive(Debug, Default)]
struct VerifyCache {
    bits: HashMap<CacheKey, u8>,
    order: VecDeque<CacheKey>,
}

impl VerifyCache {
    fn insert(&mut self, key: CacheKey, bits: u8) {
        if self.bits.insert(key, bits).is_none() {
            self.order.push_back(key);
            while self.order.len() > VERIFY_CACHE_CAPACITY {
                if let Some(oldest) = self.order.pop_front() {
                    self.bits.remove(&oldest);
                }
            }
        }
    }
}

/// What a policy has done, as plain numbers (see [`AdmissionPolicy::counts`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdmissionCounts {
    /// Records whose stamp met the requirement.
    pub verified: u64,
    /// Refusals, by [`REFUSAL_REASONS`] (same order).
    pub refused: [u64; 6],
    /// Argon2id evaluations run by the policy.
    pub evaluations: u64,
    /// Stamps answered from the verification cache without an evaluation.
    pub cache_hits: u64,
}

#[derive(Debug, Default)]
struct Counters {
    verified: AtomicU64,
    refused: [AtomicU64; 6],
    evaluations: AtomicU64,
    cache_hits: AtomicU64,
}

enum Prepared {
    NotRequired,
    Cached(u8),
    Evaluate {
        key: [u8; 32],
        stamp: AdmissionStamp,
    },
}

/// A node's admission requirement: the difficulty it asks and the machinery to
/// check it cheaply. Share one between every path that accepts a record.
///
/// What bounds the cost of checking a stamp:
///
/// - a missing or malformed stamp, a wrong epoch and a record with no capability
///   are decided without hashing;
/// - a verified stamp is remembered ([`VERIFY_CACHE_CAPACITY`] entries, oldest
///   out), so renewals cost one evaluation per epoch;
/// - at most [`VERIFY_PERMITS`] evaluations run at once (about 19 MiB each), and
///   one that cannot get a permit within [`VERIFY_PERMIT_WAIT`] is refused as
///   [`AdmissionError::Busy`], not queued.
///
/// [`AdmissionPolicy::check`] blocks while it evaluates. From async code run it
/// on a blocking thread, or call [`AdmissionPolicy::warm`] there first so the
/// later `check` is answered from the cache.
pub struct AdmissionPolicy {
    required_bits: u8,
    /// Optional publisher keys exempted from proof-of-work admission by an
    /// explicit trusted-voucher set (empty by default).
    voucher_exemptions: HashSet<[u8; 32]>,
    cache: Mutex<VerifyCache>,
    free_permits: Mutex<usize>,
    permit_freed: Condvar,
    counters: Counters,
}

impl fmt::Debug for AdmissionPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdmissionPolicy")
            .field("required_bits", &self.required_bits)
            .finish_non_exhaustive()
    }
}

struct Permit<'a>(&'a AdmissionPolicy);

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        *lock(&self.0.free_permits) += 1;
        self.0.permit_freed.notify_one();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl AdmissionPolicy {
    /// A policy that requires `required_bits` leading zero bits of a record that
    /// advertises a capability. More than [`MAX_DIFFICULTY_BITS`] is refused.
    /// With 0 it admits everything and looks at nothing.
    pub fn new(required_bits: u8) -> Result<Self, AdmissionError> {
        if required_bits > MAX_DIFFICULTY_BITS {
            return Err(AdmissionError::DifficultyTooHigh(required_bits));
        }
        Ok(Self {
            required_bits,
            voucher_exemptions: HashSet::new(),
            cache: Mutex::new(VerifyCache::default()),
            free_permits: Mutex::new(VERIFY_PERMITS),
            permit_freed: Condvar::new(),
            counters: Counters::default(),
        })
    }

    /// Exempt publishers holding any of `keys` (explicit trusted vouchers) from
    /// proof-of-work admission stamps.
    pub fn with_voucher_exemptions(mut self, keys: HashSet<[u8; 32]>) -> Self {
        self.voucher_exemptions = keys;
        self
    }

    /// True if `key` is explicitly exempted by a trusted voucher.
    pub fn is_voucher_exempt(&self, key: &[u8; 32]) -> bool {
        self.voucher_exemptions.contains(key)
    }

    /// The configured difficulty, in leading zero bits.
    pub fn required_bits(&self) -> u8 {
        self.required_bits
    }

    /// What this policy has verified, refused and evaluated.
    pub fn counts(&self) -> AdmissionCounts {
        let c = &self.counters;
        let mut refused = [0u64; 6];
        for (slot, counter) in refused.iter_mut().zip(&c.refused) {
            *slot = counter.load(Ordering::Relaxed);
        }
        AdmissionCounts {
            verified: c.verified.load(Ordering::Relaxed),
            refused,
            evaluations: c.evaluations.load(Ordering::Relaxed),
            cache_hits: c.cache_hits.load(Ordering::Relaxed),
        }
    }

    fn tally(&self, outcome: Result<(), AdmissionError>) -> Result<(), AdmissionError> {
        match &outcome {
            Ok(()) => {
                self.counters.verified.fetch_add(1, Ordering::Relaxed);
            }
            Err(error) => {
                let reason = error.reason();
                if let Some(index) = REFUSAL_REASONS.iter().position(|r| *r == reason) {
                    self.counters.refused[index].fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        outcome
    }

    fn judge(&self, bits: u8) -> Result<(), AdmissionError> {
        if bits >= self.required_bits {
            Ok(())
        } else {
            Err(AdmissionError::Insufficient {
                got: bits,
                need: self.required_bits,
            })
        }
    }

    /// Everything that can be decided without hashing.
    fn prepare(&self, record: &NameRecord, now_secs: u64) -> Result<Prepared, AdmissionError> {
        if self.required_bits == 0 || record.capabilities.is_empty() {
            return Ok(Prepared::NotRequired);
        }
        if let Some(key) = record.name.public_key() {
            if self.voucher_exemptions.contains(key) {
                return Ok(Prepared::NotRequired);
            }
        }
        let stamp = AdmissionStamp::from_record(record)?.ok_or(AdmissionError::Missing)?;
        let key = *record.name.public_key().ok_or(AdmissionError::NoKey)?;
        stamp.epoch_acceptable(now_secs)?;
        if let Some(bits) = lock(&self.cache).bits.get(&(key, stamp.epoch, stamp.nonce)) {
            self.counters.cache_hits.fetch_add(1, Ordering::Relaxed);
            return Ok(Prepared::Cached(*bits));
        }
        Ok(Prepared::Evaluate { key, stamp })
    }

    fn acquire(&self) -> Result<Permit<'_>, AdmissionError> {
        let free = lock(&self.free_permits);
        let (mut free, wait) = self
            .permit_freed
            .wait_timeout_while(free, VERIFY_PERMIT_WAIT, |free| *free == 0)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if wait.timed_out() && *free == 0 {
            return Err(AdmissionError::Busy);
        }
        *free -= 1;
        Ok(Permit(self))
    }

    /// One evaluation behind a permit, remembered.
    fn evaluate(&self, key: [u8; 32], stamp: AdmissionStamp) -> Result<u8, AdmissionError> {
        let _permit = self.acquire()?;
        // Another thread may have finished the same stamp while this one waited.
        if let Some(bits) = lock(&self.cache).bits.get(&(key, stamp.epoch, stamp.nonce)) {
            return Ok(*bits);
        }
        let bits = stamp.bits(&key)?;
        self.counters.evaluations.fetch_add(1, Ordering::Relaxed);
        lock(&self.cache).insert((key, stamp.epoch, stamp.nonce), bits);
        Ok(bits)
    }

    /// Whether `record` is admitted at the verifier's clock `now_secs`. Counted
    /// in [`AdmissionPolicy::counts`]. Blocks for one evaluation when the stamp
    /// is not in the cache.
    pub fn check(&self, record: &NameRecord, now_secs: u64) -> Result<(), AdmissionError> {
        match self.prepare(record, now_secs) {
            Ok(Prepared::NotRequired) => Ok(()),
            Ok(Prepared::Cached(bits)) => self.tally(self.judge(bits)),
            Ok(Prepared::Evaluate { key, stamp }) => {
                let outcome = self.evaluate(key, stamp).and_then(|bits| self.judge(bits));
                self.tally(outcome)
            }
            Err(error) => self.tally(Err(error)),
        }
    }

    /// [`AdmissionPolicy::check`] when it can be decided without an evaluation
    /// (not required, refused before hashing, or in the cache), else `None`.
    /// Never blocks: this is what async code asks first.
    pub fn check_cached(
        &self,
        record: &NameRecord,
        now_secs: u64,
    ) -> Option<Result<(), AdmissionError>> {
        match self.prepare(record, now_secs) {
            Ok(Prepared::NotRequired) => Some(Ok(())),
            Ok(Prepared::Cached(bits)) => Some(self.tally(self.judge(bits))),
            Ok(Prepared::Evaluate { .. }) => None,
            Err(error) => Some(self.tally(Err(error))),
        }
    }

    /// Whether `check` would have to run an evaluation for `record` (a stamp
    /// that is required, well formed, in the epoch window and not yet in the
    /// cache). Cheap and never blocks: async code asks this before moving to a
    /// blocking thread.
    pub fn needs_evaluation(&self, record: &NameRecord, now_secs: u64) -> bool {
        matches!(
            self.prepare(record, now_secs),
            Ok(Prepared::Evaluate { .. })
        )
    }

    /// The verdict of [`AdmissionPolicy::check`] without counting it: for a
    /// second look at a record already judged (before re-announcing it), so a
    /// record is not counted twice. Blocks like `check`.
    pub fn peek(&self, record: &NameRecord, now_secs: u64) -> Result<(), AdmissionError> {
        match self.prepare(record, now_secs)? {
            Prepared::NotRequired => Ok(()),
            Prepared::Cached(bits) => self.judge(bits),
            Prepared::Evaluate { key, stamp } => {
                let bits = self.evaluate(key, stamp)?;
                self.judge(bits)
            }
        }
    }

    /// Count a refusal made on the strength of [`AdmissionPolicy::peek`].
    pub fn count_refusal(&self, error: &AdmissionError) {
        let _ = self.tally(Err(error.clone()));
    }

    /// Run the evaluation `record` needs, if any, and remember it, without
    /// deciding: a later [`AdmissionPolicy::check`] is then answered from the
    /// cache. A record that is refused before hashing is left to `check` to
    /// count. `Err` only when the evaluation could not run ([`AdmissionError::Busy`]
    /// or a hash failure), which is counted here and which the caller should
    /// treat as a refusal. Blocking, like `check`.
    pub fn warm(&self, record: &NameRecord, now_secs: u64) -> Result<(), AdmissionError> {
        match self.prepare(record, now_secs) {
            Ok(Prepared::Evaluate { key, stamp }) => match self.evaluate(key, stamp) {
                Ok(_) => Ok(()),
                Err(error) => self.tally(Err(error)),
            },
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uri::SpineUri;
    use ed25519_dalek::SigningKey;
    use std::sync::OnceLock;

    /// The epoch every test stamp is mined for.
    const EPOCH: u64 = 20_000;

    fn key_bytes(seed: u8) -> [u8; 32] {
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    }

    fn record_for(seed: u8, capabilities: &[&str]) -> NameRecord {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let mut record =
            NameRecord::new(SpineUri::did(key.verifying_key().to_bytes()), 1, 1_000).unwrap();
        for term in capabilities {
            record = record.with_capability(*term);
        }
        record
    }

    /// One stamp of at least 2 bits for key 1, mined once for all the tests
    /// (about four evaluations at the real parameters).
    fn stamp_for_key_1() -> AdmissionStamp {
        static STAMP: OnceLock<AdmissionStamp> = OnceLock::new();
        *STAMP.get_or_init(|| {
            AdmissionStamp::mine(&key_bytes(1), EPOCH, 2, default_max_attempts(2)).unwrap()
        })
    }

    fn now_in(epoch: u64) -> u64 {
        epoch * EPOCH_SECS + 17
    }

    #[test]
    fn display_and_parse_round_trip() {
        for stamp in [
            AdmissionStamp { epoch: 0, nonce: 0 },
            AdmissionStamp {
                epoch: 20_000,
                nonce: 0xdead_beef,
            },
            AdmissionStamp {
                epoch: u64::MAX,
                nonce: u64::MAX,
            },
        ] {
            let text = stamp.to_string();
            assert!(text.len() <= MAX_STAMP_LEN);
            assert_eq!(AdmissionStamp::parse(&text), Ok(stamp), "{text}");
        }
        assert_eq!(
            AdmissionStamp {
                epoch: 7,
                nonce: 255
            }
            .to_string(),
            "v1:7:00000000000000ff"
        );
    }

    #[test]
    fn parse_is_strict() {
        let good = "v1:20000:00000000000000ff";
        assert!(AdmissionStamp::parse(good).is_ok());
        for bad in [
            "",
            "v2:20000:00000000000000ff",
            "V1:20000:00000000000000ff",
            " v1:20000:00000000000000ff",
            "v1:20000:00000000000000ff ",
            "v1: 20000:00000000000000ff",
            "v1:20000:00000000000000ff\n",
            "v1:+20000:00000000000000ff",
            "v1:-1:00000000000000ff",
            "v1:020000:00000000000000ff",
            "v1::00000000000000ff",
            "v1:2e4:00000000000000ff",
            "v1:20000:00000000000000FF",
            "v1:20000:0000000000000ff",
            "v1:20000:000000000000000ff",
            "v1:20000:0x000000000000ff",
            "v1:20000:00000000000000ff:extra",
            "v1:20000",
            "v1:18446744073709551616:00000000000000ff",
            "v1:99999999999999999999999:00000000000000ff",
        ] {
            assert!(AdmissionStamp::parse(bad).is_err(), "accepted {bad:?}");
        }
        assert!(AdmissionStamp::parse("v1:0:0000000000000000").is_ok());
    }

    #[test]
    fn mine_is_bounded_and_refuses_an_impossible_difficulty() {
        let key = key_bytes(9);
        assert_eq!(AdmissionStamp::mine(&key, EPOCH, 0, 5).unwrap().nonce, 0);
        assert!(AdmissionStamp::mine(&key, EPOCH, 1, 0).is_none());
        assert!(AdmissionStamp::mine(&key, EPOCH, MAX_DIFFICULTY_BITS + 1, 1_000).is_none());
        // 32 bits cannot be found in two attempts.
        assert!(AdmissionStamp::mine(&key, EPOCH, MAX_DIFFICULTY_BITS, 2).is_none());
    }

    /// The one test at the real parameters that mines and verifies end to end.
    #[test]
    fn a_mined_stamp_verifies_at_the_real_parameters() {
        let stamp = stamp_for_key_1();
        let key = key_bytes(1);
        assert!(stamp.bits(&key).unwrap() >= 2);
        let mut record = record_for(1, &["web.search"]);
        record = stamp.attach(record);
        check_admission(&record, now_in(EPOCH), 2).unwrap();
        check_admission(&record, now_in(EPOCH), 1).unwrap();
        assert_eq!(AdmissionStamp::from_record(&record), Ok(Some(stamp)));
    }

    #[test]
    fn a_stamp_for_one_key_fails_for_another() {
        let stamp = stamp_for_key_1();
        // Find a key the stamp earns under 2 bits for: any other key will do for
        // all but one in four, so look rather than hope.
        let other = (2u8..40)
            .find(|seed| stamp.bits(&key_bytes(*seed)).unwrap() < 2)
            .expect("a key the stamp does not serve");
        let record = stamp.attach(record_for(other, &["web.search"]));
        assert!(matches!(
            check_admission(&record, now_in(EPOCH), 2),
            Err(AdmissionError::Insufficient { need: 2, .. })
        ));
    }

    #[test]
    fn the_epoch_window_is_previous_current_and_next() {
        let stamp = stamp_for_key_1();
        let record = stamp.attach(record_for(1, &["web.search"]));
        // The same stamp read at the epoch it is for, the one after (a
        // publisher's day to re-mine), and the one before (clock skew).
        for epoch in [EPOCH - 1, EPOCH, EPOCH + 1] {
            check_admission(&record, now_in(epoch), 2).unwrap();
        }
        for epoch in [EPOCH - 2, EPOCH + 2] {
            assert!(
                matches!(
                    check_admission(&record, now_in(epoch), 2),
                    Err(AdmissionError::WrongEpoch { .. })
                ),
                "epoch {epoch}"
            );
        }
    }

    #[test]
    fn insufficient_work_reports_got_and_need() {
        let record = stamp_for_key_1().attach(record_for(1, &["web.search"]));
        match check_admission(&record, now_in(EPOCH), MAX_DIFFICULTY_BITS) {
            Err(AdmissionError::Insufficient { got, need }) => {
                assert!((2..MAX_DIFFICULTY_BITS).contains(&got));
                assert_eq!(need, MAX_DIFFICULTY_BITS);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_missing_or_malformed_stamp_is_refused_before_any_hash() {
        let bare = record_for(1, &["web.search"]);
        assert_eq!(
            check_admission(&bare, now_in(EPOCH), 1),
            Err(AdmissionError::Missing)
        );
        let broken = bare.clone().with_meta(ADMISSION_META_KEY, "v1:nope");
        assert!(matches!(
            check_admission(&broken, now_in(EPOCH), 1),
            Err(AdmissionError::Malformed(_))
        ));
        let policy = AdmissionPolicy::new(1).unwrap();
        assert_eq!(
            policy.check(&bare, now_in(EPOCH)),
            Err(AdmissionError::Missing)
        );
        assert!(policy.check(&broken, now_in(EPOCH)).is_err());
        let wrong_epoch = bare.with_meta(ADMISSION_META_KEY, "v1:5:0000000000000000");
        assert!(matches!(
            policy.check(&wrong_epoch, now_in(EPOCH)),
            Err(AdmissionError::WrongEpoch { .. })
        ));
        let counts = policy.counts();
        assert_eq!(counts.evaluations, 0, "none of these may hash");
        assert_eq!(counts.refused[0], 1); // missing
        assert_eq!(counts.refused[1], 1); // malformed
        assert_eq!(counts.refused[2], 1); // epoch
        assert_eq!(counts.verified, 0);
    }

    /// Off means off: nothing is looked at, a malformed stamp included.
    #[test]
    fn a_requirement_of_zero_admits_everything() {
        let broken = record_for(1, &["web.search"]).with_meta(ADMISSION_META_KEY, "garbage");
        check_admission(&broken, now_in(EPOCH), 0).unwrap();
        check_admission(&record_for(1, &["web.search"]), now_in(EPOCH), 0).unwrap();
        let policy = AdmissionPolicy::new(0).unwrap();
        policy.check(&broken, now_in(EPOCH)).unwrap();
        assert_eq!(policy.counts(), AdmissionCounts::default());
    }

    #[test]
    fn a_record_without_capabilities_needs_no_stamp_at_any_requirement() {
        let plain = record_for(1, &[]);
        check_admission(&plain, now_in(EPOCH), MAX_DIFFICULTY_BITS).unwrap();
        let broken = plain.with_meta(ADMISSION_META_KEY, "garbage");
        check_admission(&broken, now_in(EPOCH), MAX_DIFFICULTY_BITS).unwrap();
        AdmissionPolicy::new(MAX_DIFFICULTY_BITS)
            .unwrap()
            .check(&broken, now_in(EPOCH))
            .unwrap();
    }

    #[test]
    fn a_requirement_above_the_maximum_is_refused() {
        assert_eq!(
            AdmissionPolicy::new(MAX_DIFFICULTY_BITS + 1).unwrap_err(),
            AdmissionError::DifficultyTooHigh(MAX_DIFFICULTY_BITS + 1)
        );
        assert!(AdmissionPolicy::new(MAX_DIFFICULTY_BITS).is_ok());
        assert_eq!(
            check_admission(&record_for(1, &[]), 0, MAX_DIFFICULTY_BITS + 1),
            Err(AdmissionError::DifficultyTooHigh(MAX_DIFFICULTY_BITS + 1))
        );
    }

    #[test]
    fn a_verified_stamp_is_evaluated_once_per_policy() {
        let policy = AdmissionPolicy::new(2).unwrap();
        let stamp = stamp_for_key_1();
        // A renewal is another record under the same key, epoch and nonce.
        let first = stamp.attach(record_for(1, &["web.search"]));
        let mut renewal = first.clone();
        renewal.seq = 2;
        policy.check(&first, now_in(EPOCH)).unwrap();
        policy.check(&renewal, now_in(EPOCH)).unwrap();
        policy.check(&renewal, now_in(EPOCH + 1)).unwrap();
        let counts = policy.counts();
        assert_eq!(counts.evaluations, 1);
        assert_eq!(counts.cache_hits, 2);
        assert_eq!(counts.verified, 3);
        // Warming then checking is one evaluation too.
        let other = AdmissionPolicy::new(2).unwrap();
        other.warm(&first, now_in(EPOCH)).unwrap();
        assert!(other.check_cached(&first, now_in(EPOCH)).unwrap().is_ok());
        assert_eq!(other.counts().evaluations, 1);
    }

    #[test]
    fn the_cache_forgets_the_oldest_first() {
        let mut cache = VerifyCache::default();
        for nonce in 0..(VERIFY_CACHE_CAPACITY as u64 + 10) {
            cache.insert(([0; 32], 1, nonce), 3);
        }
        assert_eq!(cache.bits.len(), VERIFY_CACHE_CAPACITY);
        assert!(!cache.bits.contains_key(&([0; 32], 1, 0)));
        assert!(cache
            .bits
            .contains_key(&([0; 32], 1, VERIFY_CACHE_CAPACITY as u64 + 9)));
    }

    #[test]
    fn ensure_stamp_keeps_a_good_stamp_and_mines_a_missing_one() {
        let now = now_in(EPOCH);
        let mut good = stamp_for_key_1().attach(record_for(1, &["web.search"]));
        assert_eq!(ensure_stamp(&mut good, now, 2), Ok(false));
        let mut none = record_for(1, &[]);
        assert_eq!(ensure_stamp(&mut none, now, 2), Ok(false));
        assert!(!none.meta.contains_key(ADMISSION_META_KEY));
        let mut stale =
            record_for(1, &["web.search"]).with_meta(ADMISSION_META_KEY, stamp_text(EPOCH - 5, 0));
        assert_eq!(ensure_stamp(&mut stale, now, 1), Ok(true));
        check_admission(&stale, now, 1).unwrap();
    }

    fn stamp_text(epoch: u64, nonce: u64) -> String {
        AdmissionStamp { epoch, nonce }.to_string()
    }

    #[test]
    fn voucher_exemption_admits_exempt_key_without_stamp_but_requires_stamp_for_others() {
        let now = now_in(EPOCH);
        let exempt_rec = record_for(1, &["web.search"]);
        let other_rec = record_for(2, &["web.search"]);
        let exempt_key = *exempt_rec.name.public_key().unwrap();

        let mut exempt = HashSet::new();
        exempt.insert(exempt_key);
        let policy = AdmissionPolicy::new(8)
            .unwrap()
            .with_voucher_exemptions(exempt);

        assert!(policy.is_voucher_exempt(&exempt_key));
        assert_eq!(policy.check(&exempt_rec, now), Ok(()));
        assert_eq!(policy.check(&other_rec, now), Err(AdmissionError::Missing));
    }
}
