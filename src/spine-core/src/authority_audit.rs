//! The node side of the authority carrier, in its three modes: `off`, `audit`
//! and `required` (`docs/spec/00-wire.md` 8.5, 8.6;
//! `docs/spec/00-wire-revision.md` C1.4, C3, C5).
//!
//! A node answers two kinds of request frame. A plain `REQUEST` carries a
//! command and no authority. An `AUTH_REQUEST` carries a command, a grant
//! chain and a signed invocation. What the node does with each depends on its
//! mode:
//!
//! | Mode | `REQUEST` | `AUTH_REQUEST` |
//! | --- | --- | --- |
//! | `off` | runs | `authority_not_enabled`; does not run |
//! | `audit` | runs; logged and counted as presenting no authority | the gate runs; the command runs **whatever the verdict**; the verdict is logged and counted and the client is not told it; a `RECEIPT` is sent when the gate authorised it |
//! | `required` | `authority_required`; does not run | the gate runs; a refusal is `authority_step_N` and the command does not run |
//!
//! The table is written once, in [`decide`], for all three modes. In `audit`
//! the node enforces nothing, so a client that reads
//! `HELLO_ACK.authority = "audit"` must not believe it is protected by limits
//! or grants; that is the one thing this mode does not promise. In `required`
//! a plain `REQUEST` is refused before its body is read
//! ([`AuthorityNode::refuse_plain_if_required`]), so it has no effect at all:
//! no session, no rate-limit charge beyond the frame itself, no log line.
//!
//! What the gate records is the same in `audit` as in `required`: the nonce
//! and the charge of an authorised invocation are written to the ledger before
//! the command runs, so limits and replay protection behave the same; a
//! refusal changes nothing. In `audit` a charge that the ledger refuses (a
//! limit reached, a replayed nonce) is a refusal like any other: it is counted,
//! logged and not enforced. A crash after the charge and before the command
//! leaves the call charged and not run, the safe side.
//!
//! # What is pure
//!
//! [`decide`] is a pure function of the mode, the kind of frame and the gate's
//! verdict. [`AuthorityNode`] adds the gate, the node key, the counters and the
//! log; it never reads the clock (the caller passes `now`).

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ed25519_dalek::SigningKey;
use spine_authority::{Invocation, PublicKey, RevocationBounds};
use spine_protocol::auth::{result_digest, AuthRequest};
use spine_protocol::body::{
    ERR_AUTHORITY_NOT_ENABLED, ERR_AUTHORITY_REQUIRED, ERR_AUTHORITY_STEP_1, ERR_AUTHORITY_STEP_10,
    ERR_AUTHORITY_STEP_11, ERR_AUTHORITY_STEP_2, ERR_AUTHORITY_STEP_3, ERR_AUTHORITY_STEP_4,
    ERR_AUTHORITY_STEP_5, ERR_AUTHORITY_STEP_6, ERR_AUTHORITY_STEP_7, ERR_AUTHORITY_STEP_8,
    ERR_AUTHORITY_STEP_9,
};
use spine_protocol::hello::AuthorityMode;
use spine_protocol::BrowserCommand;
use spine_storage::StorageBackend;
use tracing::{error, info, warn};

use crate::authority::{
    classify, AuthorityGate, Authorized, GateSettings, Refusal, RefusalCause, Requirement,
};
use crate::authority_ledger::ReceiptStore;
use crate::operations::AuthorityCounts;

/// The wire code of each gate step, indexed by step number minus one.
const STEP_CODES: [&str; 11] = [
    ERR_AUTHORITY_STEP_1,
    ERR_AUTHORITY_STEP_2,
    ERR_AUTHORITY_STEP_3,
    ERR_AUTHORITY_STEP_4,
    ERR_AUTHORITY_STEP_5,
    ERR_AUTHORITY_STEP_6,
    ERR_AUTHORITY_STEP_7,
    ERR_AUTHORITY_STEP_8,
    ERR_AUTHORITY_STEP_9,
    ERR_AUTHORITY_STEP_10,
    ERR_AUTHORITY_STEP_11,
];

/// The fixed text of each step's error. It names the step and nothing else
/// (`docs/spec/03-authority.md` P31).
const STEP_MESSAGES: [&str; 11] = [
    "authority refused at step 1",
    "authority refused at step 2",
    "authority refused at step 3",
    "authority refused at step 4",
    "authority refused at step 5",
    "authority refused at step 6",
    "authority refused at step 7",
    "authority refused at step 8",
    "authority refused at step 9",
    "authority refused at step 10",
    "authority refused at step 11",
];

/// The wire code for a refusal at `step` (1 to 11). A number outside that
/// range is reported as step 11 rather than not at all: a refusal never
/// becomes an acceptance.
pub fn step_code(step: u8) -> &'static str {
    let index = usize::from(step.clamp(1, 11)) - 1;
    STEP_CODES[index]
}

fn step_message(step: u8) -> &'static str {
    let index = usize::from(step.clamp(1, 11)) - 1;
    STEP_MESSAGES[index]
}

/// Which request frame a command arrived in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// `REQUEST`: a command and no authority.
    Request,
    /// `AUTH_REQUEST`: a command, a chain and an invocation.
    AuthRequest,
}

/// What the gate said about an `AUTH_REQUEST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateVerdict {
    /// Chain, invocation and command agree, and the charge was recorded.
    Authorised,
    /// The gate refused at this step (1 to 11); nothing was recorded.
    Refused(u8),
}

/// What happened to one request, for the counters and the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A plain `REQUEST` in mode `off`: nothing to record.
    Plain,
    /// A plain `REQUEST` in mode `audit` ran with no authority presented.
    Unauthenticated,
    /// An `AUTH_REQUEST` in mode `off`.
    NotEnabled,
    /// A plain `REQUEST` in mode `required`.
    AuthorityRequired,
    /// The gate authorised an `AUTH_REQUEST`.
    Authorised,
    /// The gate refused an `AUTH_REQUEST` at this step.
    Refused(u8),
}

/// What the node does with one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    /// Whether the command runs.
    pub run: bool,
    /// The error code to answer with instead of running the command, and the
    /// fixed text that goes with it. `None` when the command runs.
    pub refuse_with: Option<(&'static str, &'static str)>,
    /// Whether a `RECEIPT` follows once the command has run.
    pub receipt: bool,
    /// What to record.
    pub outcome: Outcome,
}

/// Reloads the revocations every `node.reload_interval()` on a blocking thread,
/// for as long as the runtime lives. `None` when the node has no revocation
/// source. A failed reload is counted and logged by
/// [`AuthorityNode::reload_revocations`] and tried again at the next tick.
pub fn spawn_revocation_reload(node: Arc<AuthorityNode>) -> Option<tokio::task::JoinHandle<()>> {
    let every = node.reload_interval()?;
    Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick is immediate and the source was read a moment ago.
        tick.tick().await;
        loop {
            tick.tick().await;
            let node = node.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = node.reload_revocations(crate::authority_files::unix_now());
            })
            .await;
        }
    }))
}

/// Whether the gate must be asked about a request: an `AUTH_REQUEST` in any
/// mode but `off`.
pub fn needs_gate(mode: AuthorityMode, kind: FrameKind) -> bool {
    kind == FrameKind::AuthRequest && mode != AuthorityMode::Off
}

/// The mode table (C1.4): what the node does with a request of `kind` in
/// `mode`, given the gate's verdict where [`needs_gate`] says it was asked.
///
/// A verdict that is missing where it was needed counts as a refusal at step
/// 11, so a gap in the caller can only make the node stricter.
pub fn decide(mode: AuthorityMode, kind: FrameKind, verdict: Option<GateVerdict>) -> Plan {
    let run = |outcome| Plan {
        run: true,
        refuse_with: None,
        receipt: false,
        outcome,
    };
    let refuse = |code, message, outcome| Plan {
        run: false,
        refuse_with: Some((code, message)),
        receipt: false,
        outcome,
    };
    match (mode, kind) {
        (AuthorityMode::Off, FrameKind::Request) => run(Outcome::Plain),
        (AuthorityMode::Off, FrameKind::AuthRequest) => refuse(
            ERR_AUTHORITY_NOT_ENABLED,
            "this node does not take authority requests",
            Outcome::NotEnabled,
        ),
        (AuthorityMode::Audit, FrameKind::Request) => run(Outcome::Unauthenticated),
        (AuthorityMode::Required, FrameKind::Request) => refuse(
            ERR_AUTHORITY_REQUIRED,
            "this node requires authority for every request",
            Outcome::AuthorityRequired,
        ),
        (AuthorityMode::Audit, FrameKind::AuthRequest) => {
            match verdict.unwrap_or(GateVerdict::Refused(11)) {
                GateVerdict::Authorised => Plan {
                    receipt: true,
                    ..run(Outcome::Authorised)
                },
                // The verdict is the node's to log, not the client's to see.
                GateVerdict::Refused(step) => run(Outcome::Refused(step)),
            }
        }
        (AuthorityMode::Required, FrameKind::AuthRequest) => {
            match verdict.unwrap_or(GateVerdict::Refused(11)) {
                GateVerdict::Authorised => Plan {
                    receipt: true,
                    ..run(Outcome::Authorised)
                },
                GateVerdict::Refused(step) => {
                    refuse(step_code(step), step_message(step), Outcome::Refused(step))
                }
            }
        }
    }
}

/// What the daemon must do with a request, after the gate has been asked.
#[derive(Debug)]
pub enum Admission {
    /// Answer with this error code and text; the command does not run.
    Refuse {
        code: &'static str,
        message: &'static str,
    },
    /// Run the command. `Some` when the gate authorised it: the daemon issues
    /// the receipt from it once the command has been answered.
    Run(Option<Box<Authorized>>),
}

/// Whether an `AUTH_REQUEST` may be judged at all on the transport it arrived
/// on (`docs/design/invocation-binding.md` section 4).
///
/// An invocation's `session` covers the transport's channel binding. Where the
/// transport gives none, a party in the path holds the same value as the
/// client, so in mode `required` such a connection is served only from a
/// loopback address or when the operator set
/// `authority.allow_unbound_transport`. Modes `off` and `audit` enforce
/// nothing and are not affected.
pub fn transport_admits_authority(
    mode: AuthorityMode,
    channel_bound: bool,
    loopback: bool,
    allow_unbound: bool,
) -> bool {
    mode != AuthorityMode::Required || channel_bound || loopback || allow_unbound
}

/// What the gate needs to know about the connection an `AUTH_REQUEST` came on.
#[derive(Debug, Clone, Copy)]
pub struct AuthContext {
    /// The key the connection proved with `IDENTIFY`, if it did.
    pub identity: Option<[u8; 32]>,
    /// The `session` an invocation on this connection must carry
    /// (`spine_protocol::identify::session_value`).
    pub session: [u8; 32],
    /// The node's clock, Unix seconds.
    pub now: u64,
}

/// The settings of an audit node that come from configuration.
#[derive(Debug, Clone)]
pub struct AuditSettings {
    /// Keys accepted as the root of a chain besides the node's own.
    pub trusted_roots: Vec<PublicKey>,
    /// `authority.skew_secs`.
    pub skew_secs: u64,
    /// `authority.max_invocation_age_secs`.
    pub max_invocation_age_secs: u64,
}

#[derive(Debug, Default)]
struct Tally {
    authorised: AtomicU64,
    refused: [AtomicU64; 11],
    unauthenticated: AtomicU64,
    not_enabled: AtomicU64,
    malformed: AtomicU64,
    rate_limited: AtomicU64,
    receipts: AtomicU64,
    receipt_failures: AtomicU64,
    required_refused: AtomicU64,
    log_suppressed: AtomicU64,
    revocation_records: AtomicU64,
    revocation_reload_failures: AtomicU64,
    revocation_as_of: AtomicU64,
}

/// Most lines the authority verdict log writes in one second. Anything over is
/// counted (`spine_authority_log_lines_suppressed_total`) and not written, so a
/// flood of refused requests cannot fill the node's disk with log lines.
pub const LOG_LINES_PER_SECOND: u32 = 20;

/// A one-second window of log lines.
#[derive(Debug, Default)]
struct LogBudget {
    window: Mutex<(u64, u32)>,
}

impl LogBudget {
    /// Whether one more line may be written in the second `now`.
    fn allow(&self, now: u64) -> bool {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        if window.0 != now {
            *window = (now, 0);
        }
        if window.1 < LOG_LINES_PER_SECOND {
            window.1 += 1;
            true
        } else {
            false
        }
    }
}

/// Where a node reads its revocations from and how stale they may get
/// (`docs/spec/03-authority.md`, "Revocation source").
#[derive(Debug, Clone)]
pub struct RevocationSettings {
    /// A file of revocations, or a directory of `.rev` files
    /// ([`crate::authority_files::load_revocations`]). May be empty when
    /// `feed_name` supplies revocations through Layer 2.
    pub path: PathBuf,
    /// How often the daemon reads it again, in seconds.
    pub reload_secs: u64,
    /// Default staleness bound for all three effect classes when `bounds` is
    /// `None`, in seconds.
    pub max_age_secs: u64,
    /// Optional per-effect-class staleness bounds overriding `max_age_secs`.
    pub bounds: Option<RevocationBounds>,
    /// Optional Layer 2 `spine://did:.../` name carrying a signed
    /// [`crate::authority_files::RevocationFeedBundle`].
    pub feed_name: Option<String>,
}

impl RevocationSettings {
    /// Effective per-effect-class staleness bounds.
    pub fn effective_bounds(&self) -> RevocationBounds {
        self.bounds.unwrap_or(RevocationBounds {
            read: self.max_age_secs,
            reversible: self.max_age_secs,
            irreversible: self.max_age_secs,
        })
    }
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

fn read(counter: &AtomicU64) -> u64 {
    counter.load(Ordering::Relaxed)
}

/// An identity for the log: the key in hex, or `anonymous`. Never a metric
/// label.
fn who(identity: Option<[u8; 32]>) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    match identity {
        Some(key) => {
            let mut text = String::with_capacity(64);
            for byte in key {
                text.push(char::from(DIGITS[usize::from(byte >> 4)]));
                text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
            }
            text
        }
        None => "anonymous".to_string(),
    }
}

/// The node's authority state: the mode, the gate and the node key (in mode
/// `audit`), optional durable receipt store, and the counters.
pub struct AuthorityNode {
    mode: AuthorityMode,
    gate: Option<AuthorityGate>,
    signer: Option<SigningKey>,
    revocations: Option<RevocationSettings>,
    receipts: Option<Mutex<ReceiptStore>>,
    log_budget: LogBudget,
    tally: Tally,
}

impl fmt::Debug for AuthorityNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorityNode")
            .field("mode", &self.mode)
            .field("gate", &self.gate.is_some())
            .finish_non_exhaustive()
    }
}

impl AuthorityNode {
    /// A node in mode `off`: no gate, no key.
    pub fn off() -> AuthorityNode {
        AuthorityNode {
            mode: AuthorityMode::Off,
            gate: None,
            signer: None,
            revocations: None,
            receipts: None,
            log_budget: LogBudget::default(),
            tally: Tally::default(),
        }
    }

    /// A node in mode `audit`. `signer` is the node's key: it is the recipient
    /// every invocation must name, a trusted root, and the key that signs
    /// receipts. `backend`, when there is one, makes the usage ledger survive a
    /// restart (see [`crate::authority_ledger`]); `None` keeps it in memory.
    /// `now` is the node's clock.
    pub fn audit(
        settings: &AuditSettings,
        signer: SigningKey,
        backend: Option<Arc<dyn StorageBackend>>,
        now: u64,
    ) -> anyhow::Result<AuthorityNode> {
        AuthorityNode::build(AuthorityMode::Audit, settings, signer, backend, now)
    }

    /// A node in mode `required`: a command runs only with a grant chain and
    /// invocation the gate accepts. The usage ledger is durable (`backend` is
    /// not optional: a ledger that a restart empties would let a spent nonce
    /// be replayed and reset every limit), and the revocations at
    /// `revocations.path` are read once before this returns; if that first
    /// read fails the node is not built, so a node never runs on a revocation
    /// source it has never been able to read. The caller starts the periodic
    /// reload ([`spawn_revocation_reload`]).
    pub fn required(
        settings: &AuditSettings,
        signer: SigningKey,
        backend: Arc<dyn StorageBackend>,
        revocations: RevocationSettings,
        now: u64,
    ) -> anyhow::Result<AuthorityNode> {
        let mut node = AuthorityNode::build(
            AuthorityMode::Required,
            settings,
            signer,
            Some(backend),
            now,
        )?;
        node.attach_revocations(revocations, now)?;
        Ok(node)
    }

    /// Takes revocations from `revocations.path`, which is read now, and sets
    /// the staleness bound to `revocations.max_age_secs` for every effect
    /// class. An unreadable source is an error, and then the node must not be
    /// used.
    pub fn attach_revocations(
        &mut self,
        revocations: RevocationSettings,
        now: u64,
    ) -> anyhow::Result<()> {
        let gate = self
            .gate
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("a node in mode off has no gate to take revocations"))?;
        gate.set_revocation_bounds(revocations.effective_bounds());
        let path = revocations.path.clone();
        let has_path = !path.as_os_str().is_empty();
        let has_feed = revocations
            .feed_name
            .as_deref()
            .is_some_and(|name| !name.is_empty());
        anyhow::ensure!(
            has_path || has_feed,
            "attach_revocations needs either a local revocations_path or a Layer 2 revocations_feed_name"
        );
        gate.set_revocation_sources(has_path, has_feed);
        self.revocations = Some(revocations);
        if has_path {
            self.reload_revocations(now).map(|_| ()).map_err(|e| {
                anyhow::anyhow!(
                    "the revocations at {} could not be read at start-up ({e:#}); \
                     a node does not run on a revocation source it has never read",
                    path.display()
                )
            })?;
        }
        Ok(())
    }

    fn build(
        mode: AuthorityMode,
        settings: &AuditSettings,
        signer: SigningKey,
        backend: Option<Arc<dyn StorageBackend>>,
        now: u64,
    ) -> anyhow::Result<AuthorityNode> {
        let recipient: PublicKey = signer.verifying_key().to_bytes();
        let mut roots: Vec<PublicKey> = vec![recipient];
        for key in &settings.trusted_roots {
            if !roots.contains(key) {
                roots.push(*key);
            }
        }
        let gate_settings = GateSettings {
            skew_secs: settings.skew_secs,
            max_invocation_age_secs: settings.max_invocation_age_secs,
            ..GateSettings::default()
        };
        let (gate, receipts) = match backend {
            Some(backend) => {
                let receipt_store = ReceiptStore::open(backend.clone())
                    .map_err(|e| anyhow::anyhow!("opening the authority receipt store: {e}"))?;
                let gate =
                    AuthorityGate::new_durable(recipient, roots, gate_settings, backend, now)
                        .map_err(|e| anyhow::anyhow!("opening the authority usage ledger: {e}"))?;
                (gate, Some(Mutex::new(receipt_store)))
            }
            None => (AuthorityGate::new(recipient, roots, gate_settings), None),
        };
        let node = AuthorityNode {
            mode,
            gate: Some(gate),
            signer: Some(signer),
            revocations: None,
            receipts,
            log_budget: LogBudget::default(),
            tally: Tally::default(),
        };
        node.warn_if_floor_ahead(now);
        Ok(node)
    }

    /// How many seconds the usage ledger's low-water mark is ahead of `now`;
    /// 0 when it is not, and for a node without a gate.
    pub fn floor_ahead_secs(&self, now: u64) -> u64 {
        self.gate
            .as_ref()
            .map_or(0, |gate| gate.low_water().saturating_sub(now))
    }

    /// Logs a warning when the low-water mark is ahead of `now` by more than
    /// the maximum invocation age: from then on every invocation is refused
    /// until the clock reaches the mark. Returns how far ahead the mark is.
    /// Called once the stored mark has been restored, at start-up.
    pub fn warn_if_floor_ahead(&self, now: u64) -> u64 {
        let ahead = self.floor_ahead_secs(now);
        let limit = self
            .gate
            .as_ref()
            .map_or(0, AuthorityGate::max_invocation_age_secs);
        if ahead > limit {
            warn!(
                "authority: the ledger's low-water mark is {ahead} s ahead of the clock (more \
                 than the {limit} s maximum invocation age), so every invocation is refused \
                 until the clock reaches it. If the clock was stepped forward and corrected, \
                 stop the node and run `spine authority reset-floor`"
            );
        }
        ahead
    }

    /// Reads the revocation source again and takes in what it holds. `now` is
    /// the node's clock; it becomes the time the data is complete as of only if
    /// the whole read succeeds. A failure (a file that cannot be read or does
    /// not verify, a bound passed) changes nothing, is counted and logged, and
    /// leaves the last good data in place; the data then ages until the
    /// staleness bound refuses every command at step 8. Returns the number of
    /// records held.
    pub fn reload_revocations(&self, now: u64) -> anyhow::Result<usize> {
        let (Some(source), Some(gate)) = (self.revocations.as_ref(), self.gate.as_ref()) else {
            return Ok(0);
        };
        if source.path.as_os_str().is_empty() {
            return Ok(gate.revocation_record_count());
        }
        let loaded = crate::authority_files::load_revocations(&source.path).and_then(|records| {
            gate.add_revocation_records(records, now)
                .map_err(|e| anyhow::anyhow!("the revocations are refused: {e}"))
        });
        match loaded {
            Ok(held) => {
                self.tally
                    .revocation_records
                    .store(held as u64, Ordering::Relaxed);
                self.tally.revocation_as_of.store(now, Ordering::Relaxed);
                Ok(held)
            }
            Err(error) => {
                bump(&self.tally.revocation_reload_failures);
                if self.log_budget.allow(now) {
                    error!(
                        "authority: the revocations could not be reloaded, the last good data stays \
                         and ages ({error:#})"
                    );
                } else {
                    bump(&self.tally.log_suppressed);
                }
                Err(error)
            }
        }
    }

    /// Verifies and applies a Layer 2 [`crate::authority_files::RevocationFeedBundle`]
    /// published under `publisher`'s key. Updates the gate's completeness
    /// timestamp to `head.as_of` (never `now`) and enforces monotonic feed
    /// sequence numbers.
    pub fn apply_revocation_feed_bundle(
        &self,
        publisher: PublicKey,
        bundle_bytes: &[u8],
        now: u64,
    ) -> anyhow::Result<usize> {
        let Some(gate) = self.gate.as_ref() else {
            return Ok(0);
        };
        let loaded = crate::authority_files::decode_revocation_feed_bundle(bundle_bytes).and_then(
            |(head, revocations)| {
                gate.load_revocation_feed(&head, revocations, publisher, now)
                    .map_err(|e| anyhow::anyhow!("revocation feed rejected: {e}"))
            },
        );
        match loaded {
            Ok((held, head_as_of)) => {
                self.tally
                    .revocation_records
                    .store(held as u64, Ordering::Relaxed);
                let prev = self.tally.revocation_as_of.load(Ordering::Relaxed);
                self.tally
                    .revocation_as_of
                    .store(prev.max(head_as_of), Ordering::Relaxed);
                Ok(held)
            }
            Err(error) => {
                bump(&self.tally.revocation_reload_failures);
                if self.log_budget.allow(now) {
                    error!(
                        "authority: Layer 2 revocation feed could not be applied, last good data \
                         stays and ages ({error:#})"
                    );
                } else {
                    bump(&self.tally.log_suppressed);
                }
                Err(error)
            }
        }
    }

    /// Configured Layer 2 revocation feed name, if any.
    pub fn revocations_feed_name(&self) -> Option<&str> {
        self.revocations
            .as_ref()
            .and_then(|s| s.feed_name.as_deref())
            .filter(|s| !s.is_empty())
    }

    /// Issues a single-user self-root grant chain for this node's own key at
    /// `path` if the file does not already exist (with `0600` permissions on
    /// Unix). Returns `Ok(true)` if a new file was written, `Ok(false)` if it
    /// already existed or authority is off.
    pub fn ensure_self_root(
        &self,
        path: &std::path::Path,
        ttl_secs: u64,
        now: u64,
    ) -> anyhow::Result<bool> {
        let Some(signer) = self.signer.as_ref() else {
            return Ok(false);
        };
        if path.exists() {
            return Ok(false);
        }
        let audience = signer.verifying_key().to_bytes();
        let grant = AuthorityGate::issue_self_root(signer, audience, now, ttl_secs, rand::random())
            .map_err(|e| anyhow::anyhow!("issuing single-user self-root grant: {e}"))?;
        let bytes = grant
            .encode()
            .map_err(|e| anyhow::anyhow!("encoding single-user self-root grant: {e}"))?;
        crate::authority_files::create_file(
            path,
            &crate::authority_files::chain_text(std::slice::from_ref(&bytes)),
            true,
        )?;
        info!(
            path = %path.display(),
            ttl_secs,
            "authority: issued single-user self-root grant chain for node key"
        );
        Ok(true)
    }

    /// How often the daemon reloads the revocations, when there is a source.
    pub fn reload_interval(&self) -> Option<Duration> {
        self.revocations
            .as_ref()
            .map(|source| Duration::from_secs(source.reload_secs.max(1)))
    }

    /// One line for the log at start-up: the mode, and what is and is not
    /// mediated by it.
    pub fn startup_summary(&self) -> String {
        match self.mode {
            AuthorityMode::Off => "authority mode off: nothing is checked; every client that can \
                connect to this node has operator-level access"
                .to_string(),
            AuthorityMode::Audit => "authority mode audit: an AUTH_REQUEST is checked and the \
                verdict logged and counted, nothing is enforced; every client that can connect \
                still has operator-level access"
                .to_string(),
            AuthorityMode::Required => {
                let source = self.revocations.as_ref().map_or_else(
                    || "none".to_string(),
                    |s| {
                        let bounds = s.effective_bounds();
                        let origin = match (
                            !s.path.as_os_str().is_empty(),
                            s.feed_name.as_deref().filter(|n| !n.is_empty()),
                        ) {
                            (true, Some(feed)) => format!("{} + feed {}", s.path.display(), feed),
                            (true, None) => s.path.display().to_string(),
                            (false, Some(feed)) => format!("feed {feed}"),
                            (false, None) => "none".to_string(),
                        };
                        format!(
                            "{origin} (reloaded every {} s, staleness bounds read={} s / \
                             reversible={} s / irreversible={} s)",
                            s.reload_secs, bounds.read, bounds.reversible, bounds.irreversible
                        )
                    },
                );
                format!(
                    "authority mode required: every command needs a verified grant chain and \
                     invocation. Mediated: all 21 commands on the native TCP, WebSocket and QUIC \
                     listeners and authority-governed mesh task RPCs. Refused: plain requests, \
                     unauthenticated mesh task calls, execute_binary programs that declare \
                     network, storage or search. Not mediated: the metrics and health listener \
                     (read-only, runs no command) and the mesh name protocol (signed records, \
                     bounded cache). Revocations: {source}"
                )
            }
        }
    }

    /// The mode this node reports in `HELLO_ACK.authority`.
    pub fn mode(&self) -> AuthorityMode {
        self.mode
    }

    /// The node's public key, when it has a gate.
    pub fn node_key(&self) -> Option<PublicKey> {
        self.gate.as_ref().map(AuthorityGate::recipient)
    }

    /// The counters, for `/metrics`.
    pub fn counts(&self) -> AuthorityCounts {
        let t = &self.tally;
        let mut refused = [0u64; 11];
        for (slot, counter) in refused.iter_mut().zip(t.refused.iter()) {
            *slot = read(counter);
        }
        AuthorityCounts {
            enforcing: self.mode == AuthorityMode::Required,
            required_refused: read(&t.required_refused),
            log_suppressed: read(&t.log_suppressed),
            revocation_records: read(&t.revocation_records),
            revocation_reload_failures: read(&t.revocation_reload_failures),
            revocation_as_of: read(&t.revocation_as_of),
            floor_ahead_seconds: self.floor_ahead_secs(crate::authority_files::unix_now()),
            authorised: read(&t.authorised),
            refused,
            unauthenticated: read(&t.unauthenticated),
            not_enabled: read(&t.not_enabled),
            malformed: read(&t.malformed),
            rate_limited: read(&t.rate_limited),
            receipts: read(&t.receipts),
            receipt_failures: read(&t.receipt_failures),
        }
    }

    fn record(&self, outcome: Outcome) {
        let t = &self.tally;
        match outcome {
            Outcome::Plain => {}
            Outcome::AuthorityRequired => bump(&t.required_refused),
            Outcome::Unauthenticated => bump(&t.unauthenticated),
            Outcome::NotEnabled => bump(&t.not_enabled),
            Outcome::Authorised => bump(&t.authorised),
            Outcome::Refused(step) => {
                let index = usize::from(step.clamp(1, 11)) - 1;
                bump(&t.refused[index]);
            }
        }
    }

    /// In mode `off` an `AUTH_REQUEST` is refused before its body is read:
    /// `Some(Admission::Refuse)`, counted. In any other mode `None`, and the
    /// caller goes on to read the body.
    pub fn refuse_if_off(&self) -> Option<Admission> {
        if needs_gate(self.mode, FrameKind::AuthRequest) {
            return None;
        }
        let plan = decide(self.mode, FrameKind::AuthRequest, None);
        self.record(plan.outcome);
        plan.refuse_with
            .map(|(code, message)| Admission::Refuse { code, message })
    }

    /// An `AUTH_REQUEST` body that was refused before the gate (it was not
    /// `{auth, command}`, or its command did not decode).
    pub fn note_malformed(&self) {
        bump(&self.tally.malformed);
    }

    /// An `AUTH_REQUEST` that the connection's rate limit refused before the
    /// gate: it consumed no nonce and may be sent again.
    pub fn note_rate_limited(&self) {
        bump(&self.tally.rate_limited);
    }

    /// In mode `required` a plain `REQUEST` is refused before its body is read:
    /// `Some(Admission::Refuse)` and a count, and nothing else happens (no
    /// decoding, no session, no rate-limit charge, no log line). In any other
    /// mode `None`.
    pub fn refuse_plain_if_required(&self) -> Option<Admission> {
        if self.mode != AuthorityMode::Required {
            return None;
        }
        let plan = decide(self.mode, FrameKind::Request, None);
        self.record(plan.outcome);
        plan.refuse_with
            .map(|(code, message)| Admission::Refuse { code, message })
    }

    /// What the node does with a plain `REQUEST` carrying `command`.
    pub fn admit_plain(&self, command: &BrowserCommand, identity: Option<[u8; 32]>) -> Admission {
        let plan = decide(self.mode, FrameKind::Request, None);
        self.record(plan.outcome);
        if plan.outcome == Outcome::Unauthenticated {
            if !self.log_budget.allow(crate::authority_files::unix_now()) {
                bump(&self.tally.log_suppressed);
                return Admission::Run(None);
            }
            let need = classify(command);
            info!(
                identity = %who(identity),
                action = ?need.action,
                effect = ?need.effect,
                area = %need.node_path.join("/"),
                "authority audit: a command ran with no authority presented"
            );
        }
        match plan.refuse_with {
            Some((code, message)) => Admission::Refuse { code, message },
            None => Admission::Run(None),
        }
    }

    /// What the node does with an `AUTH_REQUEST` whose body decoded and whose
    /// rate limit allowed it.
    ///
    /// In mode `off` this does not touch the gate. Otherwise it runs, in
    /// order: the identity rule (C3.5 step 4: a connection that proved a key
    /// carries only invocations by that key, refused at step 9 without
    /// consuming a nonce) and then the gate. The gate does the CPU work of up
    /// to nine signature checks and may write the ledger, so an async caller
    /// should run this on a blocking thread.
    pub fn admit_auth(&self, request: &AuthRequest, context: &AuthContext) -> Admission {
        let verdict = if needs_gate(self.mode, FrameKind::AuthRequest) {
            Some(self.ask_gate(request, context))
        } else {
            None
        };
        let summary = verdict.as_ref().map(|result| match result {
            Ok(_) => GateVerdict::Authorised,
            Err(refusal) => GateVerdict::Refused(refusal.step()),
        });
        let plan = decide(self.mode, FrameKind::AuthRequest, summary);
        self.record(plan.outcome);
        self.log_verdict(request, context, &plan, verdict.as_ref());
        match (plan.refuse_with, verdict) {
            (Some((code, message)), _) => Admission::Refuse { code, message },
            (None, Some(Ok(authorized))) if plan.receipt => {
                Admission::Run(Some(Box::new(authorized)))
            }
            (None, _) => Admission::Run(None),
        }
    }

    fn ask_gate(
        &self,
        request: &AuthRequest,
        context: &AuthContext,
    ) -> Result<Authorized, Refusal> {
        let Some(gate) = self.gate.as_ref() else {
            // Not reachable: `needs_gate` is false for a node without one.
            return Err(Refusal::from(RefusalCause::LedgerUnavailable));
        };
        if let Some(connection_key) = context.identity {
            if let Ok(invocation) = Invocation::decode(&request.invocation) {
                if invocation.body.invoker != connection_key {
                    return Err(Refusal::from(RefusalCause::IdentityMismatch));
                }
            }
        }
        // Without a revocation source (mode `audit` with no `revocations_path`)
        // the node's set is empty and stated complete as of now, so nothing is
        // refused as revoked. With one, the data is as old as its last good
        // load and the staleness bound decides. A `required` node always has a
        // source; one that somehow had none would never state data and would
        // refuse every command at step 8.
        if self.revocations.is_none() && self.mode == AuthorityMode::Audit {
            gate.refresh_revocations(context.now);
        }
        gate.authorize_measured(
            &request.chain,
            &request.invocation,
            &request.command,
            crate::authority::operation_hash(&request.command_bytes),
            request.command_bytes.len(),
            context.session,
            context.now,
        )
    }

    /// Authorizes a mesh task application request carrying an explicit
    /// [`Requirement`], `op_hash`, and server-measured `(measured_cost, measured_bytes)`.
    ///
    /// Enforces the C3.5 identity rule (`invocation.body.invoker == caller`),
    /// checks the full 11-step gate, charges the durable ledger, and returns an
    /// [`Admission`] consistent with the node's mode (`off`, `audit`, `required`).
    #[allow(clippy::too_many_arguments)]
    pub fn admit_task(
        &self,
        caller: PublicKey,
        chain_bytes: Option<&[Vec<u8>]>,
        invocation_bytes: Option<&[u8]>,
        requirement: Requirement,
        op_hash: [u8; 32],
        measured_cost: u64,
        measured_bytes: u64,
        session: [u8; 32],
        now: u64,
    ) -> Admission {
        let (kind, verdict) = match (chain_bytes, invocation_bytes) {
            (Some(chain), Some(invocation)) => {
                let v = if needs_gate(self.mode, FrameKind::AuthRequest) {
                    Some(self.ask_gate_custom(
                        caller,
                        chain,
                        invocation,
                        requirement,
                        op_hash,
                        measured_cost,
                        measured_bytes,
                        session,
                        now,
                    ))
                } else {
                    None
                };
                (FrameKind::AuthRequest, v)
            }
            _ => (FrameKind::Request, None),
        };
        let summary = verdict.as_ref().map(|result| match result {
            Ok(_) => GateVerdict::Authorised,
            Err(refusal) => GateVerdict::Refused(refusal.step()),
        });
        let plan = decide(self.mode, kind, summary);
        self.record(plan.outcome);
        match (plan.refuse_with, verdict) {
            (Some((code, message)), _) => Admission::Refuse { code, message },
            (None, Some(Ok(authorized))) if plan.receipt => {
                Admission::Run(Some(Box::new(authorized)))
            }
            (None, _) => Admission::Run(None),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn ask_gate_custom(
        &self,
        caller: PublicKey,
        chain_bytes: &[Vec<u8>],
        invocation_bytes: &[u8],
        requirement: Requirement,
        op_hash: [u8; 32],
        measured_cost: u64,
        measured_bytes: u64,
        session: [u8; 32],
        now: u64,
    ) -> Result<Authorized, Refusal> {
        let Some(gate) = self.gate.as_ref() else {
            return Err(Refusal::from(RefusalCause::LedgerUnavailable));
        };
        if let Ok(invocation) = Invocation::decode(invocation_bytes) {
            if invocation.body.invoker != caller {
                return Err(Refusal::from(RefusalCause::IdentityMismatch));
            }
        }
        if self.revocations.is_none() && self.mode == AuthorityMode::Audit {
            gate.refresh_revocations(now);
        }
        gate.authorize_custom(
            chain_bytes,
            invocation_bytes,
            requirement,
            op_hash,
            measured_cost,
            measured_bytes,
            session,
            now,
        )
    }

    fn log_verdict(
        &self,
        request: &AuthRequest,
        context: &AuthContext,
        plan: &Plan,
        verdict: Option<&Result<Authorized, Refusal>>,
    ) {
        let logs = matches!(
            plan.outcome,
            Outcome::Authorised | Outcome::Refused(_) | Outcome::NotEnabled
        );
        if logs && !self.log_budget.allow(context.now) {
            bump(&self.tally.log_suppressed);
            return;
        }
        let need = classify(&request.command);
        let identity = who(context.identity);
        let area = need.node_path.join("/");
        match (plan.outcome, verdict) {
            (Outcome::Authorised, _) => info!(
                identity = %identity,
                action = ?need.action,
                effect = ?need.effect,
                area = %area,
                "authority: the gate authorised the command"
            ),
            (Outcome::Refused(step), Some(Err(refusal))) => warn!(
                identity = %identity,
                action = ?need.action,
                effect = ?need.effect,
                area = %area,
                step,
                cause = %refusal.cause(),
                enforced = !plan.run,
                "authority: the gate refused the command"
            ),
            (Outcome::NotEnabled, _) => info!(
                identity = %identity,
                "an AUTH_REQUEST was refused: authority is not enabled on this node"
            ),
            _ => {}
        }
    }

    /// The `RECEIPT` body for an invocation the gate authorised, once its
    /// command has been answered with a `RESPONSE` whose body is
    /// `response_body` (the body the daemon sends, after any replacement of an
    /// answer too large to send). `transcript` is the digest of the
    /// connection's handshake, which the receipt carries. `None`, and a log line and a count, when the
    /// receipt could not be made: the command has run and the client simply
    /// gets no receipt.
    pub fn issue_receipt(
        &self,
        authorized: &Authorized,
        response_body: &[u8],
        transcript: [u8; 32],
        now: u64,
    ) -> Option<Vec<u8>> {
        let (gate, signer) = (self.gate.as_ref()?, self.signer.as_ref()?);
        let made = gate
            .receipt(
                signer,
                authorized,
                result_digest(response_body),
                transcript,
                now,
            )
            .map_err(|e| e.to_string())
            .and_then(|receipt| receipt.encode().map_err(|e| e.to_string()))
            .and_then(|bytes| {
                if bytes.len() > spine_protocol::auth::MAX_RECEIPT_BYTES {
                    Err(format!("the receipt is {} bytes", bytes.len()))
                } else {
                    Ok(bytes)
                }
            });
        match made {
            Ok(bytes) => {
                bump(&self.tally.receipts);
                if let (Some(store), Ok(inv_id)) =
                    (self.receipts.as_ref(), authorized.invocation.id())
                {
                    let mut guard = store.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Err(err) = guard.record(inv_id, &bytes) {
                        warn!("authority: failed to persist signed receipt: {err:#}");
                    }
                }
                Some(bytes)
            }
            Err(message) => {
                bump(&self.tally.receipt_failures);
                error!("authority audit: a receipt could not be made: {message}");
                None
            }
        }
    }

    /// Returns up to `limit` most recent persisted signed receipts (newest first).
    pub fn recent_receipts(&self, limit: usize) -> anyhow::Result<Vec<([u8; 32], Vec<u8>)>> {
        let Some(store) = self.receipts.as_ref() else {
            return Ok(Vec::new());
        };
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard.recent(limit)
    }

    /// Looks up a persisted signed receipt by its invocation id.
    pub fn receipt_by_invocation(
        &self,
        invocation_id: &[u8; 32],
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let Some(store) = self.receipts.as_ref() else {
            return Ok(None);
        };
        let guard = store.lock().unwrap_or_else(PoisonError::into_inner);
        guard.get_by_invocation(invocation_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spine_authority::{
        Action, Effect, Grant, GrantSpec, InvocationBody, Limits, Receipt, INVOCATION_VERSION,
    };
    use spine_protocol::auth::{decode_auth_request, encode_auth_request};
    use spine_protocol::body::ALL_ERROR_CODES;

    const NOW: u64 = 5_000;
    const BINDING: [u8; 32] = [0x55; 32];

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn public(k: &SigningKey) -> PublicKey {
        k.verifying_key().to_bytes()
    }

    const MODES: [AuthorityMode; 3] = [
        AuthorityMode::Off,
        AuthorityMode::Audit,
        AuthorityMode::Required,
    ];

    #[test]
    fn the_mode_table_for_a_plain_request() {
        let off = decide(AuthorityMode::Off, FrameKind::Request, None);
        assert!(off.run && off.refuse_with.is_none() && !off.receipt);
        assert_eq!(off.outcome, Outcome::Plain);
        let audit = decide(AuthorityMode::Audit, FrameKind::Request, None);
        assert!(audit.run && audit.refuse_with.is_none() && !audit.receipt);
        assert_eq!(audit.outcome, Outcome::Unauthenticated);
        let required = decide(AuthorityMode::Required, FrameKind::Request, None);
        assert!(!required.run && !required.receipt);
        assert_eq!(required.refuse_with.unwrap().0, "authority_required");
    }

    #[test]
    fn the_mode_table_for_an_auth_request() {
        // off: refused whatever a verdict might say, and the gate is not asked.
        assert!(!needs_gate(AuthorityMode::Off, FrameKind::AuthRequest));
        for verdict in [
            None,
            Some(GateVerdict::Authorised),
            Some(GateVerdict::Refused(3)),
        ] {
            let plan = decide(AuthorityMode::Off, FrameKind::AuthRequest, verdict);
            assert!(!plan.run && !plan.receipt);
            assert_eq!(plan.refuse_with.unwrap().0, "authority_not_enabled");
            assert_eq!(plan.outcome, Outcome::NotEnabled);
        }
        // audit: always runs, answers nothing about the verdict.
        assert!(needs_gate(AuthorityMode::Audit, FrameKind::AuthRequest));
        let authorised = decide(
            AuthorityMode::Audit,
            FrameKind::AuthRequest,
            Some(GateVerdict::Authorised),
        );
        assert!(authorised.run && authorised.receipt && authorised.refuse_with.is_none());
        assert_eq!(authorised.outcome, Outcome::Authorised);
        for step in 1..=11u8 {
            let plan = decide(
                AuthorityMode::Audit,
                FrameKind::AuthRequest,
                Some(GateVerdict::Refused(step)),
            );
            assert!(
                plan.run && !plan.receipt && plan.refuse_with.is_none(),
                "{step}"
            );
            assert_eq!(plan.outcome, Outcome::Refused(step));
        }
        // required: runs only when authorised, refuses with the step's code.
        let authorised = decide(
            AuthorityMode::Required,
            FrameKind::AuthRequest,
            Some(GateVerdict::Authorised),
        );
        assert!(authorised.run && authorised.receipt);
        for step in 1..=11u8 {
            let plan = decide(
                AuthorityMode::Required,
                FrameKind::AuthRequest,
                Some(GateVerdict::Refused(step)),
            );
            assert!(!plan.run && !plan.receipt, "{step}");
            assert_eq!(
                plan.refuse_with.unwrap().0,
                format!("authority_step_{step}"),
                "{step}"
            );
        }
    }

    #[test]
    fn a_missing_verdict_never_makes_required_less_strict() {
        let plan = decide(AuthorityMode::Required, FrameKind::AuthRequest, None);
        assert!(!plan.run && !plan.receipt);
        assert_eq!(plan.refuse_with.unwrap().0, "authority_step_11");
        assert_eq!(plan.outcome, Outcome::Refused(11));
    }

    #[test]
    fn a_receipt_is_never_planned_for_a_refusal_or_a_plain_request() {
        for mode in MODES {
            let plain = decide(mode, FrameKind::Request, None);
            assert!(!plain.receipt, "{mode:?}");
            for step in 1..=11u8 {
                let plan = decide(
                    mode,
                    FrameKind::AuthRequest,
                    Some(GateVerdict::Refused(step)),
                );
                assert!(!plan.receipt, "{mode:?} {step}");
            }
        }
        // And off never plans one at all.
        assert!(
            !decide(
                AuthorityMode::Off,
                FrameKind::AuthRequest,
                Some(GateVerdict::Authorised)
            )
            .receipt
        );
    }

    #[test]
    fn every_refusal_code_is_a_listed_code_and_the_step_codes_are_in_order() {
        for step in 1..=11u8 {
            let code = step_code(step);
            assert_eq!(code, format!("authority_step_{step}"));
            assert!(ALL_ERROR_CODES.contains(&code));
            assert_eq!(
                step_message(step),
                format!("authority refused at step {step}")
            );
        }
        assert_eq!(step_code(0), "authority_step_1");
        assert_eq!(step_code(12), "authority_step_11");
    }

    // ---- The node, with a real gate.

    /// The node (key 9) in audit mode; an operator (key 2) holds a root
    /// grant from it and has delegated the whole tree to an agent (key 3).
    struct World {
        node_key: SigningKey,
        agent: SigningKey,
        node: AuthorityNode,
        chain: Vec<Vec<u8>>,
        leaf: Grant,
    }

    fn settings() -> AuditSettings {
        AuditSettings {
            trusted_roots: Vec::new(),
            skew_secs: 0,
            max_invocation_age_secs: 60,
        }
    }

    fn world(limits: Limits) -> World {
        world_with(limits, |node_key| {
            AuthorityNode::audit(&settings(), node_key.clone(), None, NOW).unwrap()
        })
    }

    /// The same world around the node `make` builds from the node's key.
    fn world_with(limits: Limits, make: impl FnOnce(&SigningKey) -> AuthorityNode) -> World {
        let node_key = key(9);
        let operator = key(2);
        let agent = key(3);
        let node = make(&node_key);
        let root =
            AuthorityGate::issue_self_root(&node_key, public(&operator), NOW - 100, 3_600, [1; 16])
                .unwrap();
        let leaf = Grant::delegate(
            &operator,
            &root,
            GrantSpec {
                aud: public(&agent),
                role: "agent".to_string(),
                res: vec![crate::authority::node_tree(public(&node_key))],
                act: vec![Action::Read, Action::Invoke, Action::Publish, Action::Admin],
                effect: Effect::Irreversible,
                delegable: 0,
                nbf: NOW - 100,
                exp: NOW + 1_000,
                limits,
                caveats: Vec::new(),
                nonce: [2; 16],
            },
        )
        .unwrap();
        let chain = vec![root.encode().unwrap(), leaf.encode().unwrap()];
        World {
            node_key,
            agent,
            node,
            chain,
            leaf,
        }
    }

    fn navigate() -> BrowserCommand {
        BrowserCommand::Navigate {
            url: "https://example.org/".to_string(),
        }
    }

    impl World {
        fn invocation(&self, command: &BrowserCommand, nonce: u8, session: [u8; 32]) -> Vec<u8> {
            let need = classify(command);
            let op =
                crate::authority::operation_hash(&spine_protocol::cbor::to_vec(command).unwrap());
            let body = InvocationBody {
                version: INVOCATION_VERSION,
                invoker: public(&self.agent),
                recipient: public(&self.node_key),
                session,
                nonce: [nonce; 16],
                time: NOW,
                exp: NOW + 60,
                res: vec![need.resource(public(&self.node_key))],
                act: need.action,
                effect: need.effect,
                op,
                leaf: self.leaf.id().unwrap(),
                cost: 0,
                bytes: 0,
            };
            Invocation::sign(&self.agent, body)
                .unwrap()
                .encode()
                .unwrap()
        }

        fn request(&self, command: &BrowserCommand, nonce: u8) -> AuthRequest {
            let body = encode_auth_request(
                &self.chain,
                &self.invocation(command, nonce, BINDING),
                command,
            )
            .unwrap();
            decode_auth_request(&body).unwrap()
        }
    }

    #[test]
    fn only_required_refuses_a_transport_with_no_channel_binding() {
        use AuthorityMode::{Audit, Off, Required};
        // (channel_bound, loopback, allow_unbound)
        for mode in [Off, Audit] {
            assert!(transport_admits_authority(mode, false, false, false));
        }
        // Required: remote and unbound is refused, unless the operator allows.
        assert!(!transport_admits_authority(Required, false, false, false));
        assert!(transport_admits_authority(Required, false, false, true));
        // A channel binding or a loopback peer is enough on its own.
        assert!(transport_admits_authority(Required, true, false, false));
        assert!(transport_admits_authority(Required, false, true, false));
    }

    fn ctx(identity: Option<[u8; 32]>) -> AuthContext {
        AuthContext {
            identity,
            session: BINDING,
            now: NOW,
        }
    }

    fn refused_step(admission: &Admission) -> Option<&'static str> {
        match admission {
            Admission::Refuse { code, .. } => Some(*code),
            Admission::Run(_) => None,
        }
    }

    #[test]
    fn an_authorised_request_runs_and_is_counted_and_gets_a_receipt() {
        let w = world(Limits::default());
        let command = navigate();
        let admission = w.node.admit_auth(&w.request(&command, 1), &ctx(None));
        let Admission::Run(Some(authorized)) = admission else {
            panic!("expected a run with an authorisation: {admission:?}");
        };
        let counts = w.node.counts();
        assert_eq!(counts.authorised, 1);
        assert_eq!(counts.refused, [0; 11]);

        let response_body = [0xa1, 0x62, b'o', b'k', 0x01];
        let bytes = w
            .node
            .issue_receipt(&authorized, &response_body, [0x5a; 32], NOW + 1)
            .unwrap();
        assert!(bytes.len() <= 512);
        spine_protocol::auth::check_receipt_body(&bytes).unwrap();
        let receipt = Receipt::decode(&bytes).unwrap();
        receipt.verify(&public(&w.node_key)).unwrap();
        assert!(receipt.body.allowed);
        assert_eq!(receipt.body.result, result_digest(&response_body));
        assert_eq!(receipt.body.time, NOW + 1);
        assert_eq!(receipt.body.transcript, [0x5a; 32]);
        assert_eq!(receipt.body.effect, Some(Effect::Irreversible));
        assert_eq!(w.node.counts().receipts, 1);
    }

    #[test]
    fn a_refused_request_still_runs_in_audit_and_is_counted_by_step() {
        let w = world(Limits::default());
        let command = navigate();
        // Step 9: an invocation made for another connection.
        let wrong_session = {
            let body =
                encode_auth_request(&w.chain, &w.invocation(&command, 1, [0x66; 32]), &command)
                    .unwrap();
            decode_auth_request(&body).unwrap()
        };
        let admission = w.node.admit_auth(&wrong_session, &ctx(None));
        assert!(matches!(admission, Admission::Run(None)), "{admission:?}");
        // Step 1: no chain.
        let no_chain = {
            let body =
                encode_auth_request(&[], &w.invocation(&command, 2, BINDING), &command).unwrap();
            decode_auth_request(&body).unwrap()
        };
        assert!(matches!(
            w.node.admit_auth(&no_chain, &ctx(None)),
            Admission::Run(None)
        ));
        let counts = w.node.counts();
        assert_eq!(counts.authorised, 0);
        assert_eq!(counts.refused[8], 1, "step 9");
        assert_eq!(counts.refused[0], 1, "step 1");
        assert_eq!(counts.receipts, 0);
    }

    #[test]
    fn a_refusal_records_nothing_so_the_same_nonce_can_still_be_used() {
        let w = world(Limits::default());
        let command = navigate();
        let body = encode_auth_request(&w.chain, &w.invocation(&command, 7, [0x66; 32]), &command)
            .unwrap();
        let bad = decode_auth_request(&body).unwrap();
        assert!(matches!(
            w.node.admit_auth(&bad, &ctx(None)),
            Admission::Run(None)
        ));
        // The same nonce, for this connection, is authorised: the refusal did
        // not consume it.
        let good = w.request(&command, 7);
        assert!(matches!(
            w.node.admit_auth(&good, &ctx(None)),
            Admission::Run(Some(_))
        ));
        // And now it is spent: a replay is refused at step 9, but still runs.
        let replay = w.request(&command, 7);
        assert!(matches!(
            w.node.admit_auth(&replay, &ctx(None)),
            Admission::Run(None)
        ));
        let counts = w.node.counts();
        assert_eq!(counts.authorised, 1);
        assert_eq!(counts.refused[8], 2);
    }

    #[test]
    fn a_limit_is_charged_in_audit_as_it_will_be_in_required() {
        let limits = Limits {
            calls: Some(1),
            ..Limits::default()
        };
        let w = world(limits);
        let command = navigate();
        assert!(matches!(
            w.node.admit_auth(&w.request(&command, 1), &ctx(None)),
            Admission::Run(Some(_))
        ));
        // The second call exceeds the one the grant allows: step 11, and the
        // command would run all the same in audit.
        assert!(matches!(
            w.node.admit_auth(&w.request(&command, 2), &ctx(None)),
            Admission::Run(None)
        ));
        let counts = w.node.counts();
        assert_eq!(counts.authorised, 1);
        assert_eq!(counts.refused[10], 1, "step 11");
    }

    #[test]
    fn a_connection_identity_other_than_the_invoker_is_refused_at_step_9() {
        let w = world(Limits::default());
        let command = navigate();
        let stranger = public(&key(77));
        let admission = w
            .node
            .admit_auth(&w.request(&command, 1), &ctx(Some(stranger)));
        assert!(matches!(admission, Admission::Run(None)), "{admission:?}");
        assert_eq!(w.node.counts().refused[8], 1);
        // The refusal recorded no nonce.
        let agent = public(&w.agent);
        assert!(matches!(
            w.node
                .admit_auth(&w.request(&command, 1), &ctx(Some(agent))),
            Admission::Run(Some(_))
        ));
        // An anonymous connection is not subject to the rule.
        assert!(matches!(
            w.node.admit_auth(&w.request(&command, 2), &ctx(None)),
            Admission::Run(Some(_))
        ));
    }

    #[test]
    fn the_identity_rule_reports_as_step_9() {
        let refusal = Refusal::from(RefusalCause::IdentityMismatch);
        assert_eq!(refusal.step(), 9);
        assert_eq!(refusal.name(), "authority_step_9");
    }

    #[test]
    fn an_off_node_refuses_without_touching_a_gate() {
        let node = AuthorityNode::off();
        let w = world(Limits::default());
        let command = navigate();
        let admission = node.admit_auth(&w.request(&command, 1), &ctx(None));
        assert_eq!(refused_step(&admission), Some("authority_not_enabled"));
        assert_eq!(node.counts().not_enabled, 1);
        assert_eq!(node.counts().authorised, 0);
        assert!(node.node_key().is_none());
        assert!(matches!(
            node.admit_plain(&command, None),
            Admission::Run(None)
        ));
        assert_eq!(node.counts().unauthenticated, 0);
        assert!(!node.counts().enforcing);
    }

    #[test]
    fn an_audit_node_counts_plain_requests_and_runs_them() {
        let w = world(Limits::default());
        assert!(matches!(
            w.node.admit_plain(&navigate(), None),
            Admission::Run(None)
        ));
        assert!(matches!(
            w.node.admit_plain(&BrowserCommand::GetUR, Some([1; 32])),
            Admission::Run(None)
        ));
        assert_eq!(w.node.counts().unauthenticated, 2);
        assert_eq!(w.node.mode(), AuthorityMode::Audit);
        assert_eq!(w.node.node_key(), Some(public(&w.node_key)));
        assert!(!w.node.counts().enforcing);
    }

    #[test]
    fn the_configured_roots_and_the_node_key_are_the_trusted_roots() {
        let node = AuthorityNode::audit(
            &AuditSettings {
                trusted_roots: vec![[4; 32], public(&key(9)), [4; 32]],
                skew_secs: 0,
                max_invocation_age_secs: 60,
            },
            key(9),
            None,
            NOW,
        )
        .unwrap();
        let gate = node.gate.as_ref().unwrap();
        assert_eq!(gate.trusted_roots(), &[public(&key(9)), [4; 32]]);
    }

    #[test]
    fn the_result_digest_of_a_receipt_is_over_the_body_sent() {
        let w = world(Limits::default());
        let command = navigate();
        let Admission::Run(Some(authorized)) =
            w.node.admit_auth(&w.request(&command, 1), &ctx(None))
        else {
            panic!("expected an authorisation");
        };
        let one = w
            .node
            .issue_receipt(&authorized, &[0xa0], [0; 32], NOW)
            .unwrap();
        let two = w
            .node
            .issue_receipt(&authorized, &[0xa1, 0x00, 0x00], [0; 32], NOW)
            .unwrap();
        let (one, two) = (
            Receipt::decode(&one).unwrap(),
            Receipt::decode(&two).unwrap(),
        );
        assert_ne!(one.body.result, two.body.result);
        assert_eq!(one.body.invocation, two.body.invocation);
    }

    // ---- Mode `required`.

    fn required_node(
        dir: &std::path::Path,
        max_age_secs: u64,
        node_key: &SigningKey,
    ) -> anyhow::Result<AuthorityNode> {
        AuthorityNode::required(
            &settings(),
            node_key.clone(),
            Arc::new(spine_storage::InMemoryBackend::new()),
            RevocationSettings {
                path: dir.to_path_buf(),
                reload_secs: 10,
                max_age_secs,
                bounds: None,
                feed_name: None,
            },
            NOW,
        )
    }

    fn required_world(limits: Limits, dir: &std::path::Path) -> World {
        world_with(limits, |node_key| required_node(dir, 30, node_key).unwrap())
    }

    /// A plain request never reaches `decode`: it is refused first, counted,
    /// and no other mode does that.
    #[test]
    fn a_required_node_refuses_every_plain_request_before_decoding() {
        let dir = tempfile::tempdir().unwrap();
        let w = required_world(Limits::default(), dir.path());
        assert_eq!(w.node.mode(), AuthorityMode::Required);
        for _ in 0..3 {
            let admission = w.node.refuse_plain_if_required().unwrap();
            assert_eq!(refused_step(&admission), Some("authority_required"));
        }
        let counts = w.node.counts();
        assert_eq!(counts.required_refused, 3);
        assert!(counts.enforcing);
        assert_eq!(counts.authorised, 0);
        // admit_plain is the second line of defence and refuses the same way.
        assert_eq!(
            refused_step(&w.node.admit_plain(&navigate(), None)),
            Some("authority_required")
        );
        // The other modes leave a plain request to the old path.
        assert!(AuthorityNode::off().refuse_plain_if_required().is_none());
        assert!(world(Limits::default())
            .node
            .refuse_plain_if_required()
            .is_none());
    }

    #[test]
    fn a_required_node_runs_only_what_the_gate_authorised() {
        let dir = tempfile::tempdir().unwrap();
        let w = required_world(Limits::default(), dir.path());
        let command = navigate();
        let admission = w.node.admit_auth(&w.request(&command, 1), &ctx(None));
        assert!(
            matches!(admission, Admission::Run(Some(_))),
            "{admission:?}"
        );

        // Another connection's binding: refused at step 9 and not run.
        let body = encode_auth_request(&w.chain, &w.invocation(&command, 2, [0x66; 32]), &command)
            .unwrap();
        let wrong = decode_auth_request(&body).unwrap();
        let admission = w.node.admit_auth(&wrong, &ctx(None));
        assert_eq!(refused_step(&admission), Some("authority_step_9"));
        // The refusal recorded nothing: the nonce is still unspent.
        assert!(matches!(
            w.node.admit_auth(&w.request(&command, 2), &ctx(None)),
            Admission::Run(Some(_))
        ));
        // A replay of an authorised nonce is refused at step 9 and not run.
        let admission = w.node.admit_auth(&w.request(&command, 1), &ctx(None));
        assert_eq!(refused_step(&admission), Some("authority_step_9"));
        // A connection that proved another key than the invoker.
        let stranger = public(&key(77));
        let admission = w
            .node
            .admit_auth(&w.request(&command, 3), &ctx(Some(stranger)));
        assert_eq!(refused_step(&admission), Some("authority_step_9"));
        let counts = w.node.counts();
        assert_eq!(counts.authorised, 2);
        assert_eq!(counts.refused[8], 3);
    }

    /// Calls 1 and 2 run, call 3 is refused at step 11 and does not run.
    #[test]
    fn a_usage_limit_stops_the_third_call_in_required() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            calls: Some(2),
            ..Limits::default()
        };
        let w = required_world(limits, dir.path());
        let command = navigate();
        for nonce in 1..=2u8 {
            assert!(matches!(
                w.node.admit_auth(&w.request(&command, nonce), &ctx(None)),
                Admission::Run(Some(_))
            ));
        }
        let admission = w.node.admit_auth(&w.request(&command, 3), &ctx(None));
        assert_eq!(refused_step(&admission), Some("authority_step_11"));
        assert_eq!(w.node.counts().refused[10], 1);
    }

    #[test]
    fn a_revocation_loaded_by_a_reload_refuses_a_working_grant_at_step_8() {
        let dir = tempfile::tempdir().unwrap();
        let w = required_world(Limits::default(), dir.path());
        let command = navigate();
        assert!(matches!(
            w.node.admit_auth(&w.request(&command, 1), &ctx(None)),
            Admission::Run(Some(_))
        ));
        assert_eq!(w.node.counts().revocation_records, 0);

        // The operator (key 2) issued the agent's grant, so it may revoke it.
        let revocation =
            spine_authority::Revocation::issue(&key(2), w.leaf.id().unwrap(), NOW, [5; 16])
                .unwrap();
        std::fs::write(
            dir.path().join("agent.rev"),
            crate::authority_files::revocation_text(&revocation).unwrap(),
        )
        .unwrap();
        // Not yet loaded: still working.
        assert!(matches!(
            w.node.admit_auth(&w.request(&command, 2), &ctx(None)),
            Admission::Run(Some(_))
        ));
        assert_eq!(w.node.reload_revocations(NOW).unwrap(), 1);
        let admission = w.node.admit_auth(&w.request(&command, 3), &ctx(None));
        assert_eq!(refused_step(&admission), Some("authority_step_8"));
        let counts = w.node.counts();
        assert_eq!(counts.revocation_records, 1);
        assert_eq!(counts.revocation_as_of, NOW);
        assert_eq!(counts.refused[7], 1);

        // The revocation is not undone by deleting its file: the union only
        // grows while the node runs.
        std::fs::remove_file(dir.path().join("agent.rev")).unwrap();
        assert_eq!(
            w.node.reload_revocations(NOW).unwrap(),
            1,
            "the record is still held"
        );
        let admission = w.node.admit_auth(&w.request(&command, 4), &ctx(None));
        assert_eq!(refused_step(&admission), Some("authority_step_8"));
    }

    #[test]
    fn a_revocation_nobody_may_issue_for_the_grant_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let w = required_world(Limits::default(), dir.path());
        let outsider =
            spine_authority::Revocation::issue(&key(66), w.leaf.id().unwrap(), NOW, [6; 16])
                .unwrap();
        std::fs::write(
            dir.path().join("outsider.rev"),
            crate::authority_files::revocation_text(&outsider).unwrap(),
        )
        .unwrap();
        w.node.reload_revocations(NOW).unwrap();
        assert!(matches!(
            w.node.admit_auth(&w.request(&navigate(), 1), &ctx(None)),
            Admission::Run(Some(_))
        ));
    }

    #[test]
    fn a_failed_reload_keeps_the_last_good_data_and_it_ages_to_a_refusal() {
        let dir = tempfile::tempdir().unwrap();
        let w = required_world(Limits::default(), dir.path());
        let command = navigate();
        // Break the source: a file that is not a revocation.
        std::fs::write(dir.path().join("bad.rev"), "not hex\n").unwrap();
        assert!(w.node.reload_revocations(NOW + 5).is_err());
        let counts = w.node.counts();
        assert_eq!(counts.revocation_reload_failures, 1);
        assert_eq!(
            counts.revocation_as_of, NOW,
            "the failed read is not 'as of'"
        );
        // Within the bound (30 s) the last good data still serves.
        let within = AuthContext {
            identity: None,
            session: BINDING,
            now: NOW + 20,
        };
        assert!(matches!(
            w.node.admit_auth(&w.request(&command, 1), &within),
            Admission::Run(Some(_))
        ));
        // Past it, every command is refused at step 8 until a read succeeds.
        let past = AuthContext {
            identity: None,
            session: BINDING,
            now: NOW + 40,
        };
        let admission = w.node.admit_auth(&w.request(&command, 2), &past);
        assert_eq!(refused_step(&admission), Some("authority_step_8"));
        std::fs::remove_file(dir.path().join("bad.rev")).unwrap();
        assert!(w.node.reload_revocations(NOW + 41).is_ok());
        let again = AuthContext {
            identity: None,
            session: BINDING,
            now: NOW + 41,
        };
        assert!(matches!(
            w.node.admit_auth(&w.request(&command, 3), &again),
            Admission::Run(Some(_))
        ));
    }

    #[test]
    fn a_required_node_is_not_built_on_a_source_it_cannot_read() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nothing-here");
        let error = required_node(&missing, 30, &key(9)).unwrap_err();
        assert!(
            format!("{error:#}").contains("could not be read at start-up"),
            "{error:#}"
        );
        // An empty directory is a source with no revocations.
        assert!(required_node(dir.path(), 30, &key(9)).is_ok());
        // An invalid file at start-up is refused too.
        std::fs::write(dir.path().join("x.rev"), "zz\n").unwrap();
        assert!(required_node(dir.path(), 30, &key(9)).is_err());
    }

    #[test]
    fn the_log_budget_allows_a_bounded_number_of_lines_a_second() {
        let budget = LogBudget::default();
        let allowed = (0..LOG_LINES_PER_SECOND + 10)
            .filter(|_| budget.allow(100))
            .count();
        assert_eq!(allowed, LOG_LINES_PER_SECOND as usize);
        assert!(budget.allow(101), "a new second has a new budget");
    }

    #[test]
    fn the_start_up_summary_says_what_is_and_is_not_mediated() {
        let dir = tempfile::tempdir().unwrap();
        let w = required_world(Limits::default(), dir.path());
        let text = w.node.startup_summary();
        for needle in [
            "required",
            "Mediated",
            "Not mediated",
            "metrics",
            "mesh",
            "Revocations",
        ] {
            assert!(text.contains(needle), "{needle}: {text}");
        }
        assert!(AuthorityNode::off()
            .startup_summary()
            .contains("operator-level"));
    }

    #[test]
    fn counters_render_with_fixed_labels() {
        let w = world(Limits::default());
        w.node.note_malformed();
        w.node.note_rate_limited();
        let counts = w.node.counts();
        assert_eq!((counts.malformed, counts.rate_limited), (1, 1));
    }

    #[test]
    fn issued_receipts_persist_and_survive_reopen_and_self_root_is_created_once() {
        let dir = tempfile::tempdir().unwrap();
        let backend: Arc<dyn StorageBackend> = Arc::new(spine_storage::InMemoryBackend::new());
        let node_key = key(9);
        let node = AuthorityNode::required(
            &settings(),
            node_key.clone(),
            backend.clone(),
            RevocationSettings {
                path: dir.path().to_path_buf(),
                reload_secs: 10,
                max_age_secs: 60,
                bounds: None,
                feed_name: None,
            },
            NOW,
        )
        .unwrap();

        // Single-user self-root issuance writes once and refuses to clobber.
        let self_root_path = dir.path().join("self-root.chain");
        assert!(node.ensure_self_root(&self_root_path, 3600, NOW).unwrap());
        assert!(!node.ensure_self_root(&self_root_path, 3600, NOW).unwrap());
        let chain = crate::authority_files::read_chain(&self_root_path).unwrap();
        assert_eq!(chain.len(), 1);

        // Issue a request using the auto-generated self-root grant and verify receipt persistence.
        let command = navigate();
        let command_bytes = spine_protocol::cbor::to_vec(&command).unwrap();
        let req = crate::authority::classify(&command);
        let leaf = Grant::decode(&chain[0]).unwrap();
        let inv = Invocation::sign(
            &node_key,
            InvocationBody {
                version: INVOCATION_VERSION,
                invoker: public(&node_key),
                leaf: leaf.id().unwrap(),
                recipient: public(&node_key),
                res: vec![req.resource(public(&node_key))],
                act: req.action,
                effect: req.effect,
                op: crate::authority::operation_hash(&command_bytes),
                session: BINDING,
                nonce: [7u8; 16],
                time: NOW,
                exp: NOW + 30,
                cost: 0,
                bytes: 0,
            },
        )
        .unwrap();
        let encoded = encode_auth_request(&chain, &inv.encode().unwrap(), &command).unwrap();
        let decoded = decode_auth_request(&encoded).unwrap();
        let Admission::Run(Some(authorized)) = node.admit_auth(&decoded, &ctx(None)) else {
            panic!("self-root grant should authorize Navigate");
        };
        let receipt_bytes = node
            .issue_receipt(&authorized, &[0xa0], [0x33; 32], NOW)
            .unwrap();
        let inv_id = authorized.invocation.id().unwrap();
        assert_eq!(
            node.receipt_by_invocation(&inv_id).unwrap(),
            Some(receipt_bytes.clone())
        );

        // Reopen ReceiptStore on the same backend and verify the receipt survived.
        let reopened = ReceiptStore::open(backend).unwrap();
        assert_eq!(
            reopened.get_by_invocation(&inv_id).unwrap(),
            Some(receipt_bytes)
        );
    }

    #[test]
    fn layer2_revocation_feed_bundle_roundtrips_through_authority_node() {
        let dir = tempfile::tempdir().unwrap();
        let publisher = key(55);
        let pub_key = public(&publisher);
        let node_key = key(9);
        let node = AuthorityNode::required(
            &settings(),
            node_key.clone(),
            Arc::new(spine_storage::InMemoryBackend::new()),
            RevocationSettings {
                path: PathBuf::new(),
                reload_secs: 10,
                max_age_secs: 60,
                bounds: Some(RevocationBounds {
                    read: 300,
                    reversible: 60,
                    irreversible: 15,
                }),
                feed_name: Some("spine://did:test/revocations".to_string()),
            },
            NOW,
        )
        .unwrap();

        let head = spine_authority::FeedHead::issue(&publisher, 1, NOW, &[]).unwrap();
        let bundle = crate::authority_files::encode_revocation_feed_bundle(&head, &[]).unwrap();
        assert_eq!(
            node.apply_revocation_feed_bundle(pub_key, &bundle, NOW)
                .unwrap(),
            0
        );
        // Tampered publisher key fails and increments reload failures.
        assert!(node
            .apply_revocation_feed_bundle(public(&key(56)), &bundle, NOW)
            .is_err());
        assert_eq!(node.counts().revocation_reload_failures, 1);
        let _ = dir;
    }
}
