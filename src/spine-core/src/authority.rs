//! Node-side enforcement of layer 3 (`docs/spec/03-authority.md`, "Node
//! enforcement").
//!
//! `spine-authority` decides whether an invocation is inside a chain of
//! grants. This module adds what only the node knows: which of its commands
//! the invocation is for. It has three parts.
//!
//! * [`classify`] maps every [`BrowserCommand`] to the action, the effect
//!   class and the node resource a caller must hold a grant for.
//! * [`AuthorityGate`] verifies an encoded chain and invocation, checks that
//!   the invocation covers the command actually being run, and charges the
//!   usage ledger; verification runs outside the ledger lock (see
//!   [`AuthorityGate::authorize`]).
//! * [`AuthorityGate::issue_self_root`] issues the root grant of single-user
//!   mode: the node's key grants an audience its whole resource tree.
//!
//! # Where it is called
//!
//! The daemon calls the gate for an `AUTH_REQUEST` (`docs/spec/00-wire.md`
//! 8.5) through [`crate::authority_audit`]. In mode `audit` the verdict is only
//! logged and counted: the command runs whatever it is. In mode `required` a
//! refusal stops the command and a plain `REQUEST` is refused outright; the
//! gate is the same in both.
//!
//! # What the carrier supplies
//!
//! * `chain_bytes` and `invocation_bytes`: the canonical encodings, as sent in
//!   `auth.chain` and `auth.invocation`.
//! * `op_hash`: the SHA-256 of the canonical encoding of the `command` item of
//!   the `AUTH_REQUEST` ([`operation_hash`]), computed by the node from what it
//!   received, never taken from the caller. It is the same bytes a plain
//!   `REQUEST` body would be.
//! * `session`: the `binding` of this connection's `HELLO_ACK`.
//! * `now`: the node's clock, Unix seconds. It must not run backwards.
//!
//! # The resource model
//!
//! Every command is an operation on the node's own resource tree. The owner
//! is the node's public key and the path is `["node", <area>]`, where the
//! area is one of the nine in [`NodeArea`]. Only the node's key can root a
//! chain over that tree (verification step 3), so a grant over
//! `["node", "names"]` is the node saying who may use its name service; it
//! says nothing about who owns a name. `publish_name` and `publish_resource`
//! also name a `did:`-rooted resource owned by the record's key; that
//! resource is not extracted or checked here.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use ed25519_dalek::SigningKey;
use spine_authority::{
    recheck_ledger, verify_encoded_with_invocation, Action, Chain, ChargeError, Decision, Denial,
    Effect, FeedCheck, FeedError, FeedHead, Grant, GrantId, GrantSpec, Invocation, IssueError,
    LedgerConfig, Limits, MemoryLedger, PublicKey, Receipt, ReceiptError, ResourceName,
    ResourcePattern, Revocation, RevocationBounds, RevocationFeed, RevocationSet, RevocationView,
    Spent, UsageLedger, VerifyContext, MAX_CHAIN_DEPTH, MAX_CLOCK_SKEW_SECS,
};
use spine_protocol::BrowserCommand;
use spine_storage::StorageBackend;

use crate::authority_ledger::{DurableChargeError, DurableLedger, LedgerOpenError};
use crate::config::AuthorityConfig;

/// First path segment of every node resource.
pub const NODE_ROOT: &str = "node";

/// The closed set of areas of a node's resource tree. A command belongs to
/// exactly one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeArea {
    /// The caller's session: the loaded page and binary.
    Session,
    /// HTTP requests the node makes to the human web.
    Outbound,
    /// Running HLB programs.
    Binaries,
    /// The knowledge store.
    Knowledge,
    /// The name service: resolution, discovery and publication.
    Names,
    /// The content-addressed resource store.
    Resources,
    /// The node's own identity and connectivity.
    Status,
    /// Signed application calls to mesh peers.
    Mesh,
    /// The node's tools.
    Tools,
}

impl NodeArea {
    /// Every area.
    pub const ALL: [NodeArea; 9] = [
        NodeArea::Session,
        NodeArea::Outbound,
        NodeArea::Binaries,
        NodeArea::Knowledge,
        NodeArea::Names,
        NodeArea::Resources,
        NodeArea::Status,
        NodeArea::Mesh,
        NodeArea::Tools,
    ];

    /// The path segment of this area.
    pub const fn as_str(self) -> &'static str {
        match self {
            NodeArea::Session => "session",
            NodeArea::Outbound => "outbound",
            NodeArea::Binaries => "binaries",
            NodeArea::Knowledge => "knowledge",
            NodeArea::Names => "names",
            NodeArea::Resources => "resources",
            NodeArea::Status => "status",
            NodeArea::Mesh => "mesh",
            NodeArea::Tools => "tools",
        }
    }

    /// The resource path of this area: `["node", <area>]`.
    pub fn path(self) -> Vec<String> {
        vec![NODE_ROOT.to_string(), self.as_str().to_string()]
    }
}

/// What a caller must be granted to run a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requirement {
    /// The action the invocation must name.
    pub action: Action,
    /// The effect class of the command. The invocation must declare this
    /// class or a higher one (`Read < Reversible < Irreversible`).
    pub effect: Effect,
    /// Path of the node resource, below the node's own key.
    pub node_path: Vec<String>,
}

impl Requirement {
    /// Builds a requirement for `action`, `effect`, and `area`.
    pub fn of(action: Action, effect: Effect, area: NodeArea) -> Requirement {
        Requirement {
            action,
            effect,
            node_path: area.path(),
        }
    }

    /// The resource an invocation must name, on the node with this key.
    pub fn resource(&self, node: PublicKey) -> ResourceName {
        ResourceName {
            owner: node,
            path: self.node_path.clone(),
        }
    }
}

/// Server-measured `(cost, bytes)` for a command.
///
/// The gate charges `max(declared, measured)` against grant `cost` and `bytes`
/// limits and records the effective amounts in signed receipts so a caller
/// declaring `cost = 0, bytes = 0` cannot bypass grant budgets.
/// Provisional: the owner's to overturn.
pub fn measured_command_cost(command: &BrowserCommand, command_bytes: usize) -> (u64, u64) {
    let cost = match command {
        BrowserCommand::ExecuteBinary(bin) => {
            5u64.saturating_add((bin.instructions.len() as u64) / 64)
        }
        BrowserCommand::Navigate { .. } | BrowserCommand::ToolCall(_) => 5,
        BrowserCommand::StoreKnowledge { .. }
        | BrowserCommand::DeleteKnowledge { .. }
        | BrowserCommand::PublishName { .. }
        | BrowserCommand::PublishResource { .. }
        | BrowserCommand::DeleteResource { .. }
        | BrowserCommand::MeshCall { .. } => 2,
        BrowserCommand::GetUR
        | BrowserCommand::GetRawHTML
        | BrowserCommand::QueryKnowledge { .. }
        | BrowserCommand::GetBinaryCapabilities
        | BrowserCommand::ResolveName { .. }
        | BrowserCommand::ResolveNames { .. }
        | BrowserCommand::FindProviders { .. }
        | BrowserCommand::FetchName { .. }
        | BrowserCommand::CrawlNames { .. }
        | BrowserCommand::ReadResource { .. }
        | BrowserCommand::NamespaceStatus
        | BrowserCommand::CapabilityQuery(_) => 1,
    };
    (cost, command_bytes as u64)
}

/// The effect class of `store_knowledge`. A default build keeps the entry in
/// the node's memory; a `research` build also broadcasts it to the cluster,
/// and what has been sent cannot be recalled.
fn store_knowledge_effect() -> Effect {
    if cfg!(feature = "research") {
        Effect::Irreversible
    } else {
        Effect::Reversible
    }
}

/// Classifies a command: the action, effect class and node resource a caller
/// needs a grant for.
///
/// The rule for the effect class:
///
/// * `Read`: nothing leaves the node and nothing on it changes.
/// * `Reversible`: only the node's own state changes, in a way a later
///   command or an expiry undoes, or the node sends namespace lookups whose
///   form the caller does not control.
/// * `Irreversible`: something leaves the node that the caller shaped and the
///   node cannot recall (an HTTP request to a URL the caller chose, a call or
///   a publication signed with the node's key), or code runs whose effect the
///   node cannot bound.
///
/// Anything that makes the node send traffic, sign, execute or store is not
/// `Action::Read`. The table with one reason per command is in the spec.
///
/// The match has no wildcard arm: a command added to [`BrowserCommand`] does
/// not compile until it is classified here.
pub fn classify(command: &BrowserCommand) -> Requirement {
    let (action, effect, area) = match command {
        BrowserCommand::Navigate { .. } => {
            (Action::Invoke, Effect::Irreversible, NodeArea::Outbound)
        }
        BrowserCommand::GetUR => (Action::Read, Effect::Read, NodeArea::Session),
        BrowserCommand::GetRawHTML => (Action::Read, Effect::Read, NodeArea::Session),
        BrowserCommand::ExecuteBinary(_) => {
            (Action::Invoke, Effect::Irreversible, NodeArea::Binaries)
        }
        BrowserCommand::StoreKnowledge { .. } => (
            Action::Invoke,
            store_knowledge_effect(),
            NodeArea::Knowledge,
        ),
        BrowserCommand::QueryKnowledge { .. } => (Action::Read, Effect::Read, NodeArea::Knowledge),
        BrowserCommand::GetBinaryCapabilities => (Action::Read, Effect::Read, NodeArea::Session),
        BrowserCommand::ResolveName { .. } => (Action::Invoke, Effect::Reversible, NodeArea::Names),
        BrowserCommand::ResolveNames { .. } => {
            (Action::Invoke, Effect::Reversible, NodeArea::Names)
        }
        BrowserCommand::FindProviders { .. } => {
            (Action::Invoke, Effect::Reversible, NodeArea::Names)
        }
        BrowserCommand::PublishName { .. } => {
            (Action::Publish, Effect::Irreversible, NodeArea::Names)
        }
        BrowserCommand::FetchName { .. } => (Action::Invoke, Effect::Reversible, NodeArea::Names),
        BrowserCommand::CrawlNames { .. } => (Action::Invoke, Effect::Reversible, NodeArea::Names),
        BrowserCommand::PublishResource { .. } => {
            (Action::Publish, Effect::Irreversible, NodeArea::Resources)
        }
        BrowserCommand::ReadResource { .. } => (Action::Read, Effect::Read, NodeArea::Resources),
        BrowserCommand::NamespaceStatus => (Action::Read, Effect::Read, NodeArea::Status),
        BrowserCommand::MeshCall { .. } => (Action::Invoke, Effect::Irreversible, NodeArea::Mesh),
        BrowserCommand::ToolCall(_) => (Action::Invoke, Effect::Irreversible, NodeArea::Tools),
        BrowserCommand::CapabilityQuery(_) => (Action::Read, Effect::Read, NodeArea::Tools),
        // The node's copy of the bytes goes and cannot be got back from the
        // node; the publisher's own proof is a second, independent check.
        BrowserCommand::DeleteResource { .. } => {
            (Action::Publish, Effect::Irreversible, NodeArea::Resources)
        }
        // Only this session's own entries go, and storing the value again
        // restores them.
        BrowserCommand::DeleteKnowledge { .. } => {
            (Action::Invoke, Effect::Reversible, NodeArea::Knowledge)
        }
    };
    Requirement::of(action, effect, area)
}

/// The wire name of a command. Exhaustive, like [`classify`].
fn command_name(command: &BrowserCommand) -> &'static str {
    match command {
        BrowserCommand::Navigate { .. } => "navigate",
        BrowserCommand::GetUR => "get_ur",
        BrowserCommand::GetRawHTML => "get_raw_html",
        BrowserCommand::ExecuteBinary(_) => "execute_binary",
        BrowserCommand::StoreKnowledge { .. } => "store_knowledge",
        BrowserCommand::QueryKnowledge { .. } => "query_knowledge",
        BrowserCommand::GetBinaryCapabilities => "get_binary_capabilities",
        BrowserCommand::ResolveName { .. } => "resolve_name",
        BrowserCommand::ResolveNames { .. } => "resolve_names",
        BrowserCommand::FindProviders { .. } => "find_providers",
        BrowserCommand::PublishName { .. } => "publish_name",
        BrowserCommand::FetchName { .. } => "fetch_name",
        BrowserCommand::CrawlNames { .. } => "crawl_names",
        BrowserCommand::PublishResource { .. } => "publish_resource",
        BrowserCommand::ReadResource { .. } => "read_resource",
        BrowserCommand::NamespaceStatus => "namespace_status",
        BrowserCommand::MeshCall { .. } => "mesh_call",
        BrowserCommand::ToolCall(_) => "tool_call",
        BrowserCommand::CapabilityQuery(_) => "capability_query",
        BrowserCommand::DeleteResource { .. } => "delete_resource",
        BrowserCommand::DeleteKnowledge { .. } => "delete_knowledge",
    }
}

/// What a caller must be granted for each of the 21 commands, by wire name, in
/// the order of [`spine_protocol::COMMAND_NAMES`]. Built by classifying one
/// representative of each command, so it cannot disagree with [`classify`].
/// For tools that tell an operator what a grant allows.
pub fn command_requirements() -> Vec<(&'static str, Requirement)> {
    representative_commands()
        .iter()
        .map(|command| (command_name(command), classify(command)))
        .collect()
}

/// One well-formed value of each of the 21 commands, in the order of
/// [`spine_protocol::COMMAND_NAMES`]. For tools and tests that must go through
/// every command; none of them is meant to succeed against a node.
pub fn representative_commands() -> Vec<BrowserCommand> {
    let null = serde_json::Value::Null;
    vec![
        BrowserCommand::Navigate {
            url: "https://example.org/".to_string(),
        },
        BrowserCommand::GetUR,
        BrowserCommand::GetRawHTML,
        BrowserCommand::ExecuteBinary(spine_protocol::SpineBinary {
            instructions: Vec::new(),
            data: Vec::new(),
            render_start: 0,
            exported_functions: std::collections::BTreeMap::new(),
            capabilities: Vec::new(),
        }),
        BrowserCommand::StoreKnowledge {
            key: "k".to_string(),
            value: null.clone(),
            tags: Vec::new(),
        },
        BrowserCommand::QueryKnowledge {
            query: String::new(),
            tags: Vec::new(),
            limit: 1,
        },
        BrowserCommand::GetBinaryCapabilities,
        BrowserCommand::ResolveName {
            name: "spine://cap:web.search/".to_string(),
            if_none_match: None,
        },
        BrowserCommand::ResolveNames { names: Vec::new() },
        BrowserCommand::FindProviders {
            capability: "web.search".to_string(),
            limit: None,
        },
        BrowserCommand::PublishName {
            record: null.clone(),
        },
        BrowserCommand::FetchName {
            name: "spine://cap:web.search/".to_string(),
            if_none_match: None,
        },
        BrowserCommand::CrawlNames {
            seed: "spine://cap:web.search/".to_string(),
            max_depth: None,
            max_visits: None,
        },
        BrowserCommand::PublishResource {
            record: null.clone(),
            content_type: "text/plain".to_string(),
            data: Vec::new(),
        },
        BrowserCommand::ReadResource {
            hash: [0u8; 32],
            offset: 0,
            max_bytes: 1,
        },
        BrowserCommand::NamespaceStatus,
        BrowserCommand::MeshCall {
            peer_id: String::new(),
            peer_key: [0u8; 32],
            payload: null,
        },
        BrowserCommand::ToolCall(spine_protocol::ToolCall::new(
            "spine.content/hash",
            serde_json::Value::Null,
        )),
        BrowserCommand::CapabilityQuery(spine_protocol::CapabilityQuery {
            selector: spine_protocol::CapabilitySelector::All,
        }),
        BrowserCommand::DeleteResource {
            hash: [0u8; 32],
            owner: [0u8; 32],
            nonce: [0u8; 16],
            proof: [0u8; 64],
        },
        BrowserCommand::DeleteKnowledge {
            key: "k".to_string(),
        },
    ]
}

/// The pattern that covers the whole resource tree of the node with this key:
/// `["node"]` and everything below it.
pub fn node_tree(node: PublicKey) -> ResourcePattern {
    ResourcePattern {
        owner: node,
        path: vec![NODE_ROOT.to_string()],
        prefix: true,
    }
}

/// The operation hash of a command:
/// `SHA-256("spine-authority-op-v1" || 0x00 || bytes)` over the exact bytes of
/// the command as they were on the wire (a plain `REQUEST` body, or the
/// `command` item of an `AUTH_REQUEST` body). An invocation's `op` must equal
/// it. It is [`spine_protocol::auth::command_op`], which the client computes.
///
/// The node computes it from the bytes it received. For deterministic CBOR,
/// which a decoded body always is, those are also the bytes of the decoded
/// command's one encoding.
pub fn operation_hash(command_body: &[u8]) -> [u8; 32] {
    spine_protocol::auth::command_op(command_body)
}

/// Verification policy of an [`AuthorityGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateSettings {
    /// Clock skew tolerated, in seconds; reduced to
    /// [`MAX_CLOCK_SKEW_SECS`] if larger. Default 0.
    pub skew_secs: u64,
    /// Oldest an invocation may be, in seconds. Default 60.
    pub max_invocation_age_secs: u64,
    /// How old revocation data may be for each effect class. Default: 0 for
    /// every class, so the data must be current as of `now`.
    pub revocation_bounds: RevocationBounds,
    /// Bounds of the usage ledger.
    pub ledger: LedgerConfig,
}

impl Default for GateSettings {
    fn default() -> GateSettings {
        GateSettings {
            skew_secs: 0,
            max_invocation_age_secs: 60,
            revocation_bounds: RevocationBounds::default(),
            ledger: LedgerConfig::default(),
        }
    }
}

/// Why the gate refused, in full. For the node's own log; never sent to the
/// caller, who is told the step alone ([`Refusal::step`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalCause {
    /// One of the eleven verification steps refused.
    Verification(Denial),
    /// The invocation names another action than the command's.
    ActionMismatch,
    /// The invocation declares a weaker effect class than the command's.
    EffectTooWeak,
    /// The invocation does not name exactly the command's node resource.
    ResourceMismatch,
    /// The invocation's `op` is not the hash of the command body.
    OperationMismatch,
    /// The ledger refused the charge.
    Charge(ChargeError),
    /// The revocation set could not be read (its lock is poisoned).
    RevocationsUnavailable,
    /// The usage ledger could not be used: its lock is poisoned, or a durable
    /// ledger could not write the charge to its backend.
    LedgerUnavailable,
    /// The connection proved a key with `IDENTIFY` and the invocation's
    /// invoker is another key (`docs/spec/00-wire.md` 6.6, 8.5). Reported as
    /// step 9, which is where the invocation's invoker is judged.
    IdentityMismatch,
}

impl RefusalCause {
    /// The verification step this cause is reported as, 1 to 11.
    ///
    /// The four command-binding causes are step 10: they are the part of "the
    /// operation falls within the last grant" that needs to know the
    /// operation. A charge refused for a replayed nonce is step 9; any other
    /// charge failure is step 11.
    pub fn step(&self) -> u8 {
        match self {
            RefusalCause::Verification(denial) => denial.step(),
            RefusalCause::ActionMismatch
            | RefusalCause::EffectTooWeak
            | RefusalCause::ResourceMismatch
            | RefusalCause::OperationMismatch => 10,
            RefusalCause::IdentityMismatch => 9,
            RefusalCause::Charge(ChargeError::NonceReplayed) => 9,
            RefusalCause::Charge(_) => 11,
            RefusalCause::RevocationsUnavailable => 8,
            RefusalCause::LedgerUnavailable => 11,
        }
    }
}

impl std::fmt::Display for RefusalCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RefusalCause::Verification(denial) => write!(f, "{denial}"),
            RefusalCause::ActionMismatch => {
                f.write_str("step 10: the invocation names another action than the command's")
            }
            RefusalCause::EffectTooWeak => f.write_str(
                "step 10: the invocation declares a weaker effect class than the command's",
            ),
            RefusalCause::ResourceMismatch => f.write_str(
                "step 10: the invocation does not name exactly the command's node resource",
            ),
            RefusalCause::OperationMismatch => {
                f.write_str("step 10: the invocation is for another operation")
            }
            RefusalCause::Charge(error) => write!(f, "step {}: {error}", self.step()),
            RefusalCause::RevocationsUnavailable => {
                f.write_str("step 8: the revocation set is unavailable")
            }
            RefusalCause::LedgerUnavailable => {
                f.write_str("step 11: the usage ledger is unavailable")
            }
            RefusalCause::IdentityMismatch => f.write_str(
                "step 9: the invocation's invoker is not the key this connection proved",
            ),
        }
    }
}

/// Stable names of the eleven steps, for a wire error later.
const STEP_NAMES: [&str; 11] = [
    "authority_step_1",
    "authority_step_2",
    "authority_step_3",
    "authority_step_4",
    "authority_step_5",
    "authority_step_6",
    "authority_step_7",
    "authority_step_8",
    "authority_step_9",
    "authority_step_10",
    "authority_step_11",
];

/// A refusal by the gate.
///
/// What may be told to the caller is the step number ([`Refusal::step`]) or
/// its stable name ([`Refusal::name`]) and nothing else, as the spec
/// requires. `Display` prints only that. [`Refusal::cause`] and `Debug` carry
/// the reason and are for the node's own log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    cause: RefusalCause,
}

impl Refusal {
    /// The number of the step that refused, 1 to 11.
    pub fn step(&self) -> u8 {
        self.cause.step()
    }

    /// A short stable name for the step: `authority_step_1` to
    /// `authority_step_11`.
    pub fn name(&self) -> &'static str {
        let index = usize::from(self.step()).saturating_sub(1);
        STEP_NAMES
            .get(index)
            .copied()
            .unwrap_or("authority_refused")
    }

    /// The full reason. Do not send it to the caller.
    pub fn cause(&self) -> RefusalCause {
        self.cause
    }
}

impl From<RefusalCause> for Refusal {
    fn from(cause: RefusalCause) -> Refusal {
        Refusal { cause }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "authority refused at step {}", self.step())
    }
}

impl std::error::Error for Refusal {}

/// The ledger a gate holds: in memory only, or mirrored in a backend. Private
/// so that the gate's checks and their order do not depend on which.
#[derive(Debug)]
enum GateLedger {
    Memory(MemoryLedger),
    Durable(Box<DurableLedger>),
}

impl GateLedger {
    fn charge(&mut self, decision: &Decision) -> Result<(), RefusalCause> {
        match self {
            GateLedger::Memory(ledger) => ledger.charge(decision).map_err(RefusalCause::Charge),
            GateLedger::Durable(ledger) => ledger.charge(decision).map_err(|error| match error {
                DurableChargeError::Charge(error) => RefusalCause::Charge(error),
                DurableChargeError::Storage => RefusalCause::LedgerUnavailable,
            }),
        }
    }
}

impl UsageLedger for GateLedger {
    fn nonce_seen(&self, invoker: &PublicKey, nonce: &[u8; 16]) -> bool {
        match self {
            GateLedger::Memory(ledger) => ledger.nonce_seen(invoker, nonce),
            GateLedger::Durable(ledger) => ledger.nonce_seen(invoker, nonce),
        }
    }

    fn spent(&self, id: &GrantId, now: u64) -> Option<Spent> {
        match self {
            GateLedger::Memory(ledger) => ledger.spent(id, now),
            GateLedger::Durable(ledger) => ledger.spent(id, now),
        }
    }

    fn low_water(&self) -> u64 {
        match self {
            GateLedger::Memory(ledger) => ledger.low_water(),
            GateLedger::Durable(ledger) => ledger.low_water(),
        }
    }
}

/// What phase 1 of [`AuthorityGate::authorize`] read from the ledger, so that
/// verification can run without the ledger's lock. It answers the two checks
/// of step 9 that need the ledger from what was read, and answers `spent` with
/// "nothing" (the limits are checked for real, under the lock, by
/// [`recheck_ledger`] and the charge). Verification therefore refuses a stale
/// or replayed invocation at the same point as it would against the ledger
/// itself, before any signature is verified.
struct LedgerSnapshot {
    low_water: u64,
    /// The invoker and nonce of the invocation, and whether the ledger had
    /// seen them. `None`: the invocation did not decode, so verification
    /// refuses it before it asks.
    nonce: Option<(PublicKey, [u8; 16], bool)>,
}

impl LedgerSnapshot {
    fn take(ledger: &GateLedger, invocation_bytes: &[u8]) -> LedgerSnapshot {
        let nonce = Invocation::decode(invocation_bytes).ok().map(|invocation| {
            let body = &invocation.body;
            let seen = ledger.nonce_seen(&body.invoker, &body.nonce);
            (body.invoker, body.nonce, seen)
        });
        LedgerSnapshot {
            low_water: ledger.low_water(),
            nonce,
        }
    }
}

impl UsageLedger for LedgerSnapshot {
    fn nonce_seen(&self, invoker: &PublicKey, nonce: &[u8; 16]) -> bool {
        match self.nonce {
            Some((snapshot_invoker, snapshot_nonce, seen))
                if snapshot_invoker == *invoker && snapshot_nonce == *nonce =>
            {
                seen
            }
            // Asked about something else than was read: refuse.
            _ => true,
        }
    }

    fn spent(&self, _id: &GrantId, _now: u64) -> Option<Spent> {
        Some(Spent::default())
    }

    fn low_water(&self) -> u64 {
        self.low_water
    }
}

/// Most signed revocation records one gate holds at once, over its whole life.
/// Records are never dropped while the node runs (a revocation is permanent),
/// so a reload that would take the union past this refuses instead.
pub const MAX_GATE_REVOCATIONS: usize = 65_536;

/// What the gate knows about revocation (step 8): grant ids the operator
/// vouches for ([`AuthorityGate::revoke`]), signed records from a local source
/// ([`AuthorityGate::add_revocation_records`]), and the time the data is
/// complete as of.
#[derive(Debug, Default)]
struct GateRevocations {
    set: RevocationSet,
    /// Verified records by the grant they name.
    records: BTreeMap<GrantId, Vec<Revocation>>,
    count: usize,
    /// Last accepted signed feed head per publisher: `(sequence, digest, as_of)`.
    feed_heads: BTreeMap<PublicKey, (u64, [u8; 32], u64)>,
    /// Completeness time stated by [`AuthorityGate::refresh_revocations`];
    /// it counts for every source.
    general_as_of: Option<u64>,
    /// Completeness time of the local source (last successful load).
    local_as_of: Option<u64>,
    /// Completeness time of the signed feed (newest accepted head).
    feed_as_of: Option<u64>,
    /// The local source is configured, so its freshness gates the data.
    local_required: bool,
    /// The signed feed is configured, so its freshness gates the data.
    feed_required: bool,
}

impl GateRevocations {
    /// Recomputes `set.as_of`, the time judged against the staleness bounds.
    /// With no source declared it is the newest time any writer stated. With
    /// sources declared it is the OLDEST of them, and a declared source that
    /// has never loaded makes it unknown (every invocation is refused at
    /// step 8).
    fn recompute_as_of(&mut self) {
        fn newest(a: Option<u64>, b: Option<u64>) -> Option<u64> {
            match (a, b) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            }
        }
        let local = newest(self.local_as_of, self.general_as_of);
        let feed = newest(self.feed_as_of, self.general_as_of);
        self.set.as_of = match (self.local_required, self.feed_required) {
            (false, false) => newest(local, feed),
            (true, false) => local,
            (false, true) => feed,
            (true, true) => match (local, feed) {
                (Some(l), Some(f)) => Some(l.min(f)),
                _ => None,
            },
        };
    }
}

impl RevocationView for GateRevocations {
    fn is_revoked(&self, id: &GrantId) -> bool {
        self.set.revoked.contains(id) || self.records.contains_key(id)
    }

    /// A vouched id counts whoever vouched. A signed record counts only if its
    /// signer issued the revoked grant or one above it in this chain
    /// ([`Revocation::is_authorized_by`]).
    fn chain_revoked(&self, chain: &Chain, ids: &[GrantId]) -> bool {
        if ids.len() != chain.len() {
            return true;
        }
        ids.iter().any(|id| {
            self.set.revoked.contains(id)
                || self
                    .records
                    .get(id)
                    .is_some_and(|records| records.iter().any(|r| r.is_authorized_by(chain)))
        })
    }

    fn data_age_secs(&self, now: u64) -> Option<u64> {
        self.set.data_age_secs(now)
    }
}

/// An invocation the gate accepted and charged. The command may now run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorized {
    /// The decoded invocation.
    pub invocation: Invocation,
    /// What verification decided and the ledger was charged.
    pub decision: Decision,
    /// What the command required.
    pub requirement: Requirement,
    /// Public key of the trusted root grant issuer for this chain (`chain[0].body.iss`).
    pub root_issuer: PublicKey,
    /// Public key of the root grant's audience (`chain[0].body.aud`): the
    /// tenant/principal to whom the root grant was issued. Sub-delegates in
    /// `chain[1..]` share this principal for task/knowledge ownership and quota.
    pub root_principal: PublicKey,
}

/// The node's enforcement point for layer 3.
///
/// One gate serves every connection of a node: the ledger and the revocation
/// set are shared, so limits and nonces hold across callers.
#[derive(Debug)]
pub struct AuthorityGate {
    recipient: PublicKey,
    trusted_roots: Vec<PublicKey>,
    settings: GateSettings,
    revocations: RwLock<GateRevocations>,
    ledger: Mutex<GateLedger>,
}

impl AuthorityGate {
    /// A gate for the node with key `recipient` that accepts chains rooted at
    /// `trusted_roots` (empty accepts none).
    ///
    /// The gate starts with no revocation data, so it refuses everything at
    /// step 8 until [`AuthorityGate::refresh_revocations`] is called.
    pub fn new(
        recipient: PublicKey,
        trusted_roots: Vec<PublicKey>,
        settings: GateSettings,
    ) -> AuthorityGate {
        let settings = GateSettings {
            skew_secs: settings.skew_secs.min(MAX_CLOCK_SKEW_SECS),
            ..settings
        };
        AuthorityGate::with_ledger(
            recipient,
            trusted_roots,
            settings,
            GateLedger::Memory(MemoryLedger::with_config(settings.ledger)),
        )
    }

    /// Like [`AuthorityGate::new`], with a usage ledger that survives a
    /// restart: charges are written to `backend` before they count, and the
    /// ledger found there is restored (`now` is the node's clock, Unix
    /// seconds). A charge whose write fails is refused at step 11. It refuses
    /// to open on a row that cannot be tied to a nonce or a grant
    /// ([`LedgerOpenError`]). See [`crate::authority_ledger`].
    pub fn new_durable(
        recipient: PublicKey,
        trusted_roots: Vec<PublicKey>,
        settings: GateSettings,
        backend: Arc<dyn StorageBackend>,
        now: u64,
    ) -> Result<AuthorityGate, LedgerOpenError> {
        let settings = GateSettings {
            skew_secs: settings.skew_secs.min(MAX_CLOCK_SKEW_SECS),
            ..settings
        };
        let ledger = DurableLedger::open(backend, settings.ledger, now)?;
        Ok(AuthorityGate::with_ledger(
            recipient,
            trusted_roots,
            settings,
            GateLedger::Durable(Box::new(ledger)),
        ))
    }

    fn with_ledger(
        recipient: PublicKey,
        trusted_roots: Vec<PublicKey>,
        settings: GateSettings,
        ledger: GateLedger,
    ) -> AuthorityGate {
        AuthorityGate {
            recipient,
            trusted_roots,
            settings,
            revocations: RwLock::new(GateRevocations::default()),
            ledger: Mutex::new(ledger),
        }
    }

    /// A gate for single-user mode: the only trusted root is the node itself.
    pub fn single_user(recipient: PublicKey, settings: GateSettings) -> AuthorityGate {
        AuthorityGate::new(recipient, vec![recipient], settings)
    }

    /// A gate with the policy of an `[authority]` section: the node's own key
    /// and the configured `trusted_roots` as roots, and the configured skew
    /// and invocation age. `mode` is not looked at; whether to consult the
    /// gate is the caller's decision.
    pub fn from_config(
        recipient: PublicKey,
        config: &AuthorityConfig,
    ) -> anyhow::Result<AuthorityGate> {
        let mut roots: Vec<PublicKey> = vec![recipient];
        for key in config.trusted_root_keys()? {
            if !roots.contains(&key) {
                roots.push(key);
            }
        }
        let settings = GateSettings {
            skew_secs: config.skew_secs,
            max_invocation_age_secs: config.max_invocation_age_secs,
            ..GateSettings::default()
        };
        Ok(AuthorityGate::new(recipient, roots, settings))
    }

    /// The node's key: the recipient every invocation must name.
    pub fn recipient(&self) -> PublicKey {
        self.recipient
    }

    /// The ledger's low-water mark: no invocation dated before it is accepted.
    /// It only rises, so it can be ahead of the clock after the clock has been
    /// stepped forward and corrected (`spine authority reset-floor`).
    pub fn low_water(&self) -> u64 {
        let ledger = self.ledger.lock().unwrap_or_else(PoisonError::into_inner);
        UsageLedger::low_water(&*ledger)
    }

    /// Oldest an invocation may be, in seconds (`max_invocation_age_secs`).
    pub fn max_invocation_age_secs(&self) -> u64 {
        self.settings.max_invocation_age_secs
    }

    /// The keys accepted as the root of a chain.
    pub fn trusted_roots(&self) -> &[PublicKey] {
        self.trusted_roots.as_slice()
    }

    /// The verification policy, with the skew already clamped.
    pub fn settings(&self) -> GateSettings {
        self.settings
    }

    /// Issues the root grant of single-user mode. Pure: no clock, no random
    /// source, no file.
    ///
    /// `signer` is the node's key. The grant gives `audience` the whole node
    /// tree ([`node_tree`]) with all four actions, effect ceiling
    /// `irreversible`, no limits, role `principal`, valid from `now` for
    /// `ttl_secs`, and delegable through as many links as a chain allows.
    /// `nonce` distinguishes it from another grant with the same fields; use
    /// 16 random bytes. A `ttl_secs` of 0 is refused (empty window).
    pub fn issue_self_root(
        signer: &SigningKey,
        audience: PublicKey,
        now: u64,
        ttl_secs: u64,
        nonce: [u8; 16],
    ) -> Result<Grant, IssueError> {
        let node: PublicKey = signer.verifying_key().to_bytes();
        let spec = GrantSpec {
            aud: audience,
            role: "principal".to_string(),
            res: vec![node_tree(node)],
            act: vec![Action::Read, Action::Invoke, Action::Publish, Action::Admin],
            effect: Effect::Irreversible,
            delegable: (MAX_CHAIN_DEPTH - 1) as u32,
            nbf: now,
            exp: now.saturating_add(ttl_secs),
            limits: Limits::default(),
            caveats: Vec::new(),
            nonce,
        };
        Grant::issue_root(signer, spec)
    }

    /// Marks a grant as revoked. Permanent for the life of the gate. The
    /// caller vouches for the id: no signed record is checked here.
    pub fn revoke(&self, id: GrantId) {
        let mut state = self
            .revocations
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        state.set.revoke(id);
    }

    /// Declares which revocation sources this gate relies on: the local
    /// source (`revocations_path`) and the signed feed (`revocations_feed_name`).
    /// Once any is declared, the data counts as complete only as of the OLDEST
    /// declared source, and a declared source that has not loaded yet counts as
    /// never fresh. With none declared (the default) the newest time any caller
    /// stated is used. Call before the gate is shared.
    pub fn set_revocation_sources(&mut self, local: bool, feed: bool) {
        let mut state = self
            .revocations
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        state.local_required = local;
        state.feed_required = feed;
        state.recompute_as_of();
    }

    /// Replaces the staleness bounds of step 8. Call before the gate is shared.
    pub fn set_revocation_bounds(&mut self, bounds: RevocationBounds) {
        self.settings.revocation_bounds = bounds;
    }

    /// Takes in signed revocation records from a local source and states that
    /// the gate's revocation data is complete as of `as_of` (Unix seconds,
    /// only moving forward).
    ///
    /// Every record must pass [`Revocation::verify`] (version and signature),
    /// or nothing is taken in. Records already held stay: a revocation is
    /// permanent, so a record that has gone from the source does not un-revoke
    /// anything for the life of the gate. Whether the signer had the right to
    /// revoke the grant is decided per chain at step 8, not here. Refused
    /// without change if the union would pass [`MAX_GATE_REVOCATIONS`].
    /// Returns the number of records held after the call.
    pub fn add_revocation_records(
        &self,
        records: Vec<Revocation>,
        as_of: u64,
    ) -> Result<usize, FeedError> {
        for record in &records {
            record.verify()?;
        }
        let mut state = self
            .revocations
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let mut fresh: Vec<Revocation> = Vec::new();
        for record in records {
            let known = state
                .records
                .get(&record.body.grant)
                .is_some_and(|held| held.contains(&record));
            if !known && !fresh.contains(&record) {
                fresh.push(record);
            }
        }
        if state.count.saturating_add(fresh.len()) > MAX_GATE_REVOCATIONS {
            return Err(FeedError::TooMany);
        }
        for record in fresh {
            state.count += 1;
            state
                .records
                .entry(record.body.grant)
                .or_default()
                .push(record);
        }
        let newest = state
            .local_as_of
            .map_or(as_of, |current| current.max(as_of));
        state.local_as_of = Some(newest);
        state.recompute_as_of();
        Ok(state.count)
    }

    /// Verifies and loads a signed revocation feed (`FeedHead` + revocations)
    /// from `publisher` using [`RevocationFeed::load`], enforcing strict
    /// monotonic sequence numbers per publisher and advancing the gate's
    /// completeness time to `head.body.as_of` (never `now`).
    ///
    /// Re-loading the exact same `(sequence, digest, as_of)` head is an
    /// idempotent no-op (leaving `as_of` unchanged so staleness still ages);
    /// a lower sequence or a conflicting head at the same sequence is refused
    /// with [`FeedError::SequenceRollback`].
    ///
    /// Returns `(total_revocation_records_held, head_as_of)`.
    pub fn load_revocation_feed(
        &self,
        head: &FeedHead,
        revocations: Vec<Revocation>,
        publisher: PublicKey,
        now: u64,
    ) -> Result<(usize, u64), FeedError> {
        let last_seen = {
            let state = self
                .revocations
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            state.feed_heads.get(&publisher).copied()
        };
        if let Some((last_seq, last_digest, last_as_of)) = last_seen {
            if head.body.sequence == last_seq {
                head.verify(&publisher)?;
                if head.body.as_of > now {
                    return Err(FeedError::FutureHead);
                }
                if head.body.digest != last_digest || head.body.as_of != last_as_of {
                    return Err(FeedError::SequenceRollback);
                }
                let state = self
                    .revocations
                    .read()
                    .unwrap_or_else(PoisonError::into_inner);
                return Ok((state.count, last_as_of));
            }
        }
        let check = FeedCheck {
            publisher,
            last_seen_sequence: last_seen.map(|(seq, _, _)| seq),
            now,
        };
        let _verified = RevocationFeed::load(revocations.clone(), head, &check)?;
        let mut state = self
            .revocations
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((current_seq, current_digest, current_as_of)) =
            state.feed_heads.get(&publisher).copied()
        {
            if head.body.sequence < current_seq {
                return Err(FeedError::SequenceRollback);
            }
            if head.body.sequence == current_seq {
                if head.body.digest != current_digest || head.body.as_of != current_as_of {
                    return Err(FeedError::SequenceRollback);
                }
                return Ok((state.count, current_as_of));
            }
        }
        let mut fresh: Vec<Revocation> = Vec::new();
        for record in revocations {
            let known = state
                .records
                .get(&record.body.grant)
                .is_some_and(|held| held.contains(&record));
            if !known && !fresh.contains(&record) {
                fresh.push(record);
            }
        }
        if state.count.saturating_add(fresh.len()) > MAX_GATE_REVOCATIONS {
            return Err(FeedError::TooMany);
        }
        for record in fresh {
            state.count += 1;
            state
                .records
                .entry(record.body.grant)
                .or_default()
                .push(record);
        }
        let head_as_of = head.body.as_of;
        state.feed_heads.insert(
            publisher,
            (head.body.sequence, head.body.digest, head_as_of),
        );
        let newest = state
            .feed_as_of
            .map_or(head_as_of, |current| current.max(head_as_of));
        state.feed_as_of = Some(newest);
        state.recompute_as_of();
        Ok((state.count, head_as_of))
    }

    /// Last verified feed sequence seen from `publisher`, if any.
    pub fn last_feed_sequence(&self, publisher: &PublicKey) -> Option<u64> {
        self.revocations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .feed_heads
            .get(publisher)
            .map(|(seq, _, _)| *seq)
    }

    /// Whether step 8 would find a grant of `chain` revoked, as of the data
    /// held now. `ids` are the ids of `chain.grants`, in order. Read-only.
    pub fn is_chain_revoked(&self, chain: &Chain, ids: &[GrantId]) -> bool {
        self.revocations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .chain_revoked(chain, ids)
    }

    /// Signed revocation records held.
    pub fn revocation_record_count(&self) -> usize {
        self.revocations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .count
    }

    /// States that the gate's revocation set is complete as of `as_of` (Unix
    /// seconds). The time only moves forward; an earlier value is ignored.
    pub fn refresh_revocations(&self, as_of: u64) {
        let mut state = self
            .revocations
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let newest = state
            .general_as_of
            .map_or(as_of, |current| current.max(as_of));
        state.general_as_of = Some(newest);
        state.recompute_as_of();
    }

    /// The time as of which the revocation set was last stated complete.
    /// `None`: never, so every invocation is refused at step 8.
    pub fn revocations_as_of(&self) -> Option<u64> {
        self.revocations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .set
            .as_of
    }

    /// Decides whether `command` may run, and charges for it.
    ///
    /// In order:
    ///
    /// 1. The eleven verification steps ([`verify_encoded_with_invocation`]) against this
    ///    node's key, `session`, the trusted roots, the revocation set and a
    ///    snapshot of the ledger.
    /// 2. The invocation's action equals the command's ([`classify`]).
    /// 3. The invocation's declared effect class is the command's or higher.
    /// 4. The invocation names exactly one resource: the command's node
    ///    resource on this node.
    /// 5. The invocation's `op` equals `op_hash` ([`operation_hash`]).
    /// 6. The ledger records the nonce and charges every limited grant of the
    ///    chain.
    ///
    /// Three phases. The ledger lock is held briefly at the start, to read the
    /// low-water mark and whether the nonce was seen, and released; steps 1 to
    /// 5 then run without it, so the up to nine signature verifications of
    /// one request do not queue behind every other connection's. Verification
    /// asks the snapshot the same questions in the same order as it would ask
    /// the ledger, so a stale or replayed invocation is refused before any
    /// signature is verified, with the same denial. The ledger is locked again
    /// for the last phase: [`recheck_ledger`] repeats the ledger-dependent
    /// checks (step 9: below the mark, nonce seen; step 11: the limits)
    /// against the real ledger, and 6 charges it, under that one lock. The
    /// charge checks the nonce, the mark and every limit again and records
    /// atomically, so of two concurrent calls with one nonce, or two that would
    /// together pass a limit, only the first is accepted, whatever each
    /// snapshot said. The revocation read lock is held throughout and the
    /// order is revocations, then ledger. A refusal at any point changes
    /// nothing: no nonce is recorded and nothing is charged. A request that
    /// fails 2 to 5 and would also exceed a limit is refused for 2 to 5.
    pub fn authorize(
        &self,
        chain_bytes: &[Vec<u8>],
        invocation_bytes: &[u8],
        command: &BrowserCommand,
        op_hash: [u8; 32],
        session: [u8; 32],
        now: u64,
    ) -> Result<Authorized, Refusal> {
        let command_bytes_len = spine_protocol::cbor::to_vec(command).map_or(0, |b| b.len());
        self.authorize_measured(
            chain_bytes,
            invocation_bytes,
            command,
            op_hash,
            command_bytes_len,
            session,
            now,
        )
    }

    /// Like [`AuthorityGate::authorize`], using the caller-provided wire
    /// `command_bytes_len` for server-measured `cost` and `bytes` accounting
    /// (avoiding re-encoding the command).
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_measured(
        &self,
        chain_bytes: &[Vec<u8>],
        invocation_bytes: &[u8],
        command: &BrowserCommand,
        op_hash: [u8; 32],
        command_bytes_len: usize,
        session: [u8; 32],
        now: u64,
    ) -> Result<Authorized, Refusal> {
        let requirement = classify(command);
        let (measured_cost, measured_bytes) = measured_command_cost(command, command_bytes_len);
        self.authorize_custom(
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

    /// Core 3-phase gate check for an explicit [`Requirement`] and
    /// server-measured `(measured_cost, measured_bytes)`. Used by both native
    /// `BrowserCommand` requests and authority-governed mesh task RPCs.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_custom(
        &self,
        chain_bytes: &[Vec<u8>],
        invocation_bytes: &[u8],
        requirement: Requirement,
        op_hash: [u8; 32],
        measured_cost: u64,
        measured_bytes: u64,
        session: [u8; 32],
        now: u64,
    ) -> Result<Authorized, Refusal> {
        // Lock order: revocations, then ledger. `revoke` and
        // `refresh_revocations` take only the first.
        let revocations = self
            .revocations
            .read()
            .map_err(|_| Refusal::from(RefusalCause::RevocationsUnavailable))?;

        // Phase 1: the ledger, briefly.
        let snapshot = {
            let ledger = self
                .ledger
                .lock()
                .map_err(|_| Refusal::from(RefusalCause::LedgerUnavailable))?;
            LedgerSnapshot::take(&ledger, invocation_bytes)
        };

        // Phase 2: verification and the gate's own checks, no ledger lock.
        let mut ctx =
            VerifyContext::new(now, self.recipient, session, self.trusted_roots.as_slice());
        ctx.skew_secs = self.settings.skew_secs;
        ctx.max_invocation_age_secs = self.settings.max_invocation_age_secs;
        ctx.revocation_bounds = self.settings.revocation_bounds;

        let (mut decision, invocation) = verify_encoded_with_invocation(
            chain_bytes,
            invocation_bytes,
            &ctx,
            &*revocations,
            &snapshot,
        )
        .map_err(|denial| Refusal::from(RefusalCause::Verification(denial)))?;

        if invocation.body.act != requirement.action {
            return Err(RefusalCause::ActionMismatch.into());
        }
        if invocation.body.effect < requirement.effect {
            return Err(RefusalCause::EffectTooWeak.into());
        }
        let expected = requirement.resource(self.recipient);
        if invocation.body.res.as_slice() != std::slice::from_ref(&expected) {
            return Err(RefusalCause::ResourceMismatch.into());
        }
        if invocation.body.op != op_hash {
            return Err(RefusalCause::OperationMismatch.into());
        }

        // Enforce server-measured cost and bytes floors so a caller declaring
        // 0 cannot bypass grant cost or byte budgets; receipts record the
        // effective charged amounts.
        decision.cost = decision.cost.max(measured_cost);
        decision.bytes = decision.bytes.max(measured_bytes);

        // Phase 3: the ledger is authoritative. Check again what depends on
        // it, so a refusal keeps its step and denial, then charge; the charge
        // checks all of it once more, atomically with the write.
        let mut ledger = self
            .ledger
            .lock()
            .map_err(|_| Refusal::from(RefusalCause::LedgerUnavailable))?;
        recheck_ledger(&decision, &*ledger)
            .map_err(|denial| Refusal::from(RefusalCause::Verification(denial)))?;
        ledger.charge(&decision).map_err(Refusal::from)?;
        drop(ledger);

        let (root_issuer, root_principal) = chain_bytes
            .first()
            .and_then(|first| spine_authority::Grant::decode(first).ok())
            .map(|grant| (grant.body.iss, grant.body.aud))
            .ok_or_else(|| Refusal::from(RefusalCause::LedgerUnavailable))?;

        Ok(Authorized {
            invocation,
            decision,
            requirement,
            root_issuer,
            root_principal,
        })
    }

    /// The signed receipt for an invocation this gate authorized, once the
    /// command has run. `signer` must be the node's key, `result_hash` is a
    /// digest of the result (opaque to layer 3), `transcript` is the digest of
    /// the handshake of the connection the command arrived on (put in the
    /// receipt) and `time` is when it ran.
    ///
    /// There is no receipt for a refusal here: the gate can refuse for a
    /// reason that is not a [`Denial`], and whether to sign refusals at all
    /// is undecided (P25).
    pub fn receipt(
        &self,
        signer: &SigningKey,
        authorized: &Authorized,
        result_hash: [u8; 32],
        transcript: [u8; 32],
        time: u64,
    ) -> Result<Receipt, ReceiptError> {
        if authorized.invocation.body.recipient != self.recipient {
            return Err(ReceiptError::NotRecipient);
        }
        let verdict: Result<Decision, Denial> = Ok(authorized.decision.clone());
        Receipt::issue_for_transcript(
            signer,
            &authorized.invocation,
            &verdict,
            result_hash,
            transcript,
            time,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spine_authority::{InvocationBody, INVOCATION_VERSION};
    use spine_protocol::{
        CapabilityQuery, CapabilitySelector, SpineBinary, ToolCall, COMMAND_NAMES,
    };
    use std::sync::Barrier;

    const NOW: u64 = 5_000;
    const SESSION: [u8; 32] = [0x55; 32];
    const NAME: &str = "spine://cap:web.search/";

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn public(k: &SigningKey) -> PublicKey {
        k.verifying_key().to_bytes()
    }

    fn all_actions() -> Vec<Action> {
        vec![Action::Read, Action::Invoke, Action::Publish, Action::Admin]
    }

    /// One of each command, in declaration order.
    fn every_command() -> Vec<BrowserCommand> {
        let null = serde_json::Value::Null;
        vec![
            BrowserCommand::Navigate {
                url: "https://example.org/".to_string(),
            },
            BrowserCommand::GetUR,
            BrowserCommand::GetRawHTML,
            BrowserCommand::ExecuteBinary(SpineBinary {
                instructions: Vec::new(),
                data: Vec::new(),
                render_start: 0,
                exported_functions: std::collections::BTreeMap::new(),
                capabilities: Vec::new(),
            }),
            BrowserCommand::StoreKnowledge {
                key: "k".to_string(),
                value: null.clone(),
                tags: Vec::new(),
            },
            BrowserCommand::QueryKnowledge {
                query: String::new(),
                tags: Vec::new(),
                limit: 1,
            },
            BrowserCommand::GetBinaryCapabilities,
            BrowserCommand::ResolveName {
                name: NAME.to_string(),
                if_none_match: None,
            },
            BrowserCommand::ResolveNames {
                names: vec![NAME.to_string()],
            },
            BrowserCommand::FindProviders {
                capability: "web.search".to_string(),
                limit: None,
            },
            BrowserCommand::PublishName {
                record: null.clone(),
            },
            BrowserCommand::FetchName {
                name: NAME.to_string(),
                if_none_match: None,
            },
            BrowserCommand::CrawlNames {
                seed: NAME.to_string(),
                max_depth: None,
                max_visits: None,
            },
            BrowserCommand::PublishResource {
                record: null.clone(),
                content_type: "text/plain".to_string(),
                data: Vec::new(),
            },
            BrowserCommand::ReadResource {
                hash: [0u8; 32],
                offset: 0,
                max_bytes: 1,
            },
            BrowserCommand::NamespaceStatus,
            BrowserCommand::MeshCall {
                peer_id: String::new(),
                peer_key: [0u8; 32],
                payload: null.clone(),
            },
            BrowserCommand::ToolCall(ToolCall::new("spine.content/hash", null)),
            BrowserCommand::CapabilityQuery(CapabilityQuery {
                selector: CapabilitySelector::All,
            }),
            BrowserCommand::DeleteResource {
                hash: [0u8; 32],
                owner: [0u8; 32],
                nonce: [0u8; 16],
                proof: [0u8; 64],
            },
            BrowserCommand::DeleteKnowledge {
                key: "k".to_string(),
            },
        ]
    }

    /// The wire name of a command. Exhaustive, like `classify`.
    fn wire_name(command: &BrowserCommand) -> &'static str {
        match command {
            BrowserCommand::Navigate { .. } => "navigate",
            BrowserCommand::GetUR => "get_ur",
            BrowserCommand::GetRawHTML => "get_raw_html",
            BrowserCommand::ExecuteBinary(_) => "execute_binary",
            BrowserCommand::StoreKnowledge { .. } => "store_knowledge",
            BrowserCommand::QueryKnowledge { .. } => "query_knowledge",
            BrowserCommand::GetBinaryCapabilities => "get_binary_capabilities",
            BrowserCommand::ResolveName { .. } => "resolve_name",
            BrowserCommand::ResolveNames { .. } => "resolve_names",
            BrowserCommand::FindProviders { .. } => "find_providers",
            BrowserCommand::PublishName { .. } => "publish_name",
            BrowserCommand::FetchName { .. } => "fetch_name",
            BrowserCommand::CrawlNames { .. } => "crawl_names",
            BrowserCommand::PublishResource { .. } => "publish_resource",
            BrowserCommand::ReadResource { .. } => "read_resource",
            BrowserCommand::NamespaceStatus => "namespace_status",
            BrowserCommand::MeshCall { .. } => "mesh_call",
            BrowserCommand::ToolCall(_) => "tool_call",
            BrowserCommand::CapabilityQuery(_) => "capability_query",
            BrowserCommand::DeleteResource { .. } => "delete_resource",
            BrowserCommand::DeleteKnowledge { .. } => "delete_knowledge",
        }
    }

    /// Stand-in for the hash of the command body: the carrier will hash the
    /// bytes it received; here any value both sides agree on will do.
    fn op_of(command: &BrowserCommand) -> [u8; 32] {
        operation_hash(wire_name(command).as_bytes())
    }

    /// The node (key 9) in single-user mode. It issued itself a root grant
    /// for an operator (key 2), who delegated the whole tree to an agent
    /// (key 3).
    struct World {
        node: SigningKey,
        operator: SigningKey,
        agent: SigningKey,
        gate: AuthorityGate,
        root: Grant,
        leaf: Grant,
    }

    impl World {
        fn new() -> World {
            World::with_leaf_limits(Limits::default())
        }

        fn with_leaf_limits(limits: Limits) -> World {
            let node = key(9);
            let operator = key(2);
            let agent = key(3);
            let gate = AuthorityGate::single_user(public(&node), GateSettings::default());
            gate.refresh_revocations(NOW);
            let root = AuthorityGate::issue_self_root(
                &node,
                public(&operator),
                NOW - 100,
                3_600,
                [1u8; 16],
            )
            .unwrap();
            let leaf = Grant::delegate(
                &operator,
                &root,
                GrantSpec {
                    aud: public(&agent),
                    role: "agent".to_string(),
                    res: vec![node_tree(public(&node))],
                    act: all_actions(),
                    effect: Effect::Irreversible,
                    delegable: 0,
                    nbf: NOW - 100,
                    exp: NOW + 1_000,
                    limits,
                    caveats: Vec::new(),
                    nonce: [2u8; 16],
                },
            )
            .unwrap();
            World {
                node,
                operator,
                agent,
                gate,
                root,
                leaf,
            }
        }

        fn chain(&self) -> Vec<Vec<u8>> {
            vec![self.root.encode().unwrap(), self.leaf.encode().unwrap()]
        }

        /// The invocation body that exactly covers `command`.
        fn body(&self, command: &BrowserCommand, nonce: u8) -> InvocationBody {
            let requirement = classify(command);
            InvocationBody {
                version: INVOCATION_VERSION,
                invoker: public(&self.agent),
                recipient: public(&self.node),
                session: SESSION,
                nonce: [nonce; 16],
                time: NOW,
                exp: NOW + 60,
                res: vec![requirement.resource(public(&self.node))],
                act: requirement.action,
                effect: requirement.effect,
                op: op_of(command),
                leaf: self.leaf.id().unwrap(),
                cost: 0,
                bytes: 0,
            }
        }

        fn sign(&self, body: InvocationBody) -> Vec<u8> {
            Invocation::sign(&self.agent, body)
                .unwrap()
                .encode()
                .unwrap()
        }

        fn attempt_on(
            &self,
            gate: &AuthorityGate,
            command: &BrowserCommand,
            body: InvocationBody,
        ) -> Result<Authorized, Refusal> {
            let chain = self.chain();
            let invocation = self.sign(body);
            gate.authorize(
                chain.as_slice(),
                invocation.as_slice(),
                command,
                op_of(command),
                SESSION,
                NOW,
            )
        }

        fn attempt(
            &self,
            command: &BrowserCommand,
            body: InvocationBody,
        ) -> Result<Authorized, Refusal> {
            self.attempt_on(&self.gate, command, body)
        }
    }

    fn navigate() -> BrowserCommand {
        BrowserCommand::Navigate {
            url: "https://example.org/".to_string(),
        }
    }

    fn resolve() -> BrowserCommand {
        BrowserCommand::ResolveName {
            name: NAME.to_string(),
            if_none_match: None,
        }
    }

    #[test]
    fn the_representative_commands_are_the_21_in_wire_order() {
        let names: Vec<&str> = command_requirements().iter().map(|(n, _)| *n).collect();
        assert_eq!(names, COMMAND_NAMES.to_vec());
        let commands = representative_commands();
        assert_eq!(commands.len(), 21);
        for (command, name) in commands.iter().zip(COMMAND_NAMES) {
            assert_eq!(wire_name(command), name);
        }
    }

    #[test]
    fn every_command_is_classified_and_no_mutating_command_is_a_read() {
        let commands = every_command();
        let names: Vec<&str> = commands.iter().map(wire_name).collect();
        assert_eq!(names, COMMAND_NAMES.to_vec());

        // The commands that send nothing, sign nothing, run nothing and store
        // nothing. Every other command must not be classified as a read.
        let read_only = [
            "get_ur",
            "get_raw_html",
            "query_knowledge",
            "get_binary_capabilities",
            "read_resource",
            "namespace_status",
            "capability_query",
        ];
        for command in &commands {
            let name = wire_name(command);
            let requirement = classify(command);
            assert_eq!(requirement.node_path.len(), 2, "{name}");
            assert_eq!(requirement.node_path[0], NODE_ROOT, "{name}");
            assert!(
                NodeArea::ALL
                    .iter()
                    .any(|area| area.as_str() == requirement.node_path[1]),
                "{name}"
            );
            assert!(requirement.resource([7u8; 32]).validate().is_ok(), "{name}");
            assert!(node_tree([7u8; 32]).contains(&requirement.resource([7u8; 32])));
            if read_only.contains(&name) {
                assert_eq!(requirement.action, Action::Read, "{name}");
                assert_eq!(requirement.effect, Effect::Read, "{name}");
            } else {
                assert_ne!(requirement.action, Action::Read, "{name}");
                assert!(requirement.effect > Effect::Read, "{name}");
            }
        }
    }

    #[test]
    fn commands_that_reach_outside_the_node_are_irreversible_invocations_or_publications() {
        for command in every_command() {
            let name = wire_name(&command);
            let requirement = classify(&command);
            match name {
                "navigate" | "execute_binary" | "mesh_call" | "tool_call" => {
                    assert_eq!(requirement.action, Action::Invoke, "{name}");
                    assert_eq!(requirement.effect, Effect::Irreversible, "{name}");
                }
                "publish_name" | "publish_resource" | "delete_resource" => {
                    assert_eq!(requirement.action, Action::Publish, "{name}");
                    assert_eq!(requirement.effect, Effect::Irreversible, "{name}");
                }
                _ => {}
            }
        }
    }

    #[test]
    fn the_delete_commands_are_classified_as_the_spec_table_says() {
        let delete_resource = classify(&BrowserCommand::DeleteResource {
            hash: [0u8; 32],
            owner: [0u8; 32],
            nonce: [0u8; 16],
            proof: [0u8; 64],
        });
        assert_eq!(delete_resource.action, Action::Publish);
        assert_eq!(delete_resource.effect, Effect::Irreversible);
        assert_eq!(delete_resource.node_path, NodeArea::Resources.path());
        let delete_knowledge = classify(&BrowserCommand::DeleteKnowledge { key: String::new() });
        assert_eq!(delete_knowledge.action, Action::Invoke);
        assert_eq!(delete_knowledge.effect, Effect::Reversible);
        assert_eq!(delete_knowledge.node_path, NodeArea::Knowledge.path());
        assert_eq!(every_command().len(), COMMAND_NAMES.len());
    }

    #[test]
    fn area_names_are_distinct_valid_segments() {
        for (index, area) in NodeArea::ALL.iter().enumerate() {
            assert!(!area.as_str().is_empty());
            assert!(NodeArea::ALL[index + 1..]
                .iter()
                .all(|other| other.as_str() != area.as_str()));
            assert_eq!(
                area.path(),
                vec![NODE_ROOT.to_string(), area.as_str().to_string()]
            );
        }
    }

    #[test]
    fn a_matching_invocation_is_authorized_for_every_command() {
        let world = World::new();
        for (index, command) in every_command().iter().enumerate() {
            let nonce = u8::try_from(index).unwrap() + 1;
            let authorized = world
                .attempt(command, world.body(command, nonce))
                .unwrap_or_else(|refusal| panic!("{}: {refusal:?}", wire_name(command)));
            assert_eq!(authorized.requirement, classify(command));
            assert_eq!(authorized.decision.chain_ids.len(), 2);
            assert_eq!(authorized.invocation.body.op, op_of(command));
        }
    }

    #[test]
    fn a_self_issued_root_authorizes_its_audience_directly() {
        let world = World::new();
        let command = BrowserCommand::NamespaceStatus;
        let root =
            AuthorityGate::issue_self_root(&world.node, public(&world.agent), NOW, 60, [3u8; 16])
                .unwrap();
        assert_eq!(root.body.iss, public(&world.node));
        assert_eq!(root.body.parent, None);
        assert_eq!(root.body.act, all_actions());
        assert_eq!(root.body.res, vec![node_tree(public(&world.node))]);
        assert_eq!((root.body.nbf, root.body.exp), (NOW, NOW + 60));

        let mut body = world.body(&command, 1);
        body.leaf = root.id().unwrap();
        let invocation = world.sign(body);
        let chain = [root.encode().unwrap()];
        let authorized = world
            .gate
            .authorize(
                &chain,
                invocation.as_slice(),
                &command,
                op_of(&command),
                SESSION,
                NOW,
            )
            .unwrap();
        assert_eq!(authorized.decision.chain_ids, vec![root.id().unwrap()]);
    }

    #[test]
    fn a_self_issued_root_needs_a_window() {
        let node = key(9);
        let refused = AuthorityGate::issue_self_root(&node, [4u8; 32], NOW, 0, [0u8; 16]);
        assert!(refused.is_err());
        let end_of_time =
            AuthorityGate::issue_self_root(&node, [4u8; 32], NOW, u64::MAX, [0u8; 16]).unwrap();
        assert_eq!(end_of_time.body.exp, u64::MAX);
    }

    #[test]
    fn a_delegate_cannot_be_given_more_than_the_node_tree() {
        let world = World::new();
        let outside = ResourcePattern {
            owner: public(&world.node),
            path: vec!["elsewhere".to_string()],
            prefix: true,
        };
        let refused = Grant::delegate(
            &world.operator,
            &world.root,
            GrantSpec {
                aud: public(&world.agent),
                role: "agent".to_string(),
                res: vec![outside],
                act: vec![Action::Read],
                effect: Effect::Read,
                delegable: 0,
                nbf: NOW,
                exp: NOW + 10,
                limits: Limits::default(),
                caveats: Vec::new(),
                nonce: [5u8; 16],
            },
        );
        assert!(refused.is_err());
    }

    #[test]
    fn a_stronger_declared_effect_is_accepted() {
        let world = World::new();
        let command = resolve();
        assert_eq!(classify(&command).effect, Effect::Reversible);
        let mut body = world.body(&command, 1);
        body.effect = Effect::Irreversible;
        let authorized = world.attempt(&command, body).unwrap();
        assert_eq!(authorized.decision.effect, Effect::Irreversible);
    }

    #[test]
    fn a_wrong_action_is_refused_at_step_10() {
        let world = World::new();
        let command = navigate();
        let mut body = world.body(&command, 1);
        body.act = Action::Read;
        let refusal = world.attempt(&command, body).unwrap_err();
        assert_eq!(refusal.cause(), RefusalCause::ActionMismatch);
        assert_eq!(refusal.step(), 10);
    }

    #[test]
    fn a_weaker_declared_effect_is_refused_at_step_10() {
        let world = World::new();
        let command = navigate();
        for weaker in [Effect::Read, Effect::Reversible] {
            let mut body = world.body(&command, 1);
            body.effect = weaker;
            let refusal = world.attempt(&command, body).unwrap_err();
            assert_eq!(refusal.cause(), RefusalCause::EffectTooWeak);
            assert_eq!(refusal.step(), 10);
        }
    }

    #[test]
    fn a_wrong_resource_is_refused_at_step_10() {
        let world = World::new();
        let command = navigate();
        let node = public(&world.node);
        let right = classify(&command).resource(node);
        let other = classify(&resolve()).resource(node);
        let whole_tree = ResourceName {
            owner: node,
            path: vec![NODE_ROOT.to_string()],
        };
        let below = ResourceName {
            owner: node,
            path: vec![
                NODE_ROOT.to_string(),
                "outbound".to_string(),
                "x".to_string(),
            ],
        };
        for res in [
            vec![other.clone()],
            vec![whole_tree],
            vec![below],
            vec![right.clone(), other],
            vec![right.clone(), right],
        ] {
            let mut body = world.body(&command, 1);
            body.res = res;
            let refusal = world.attempt(&command, body).unwrap_err();
            assert_eq!(refusal.cause(), RefusalCause::ResourceMismatch);
            assert_eq!(refusal.step(), 10);
        }
    }

    #[test]
    fn a_wrong_operation_hash_is_refused_at_step_10_and_charges_nothing() {
        let world = World::new();
        let command = navigate();
        let chain = world.chain();
        let invocation = world.sign(world.body(&command, 1));

        // The invocation was signed for `navigate`; the node is running
        // another body.
        let refusal = world
            .gate
            .authorize(
                chain.as_slice(),
                invocation.as_slice(),
                &command,
                operation_hash(b"another body"),
                SESSION,
                NOW,
            )
            .unwrap_err();
        assert_eq!(refusal.cause(), RefusalCause::OperationMismatch);
        assert_eq!(refusal.step(), 10);

        // The refusal did not spend the nonce: the same invocation is
        // accepted for the command it was signed for.
        assert!(world
            .gate
            .authorize(
                chain.as_slice(),
                invocation.as_slice(),
                &command,
                op_of(&command),
                SESSION,
                NOW,
            )
            .is_ok());
    }

    #[test]
    fn an_untrusted_root_is_refused_at_step_3() {
        let world = World::new();
        let command = BrowserCommand::NamespaceStatus;

        // A gate that trusts no root refuses even the node's own.
        let trusts_none = AuthorityGate::new(public(&world.node), Vec::new(), Default::default());
        trusts_none.refresh_revocations(NOW);
        let refusal = world
            .attempt_on(&trusts_none, &command, world.body(&command, 1))
            .unwrap_err();
        assert_eq!(
            refusal.cause(),
            RefusalCause::Verification(Denial::RootNotAuthoritative)
        );
        assert_eq!(refusal.step(), 3);

        // A stranger roots a chain over its own tree.
        let stranger = key(7);
        let root = Grant::issue_root(
            &stranger,
            GrantSpec {
                aud: public(&world.agent),
                role: "principal".to_string(),
                res: vec![node_tree(public(&stranger))],
                act: all_actions(),
                effect: Effect::Irreversible,
                delegable: 0,
                nbf: NOW - 100,
                exp: NOW + 1_000,
                limits: Limits::default(),
                caveats: Vec::new(),
                nonce: [6u8; 16],
            },
        )
        .unwrap();
        let chain = [root.encode().unwrap()];
        let strangers_resource = classify(&command).resource(public(&stranger));
        let attempt = |gate: &AuthorityGate, res: Vec<ResourceName>, nonce: u8| {
            let mut body = world.body(&command, nonce);
            body.leaf = root.id().unwrap();
            body.res = res;
            let invocation = world.sign(body);
            gate.authorize(
                &chain,
                invocation.as_slice(),
                &command,
                op_of(&command),
                SESSION,
                NOW,
            )
        };

        // Not trusted: step 3.
        let refusal = attempt(&world.gate, vec![strangers_resource.clone()], 2).unwrap_err();
        assert_eq!(refusal.step(), 3);

        // Trusted as a root, it still cannot reach the node's tree (step 3:
        // it does not own it), and its own tree is not what the command
        // needs (step 10).
        let trusts_stranger = AuthorityGate::new(
            public(&world.node),
            vec![public(&world.node), public(&stranger)],
            Default::default(),
        );
        trusts_stranger.refresh_revocations(NOW);
        let nodes_resource = classify(&command).resource(public(&world.node));
        let refusal = attempt(&trusts_stranger, vec![nodes_resource], 3).unwrap_err();
        assert_eq!(refusal.step(), 3);
        let refusal = attempt(&trusts_stranger, vec![strangers_resource], 4).unwrap_err();
        assert_eq!(refusal.cause(), RefusalCause::ResourceMismatch);
    }

    #[test]
    fn a_revoked_grant_is_refused_at_step_8() {
        let command = BrowserCommand::NamespaceStatus;

        let world = World::new();
        assert!(world.attempt(&command, world.body(&command, 1)).is_ok());
        world.gate.revoke(world.leaf.id().unwrap());
        let refusal = world
            .attempt(&command, world.body(&command, 2))
            .unwrap_err();
        assert_eq!(refusal.cause(), RefusalCause::Verification(Denial::Revoked));
        assert_eq!(refusal.step(), 8);

        // Revoking the root revokes what was delegated from it.
        let world = World::new();
        world.gate.revoke(world.root.id().unwrap());
        let refusal = world
            .attempt(&command, world.body(&command, 1))
            .unwrap_err();
        assert_eq!(refusal.step(), 8);
    }

    #[test]
    fn missing_or_stale_revocation_data_is_refused_at_step_8() {
        let world = World::new();
        let command = BrowserCommand::NamespaceStatus;

        let fresh_gate = AuthorityGate::single_user(public(&world.node), Default::default());
        assert_eq!(fresh_gate.revocations_as_of(), None);
        let refusal = world
            .attempt_on(&fresh_gate, &command, world.body(&command, 1))
            .unwrap_err();
        assert_eq!(
            refusal.cause(),
            RefusalCause::Verification(Denial::RevocationDataStale)
        );
        assert_eq!(refusal.step(), 8);

        // One second old is too old under the default bound of 0.
        fresh_gate.refresh_revocations(NOW - 1);
        let refusal = world
            .attempt_on(&fresh_gate, &command, world.body(&command, 1))
            .unwrap_err();
        assert_eq!(refusal.step(), 8);

        fresh_gate.refresh_revocations(NOW);
        assert!(world
            .attempt_on(&fresh_gate, &command, world.body(&command, 1))
            .is_ok());

        // The time never moves back.
        fresh_gate.refresh_revocations(NOW - 50);
        assert_eq!(fresh_gate.revocations_as_of(), Some(NOW));
    }

    /// A gate with the revocation sources declared, bounds left at 0.
    fn gate_with_sources(world: &World, local: bool, feed: bool) -> AuthorityGate {
        let mut gate = AuthorityGate::single_user(public(&world.node), Default::default());
        gate.set_revocation_sources(local, feed);
        gate
    }

    fn feed_head_at(gate: &AuthorityGate, as_of: u64) {
        let publisher = key(42);
        let head = FeedHead::issue(&publisher, 1, as_of, &[]).unwrap();
        gate.load_revocation_feed(&head, Vec::new(), public(&publisher), NOW)
            .unwrap();
    }

    fn is_stale(world: &World, gate: &AuthorityGate, nonce: u8) -> bool {
        let command = BrowserCommand::NamespaceStatus;
        match world.attempt_on(gate, &command, world.body(&command, nonce)) {
            Ok(_) => false,
            Err(refusal) => {
                assert_eq!(
                    refusal.cause(),
                    RefusalCause::Verification(Denial::RevocationDataStale)
                );
                true
            }
        }
    }

    #[test]
    fn revocation_freshness_is_judged_against_the_oldest_configured_source() {
        let world = World::new();

        // Both configured, local fresh, feed never loaded: stale.
        let gate = gate_with_sources(&world, true, true);
        gate.add_revocation_records(Vec::new(), NOW).unwrap();
        assert_eq!(gate.revocations_as_of(), None);
        assert!(is_stale(&world, &gate, 1));

        // Both configured, feed old, local fresh: stale.
        feed_head_at(&gate, NOW - 5);
        assert_eq!(gate.revocations_as_of(), Some(NOW - 5));
        assert!(is_stale(&world, &gate, 2));

        // Both configured, feed fresh, local never loaded: stale.
        let gate = gate_with_sources(&world, true, true);
        feed_head_at(&gate, NOW);
        assert!(is_stale(&world, &gate, 3));

        // Both fresh: not stale.
        let gate = gate_with_sources(&world, true, true);
        gate.add_revocation_records(Vec::new(), NOW).unwrap();
        feed_head_at(&gate, NOW);
        assert_eq!(gate.revocations_as_of(), Some(NOW));
        assert!(!is_stale(&world, &gate, 4));
    }

    #[test]
    fn a_single_configured_revocation_source_behaves_as_before() {
        let world = World::new();

        let local_only = gate_with_sources(&world, true, false);
        assert!(is_stale(&world, &local_only, 1));
        local_only.add_revocation_records(Vec::new(), NOW).unwrap();
        assert!(!is_stale(&world, &local_only, 2));

        let feed_only = gate_with_sources(&world, false, true);
        assert!(is_stale(&world, &feed_only, 3));
        feed_head_at(&feed_only, NOW - 1);
        assert!(is_stale(&world, &feed_only, 4));
        let publisher = key(42);
        let head = FeedHead::issue(&publisher, 2, NOW, &[]).unwrap();
        feed_only
            .load_revocation_feed(&head, Vec::new(), public(&publisher), NOW)
            .unwrap();
        assert!(!is_stale(&world, &feed_only, 5));
    }

    #[test]
    fn a_replayed_nonce_is_refused_at_step_9() {
        let world = World::new();
        let command = resolve();
        assert!(world.attempt(&command, world.body(&command, 1)).is_ok());
        let refusal = world
            .attempt(&command, world.body(&command, 1))
            .unwrap_err();
        assert_eq!(
            refusal.cause(),
            RefusalCause::Verification(Denial::NonceReplayed)
        );
        assert_eq!(refusal.step(), 9);
        assert!(world.attempt(&command, world.body(&command, 2)).is_ok());
    }

    #[test]
    fn a_replay_over_a_corrupted_chain_is_refused_as_a_replay_before_any_signature() {
        let world = World::new();
        let command = resolve();
        assert!(world.attempt(&command, world.body(&command, 1)).is_ok());

        // The same chain with the leaf's signature flipped. The grant id does
        // not cover the signature, so the invocation still cites it.
        let mut bad_leaf = world.leaf.clone();
        bad_leaf.signature[0] ^= 1;
        let bad_chain = vec![world.root.encode().unwrap(), bad_leaf.encode().unwrap()];
        let authorize = |nonce: u8| {
            let invocation = world.sign(world.body(&command, nonce));
            world.gate.authorize(
                bad_chain.as_slice(),
                invocation.as_slice(),
                &command,
                op_of(&command),
                SESSION,
                NOW,
            )
        };

        // A fresh nonce reaches the signature check, so the corruption counts.
        let refusal = authorize(2).unwrap_err();
        assert_eq!(
            refusal.cause(),
            RefusalCause::Verification(Denial::BadGrantSignature)
        );
        // The replayed nonce is refused on the snapshot, before it.
        let refusal = authorize(1).unwrap_err();
        assert_eq!(
            refusal.cause(),
            RefusalCause::Verification(Denial::NonceReplayed)
        );
        assert_eq!(refusal.step(), 9);
    }

    #[test]
    fn a_gate_mismatch_that_would_also_exceed_a_limit_is_refused_for_the_mismatch() {
        let world = World::with_leaf_limits(Limits {
            calls: Some(1),
            ..Limits::default()
        });
        let command = navigate();
        assert!(world.attempt(&command, world.body(&command, 1)).is_ok());

        // The limit is spent, and the action is wrong as well: the gate's
        // check comes first now (it was step 11 when the ledger was locked
        // across verification).
        let mut body = world.body(&command, 2);
        body.act = Action::Read;
        let refusal = world.attempt(&command, body).unwrap_err();
        assert_eq!(refusal.cause(), RefusalCause::ActionMismatch);
        assert_eq!(refusal.step(), 10);

        // Nothing was charged and the nonce was not recorded: the same nonce
        // is now refused for the limit, not as a replay.
        let refusal = world
            .attempt(&command, world.body(&command, 2))
            .unwrap_err();
        assert_eq!(
            refusal.cause(),
            RefusalCause::Verification(Denial::LimitExhausted)
        );
    }

    #[test]
    fn another_session_is_refused_at_step_9() {
        let world = World::new();
        let command = resolve();
        let chain = world.chain();
        let invocation = world.sign(world.body(&command, 1));
        let refusal = world
            .gate
            .authorize(
                chain.as_slice(),
                invocation.as_slice(),
                &command,
                op_of(&command),
                [0x66; 32],
                NOW,
            )
            .unwrap_err();
        assert_eq!(
            refusal.cause(),
            RefusalCause::Verification(Denial::WrongSession)
        );
        assert_eq!(refusal.step(), 9);
    }

    #[test]
    fn an_exhausted_call_limit_is_refused_at_step_11() {
        let world = World::with_leaf_limits(Limits {
            calls: Some(2),
            ..Limits::default()
        });
        let command = resolve();
        assert!(world.attempt(&command, world.body(&command, 1)).is_ok());
        assert!(world.attempt(&command, world.body(&command, 2)).is_ok());
        let refusal = world
            .attempt(&command, world.body(&command, 3))
            .unwrap_err();
        assert_eq!(
            refusal.cause(),
            RefusalCause::Verification(Denial::LimitExhausted)
        );
        assert_eq!(refusal.step(), 11);
    }

    #[test]
    fn a_refused_invocation_does_not_count_against_a_limit() {
        let world = World::with_leaf_limits(Limits {
            calls: Some(1),
            ..Limits::default()
        });
        let command = navigate();
        let mut weak = world.body(&command, 1);
        weak.effect = Effect::Read;
        assert!(world.attempt(&command, weak).is_err());
        assert!(world.attempt(&command, world.body(&command, 2)).is_ok());
        assert!(world.attempt(&command, world.body(&command, 3)).is_err());
    }

    #[test]
    fn of_threads_racing_one_invocation_exactly_one_wins() {
        let world = World::new();
        let command = BrowserCommand::NamespaceStatus;
        let chain = world.chain();
        let op = op_of(&command);
        let gate = &world.gate;
        const THREADS: usize = 8;

        for round in 1..=4u8 {
            let invocation = world.sign(world.body(&command, round));
            let barrier = Barrier::new(THREADS);
            let results: Vec<Result<Authorized, Refusal>> = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..THREADS)
                    .map(|_| {
                        let barrier = &barrier;
                        let chain = &chain;
                        let invocation = &invocation;
                        let command = &command;
                        scope.spawn(move || {
                            barrier.wait();
                            gate.authorize(
                                chain.as_slice(),
                                invocation.as_slice(),
                                command,
                                op,
                                SESSION,
                                NOW,
                            )
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().unwrap())
                    .collect()
            });
            let winners = results.iter().filter(|result| result.is_ok()).count();
            assert_eq!(winners, 1, "round {round}");
            for refusal in results.iter().filter_map(|result| result.as_ref().err()) {
                assert_eq!(refusal.step(), 9);
            }
        }
    }

    #[test]
    fn of_threads_racing_a_call_limit_only_the_limit_passes() {
        let world = World::with_leaf_limits(Limits {
            calls: Some(3),
            ..Limits::default()
        });
        let command = BrowserCommand::NamespaceStatus;
        let chain = world.chain();
        let op = op_of(&command);
        let gate = &world.gate;
        const THREADS: u8 = 8;
        let invocations: Vec<Vec<u8>> = (1..=THREADS)
            .map(|nonce| world.sign(world.body(&command, nonce)))
            .collect();
        let barrier = Barrier::new(usize::from(THREADS));
        let results: Vec<Result<Authorized, Refusal>> = std::thread::scope(|scope| {
            let handles: Vec<_> = invocations
                .iter()
                .map(|invocation| {
                    let barrier = &barrier;
                    let chain = &chain;
                    let command = &command;
                    scope.spawn(move || {
                        barrier.wait();
                        gate.authorize(
                            chain.as_slice(),
                            invocation.as_slice(),
                            command,
                            op,
                            SESSION,
                            NOW,
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        let winners = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(winners, 3);
        for refusal in results.iter().filter_map(|result| result.as_ref().err()) {
            assert_eq!(refusal.step(), 11);
        }
    }

    #[test]
    fn unreadable_input_is_refused_at_the_step_that_reads_it() {
        let world = World::new();
        let command = BrowserCommand::NamespaceStatus;
        let chain = world.chain();
        let invocation = world.sign(world.body(&command, 1));
        let authorize = |chain: &[Vec<u8>], invocation: &[u8]| {
            world
                .gate
                .authorize(chain, invocation, &command, op_of(&command), SESSION, NOW)
        };
        assert_eq!(authorize(&[], invocation.as_slice()).unwrap_err().step(), 1);
        assert_eq!(
            authorize(&[vec![0xffu8; 8]], invocation.as_slice())
                .unwrap_err()
                .step(),
            2
        );
        assert_eq!(
            authorize(chain.as_slice(), &[0xffu8; 8])
                .unwrap_err()
                .step(),
            9
        );
        // The chain without its root: the leaf is not a root grant.
        assert!(authorize(&chain[1..], invocation.as_slice()).is_err());
    }

    #[test]
    fn a_refusal_shows_the_caller_the_step_and_nothing_else() {
        let world = World::new();
        let command = navigate();
        let mut body = world.body(&command, 1);
        body.act = Action::Read;
        let refusal = world.attempt(&command, body).unwrap_err();
        assert_eq!(refusal.to_string(), "authority refused at step 10");
        assert_eq!(refusal.name(), "authority_step_10");
        // The log line says more.
        assert!(refusal.cause().to_string().contains("another action"));

        for (index, name) in STEP_NAMES.iter().enumerate() {
            assert_eq!(*name, format!("authority_step_{}", index + 1));
        }
        let causes = [
            (RefusalCause::Verification(Denial::ChainLimits), 1),
            (RefusalCause::Verification(Denial::LimitExhausted), 11),
            (RefusalCause::OperationMismatch, 10),
            (RefusalCause::Charge(ChargeError::NonceReplayed), 9),
            (RefusalCause::Charge(ChargeError::LimitExhausted), 11),
            (RefusalCause::Charge(ChargeError::LedgerFull), 11),
            (RefusalCause::Charge(ChargeError::ChainNonceQuota), 11),
            (RefusalCause::RevocationsUnavailable, 8),
            (RefusalCause::LedgerUnavailable, 11),
        ];
        for (cause, step) in causes {
            let refusal = Refusal::from(cause);
            assert_eq!(refusal.step(), step);
            assert_eq!(refusal.name(), format!("authority_step_{step}"));
            assert_eq!(
                refusal.to_string(),
                format!("authority refused at step {step}")
            );
        }
    }

    #[test]
    fn a_full_ledger_refuses_instead_of_forgetting() {
        let world = World::new();
        let command = BrowserCommand::NamespaceStatus;
        let small = AuthorityGate::single_user(
            public(&world.node),
            GateSettings {
                ledger: LedgerConfig {
                    max_nonces: 1,
                    max_grants: 16,
                    ..LedgerConfig::default()
                },
                ..GateSettings::default()
            },
        );
        small.refresh_revocations(NOW);
        assert!(world
            .attempt_on(&small, &command, world.body(&command, 1))
            .is_ok());
        let refusal = world
            .attempt_on(&small, &command, world.body(&command, 2))
            .unwrap_err();
        assert_eq!(
            refusal.cause(),
            RefusalCause::Charge(ChargeError::LedgerFull)
        );
        assert_eq!(refusal.step(), 11);
    }

    #[test]
    fn an_authorized_invocation_gets_a_receipt_signed_by_the_node() {
        let world = World::new();
        let command = navigate();
        let authorized = world.attempt(&command, world.body(&command, 1)).unwrap();
        let receipt = world
            .gate
            .receipt(&world.node, &authorized, [0xee; 32], [0x5a; 32], NOW)
            .unwrap();
        assert_eq!(receipt.verify(&public(&world.node)), Ok(()));
        assert_eq!(receipt.body.transcript, [0x5a; 32]);
        let verdict: Result<Decision, Denial> = Ok(authorized.decision.clone());
        assert_eq!(receipt.matches(&authorized.invocation, &verdict), Ok(()));
        assert_eq!(receipt.body.effect, Some(Effect::Irreversible));
        assert_eq!(receipt.body.leaf, world.leaf.id().unwrap());

        // Only the node's key can sign it.
        assert_eq!(
            world
                .gate
                .receipt(&world.agent, &authorized, [0xee; 32], [0x5a; 32], NOW),
            Err(ReceiptError::NotRecipient)
        );
    }

    #[test]
    fn a_gate_from_configuration_trusts_the_node_and_the_listed_roots() {
        let node = public(&key(9));
        let listed = "ab".repeat(32);
        let own: String = node.iter().map(|byte| format!("{byte:02x}")).collect();
        let config = AuthorityConfig {
            trusted_roots: vec![listed, own],
            skew_secs: 30,
            max_invocation_age_secs: 120,
            ..AuthorityConfig::default()
        };
        let gate = AuthorityGate::from_config(node, &config).unwrap();
        assert_eq!(gate.recipient(), node);
        assert_eq!(gate.trusted_roots().to_vec(), vec![node, [0xabu8; 32]]);
        assert_eq!(gate.settings().skew_secs, 30);
        assert_eq!(gate.settings().max_invocation_age_secs, 120);
        assert_eq!(
            gate.settings().revocation_bounds,
            RevocationBounds::default()
        );

        let bad = AuthorityConfig {
            trusted_roots: vec!["not a key".to_string()],
            ..AuthorityConfig::default()
        };
        assert!(AuthorityGate::from_config(node, &bad).is_err());

        let clamped = AuthorityGate::single_user(
            node,
            GateSettings {
                skew_secs: MAX_CLOCK_SKEW_SECS + 1,
                ..GateSettings::default()
            },
        );
        assert_eq!(clamped.settings().skew_secs, MAX_CLOCK_SKEW_SECS);
    }

    // The same gate over a ledger that is kept in a backend.

    use crate::authority_ledger::FlakyBackend;

    fn durable_gate_with(
        world: &World,
        backend: &Arc<FlakyBackend>,
        settings: GateSettings,
        now: u64,
    ) -> AuthorityGate {
        let as_dyn: Arc<dyn StorageBackend> = backend.clone();
        let gate = AuthorityGate::new_durable(
            public(&world.node),
            vec![public(&world.node)],
            settings,
            as_dyn,
            now,
        )
        .unwrap();
        gate.refresh_revocations(NOW);
        gate
    }

    fn durable_gate(world: &World, backend: &Arc<FlakyBackend>, now: u64) -> AuthorityGate {
        durable_gate_with(world, backend, GateSettings::default(), now)
    }

    #[test]
    fn a_durable_gate_authorizes_and_refuses_replays_like_the_memory_gate() {
        let world = World::new();
        let backend = Arc::new(FlakyBackend::new());
        let gate = durable_gate(&world, &backend, NOW);
        let command = resolve();
        assert!(world
            .attempt_on(&gate, &command, world.body(&command, 1))
            .is_ok());
        let refusal = world
            .attempt_on(&gate, &command, world.body(&command, 1))
            .unwrap_err();
        assert_eq!(
            refusal.cause(),
            RefusalCause::Verification(Denial::NonceReplayed)
        );
        assert_eq!(refusal.step(), 9);
        assert!(world
            .attempt_on(&gate, &command, world.body(&command, 2))
            .is_ok());
    }

    #[test]
    fn a_durable_gate_enforces_a_call_limit_and_a_refusal_charges_nothing() {
        let world = World::with_leaf_limits(Limits {
            calls: Some(2),
            ..Limits::default()
        });
        let backend = Arc::new(FlakyBackend::new());
        let gate = durable_gate(&world, &backend, NOW);
        let command = navigate();
        let mut weak = world.body(&command, 1);
        weak.effect = Effect::Read;
        assert!(world.attempt_on(&gate, &command, weak).is_err());
        assert!(world
            .attempt_on(&gate, &command, world.body(&command, 2))
            .is_ok());
        assert!(world
            .attempt_on(&gate, &command, world.body(&command, 3))
            .is_ok());
        let refusal = world
            .attempt_on(&gate, &command, world.body(&command, 4))
            .unwrap_err();
        assert_eq!(
            refusal.cause(),
            RefusalCause::Verification(Denial::LimitExhausted)
        );
        assert_eq!(refusal.step(), 11);
    }

    #[test]
    fn a_restarted_gate_remembers_spent_limits_and_nonces() {
        let world = World::with_leaf_limits(Limits {
            calls: Some(2),
            ..Limits::default()
        });
        let backend = Arc::new(FlakyBackend::new());
        let command = resolve();
        {
            let gate = durable_gate(&world, &backend, NOW);
            assert!(world
                .attempt_on(&gate, &command, world.body(&command, 1))
                .is_ok());
            assert!(world
                .attempt_on(&gate, &command, world.body(&command, 2))
                .is_ok());
        }
        let restarted = durable_gate(&world, &backend, NOW + 1);
        let exhausted = world
            .attempt_on(&restarted, &command, world.body(&command, 3))
            .unwrap_err();
        assert_eq!(
            exhausted.cause(),
            RefusalCause::Verification(Denial::LimitExhausted)
        );
        let replay = world
            .attempt_on(&restarted, &command, world.body(&command, 1))
            .unwrap_err();
        assert_eq!(
            replay.cause(),
            RefusalCause::Verification(Denial::NonceReplayed)
        );

        // A memory gate forgets both, which is why the durable one exists.
        let forgetful = AuthorityGate::single_user(public(&world.node), GateSettings::default());
        forgetful.refresh_revocations(NOW);
        assert!(world
            .attempt_on(&forgetful, &command, world.body(&command, 1))
            .is_ok());
    }

    #[test]
    fn a_durable_gate_that_cannot_write_refuses_at_step_11_and_charges_nothing() {
        let world = World::with_leaf_limits(Limits {
            calls: Some(1),
            ..Limits::default()
        });
        let backend = Arc::new(FlakyBackend::new());
        let gate = durable_gate(&world, &backend, NOW);
        let command = resolve();
        backend.allow_puts(0);
        let refusal = world
            .attempt_on(&gate, &command, world.body(&command, 1))
            .unwrap_err();
        assert_eq!(refusal.cause(), RefusalCause::LedgerUnavailable);
        assert_eq!(refusal.step(), 11);
        assert_eq!(refusal.to_string(), "authority refused at step 11");

        // Neither the nonce nor the single call was used up.
        backend.allow_puts(usize::MAX);
        assert!(world
            .attempt_on(&gate, &command, world.body(&command, 1))
            .is_ok());
        assert_eq!(
            world
                .attempt_on(&gate, &command, world.body(&command, 2))
                .unwrap_err()
                .step(),
            11
        );
    }

    #[test]
    fn a_full_durable_ledger_refuses_instead_of_forgetting() {
        let world = World::new();
        let backend = Arc::new(FlakyBackend::new());
        let gate = durable_gate_with(
            &world,
            &backend,
            GateSettings {
                ledger: LedgerConfig {
                    max_nonces: 1,
                    max_grants: 16,
                    ..LedgerConfig::default()
                },
                ..GateSettings::default()
            },
            NOW,
        );
        let command = BrowserCommand::NamespaceStatus;
        assert!(world
            .attempt_on(&gate, &command, world.body(&command, 1))
            .is_ok());
        let refusal = world
            .attempt_on(&gate, &command, world.body(&command, 2))
            .unwrap_err();
        assert_eq!(
            refusal.cause(),
            RefusalCause::Charge(ChargeError::LedgerFull)
        );
    }

    #[test]
    fn of_threads_racing_a_call_limit_a_durable_gate_lets_only_the_limit_pass() {
        let world = World::with_leaf_limits(Limits {
            calls: Some(3),
            ..Limits::default()
        });
        let backend = Arc::new(FlakyBackend::new());
        let gate = durable_gate(&world, &backend, NOW);
        let command = BrowserCommand::NamespaceStatus;
        let chain = world.chain();
        let op = op_of(&command);
        const THREADS: u8 = 8;
        let invocations: Vec<Vec<u8>> = (1..=THREADS)
            .map(|nonce| world.sign(world.body(&command, nonce)))
            .collect();
        let barrier = Barrier::new(usize::from(THREADS));
        let results: Vec<Result<Authorized, Refusal>> = std::thread::scope(|scope| {
            let handles: Vec<_> = invocations
                .iter()
                .map(|invocation| {
                    let barrier = &barrier;
                    let chain = &chain;
                    let command = &command;
                    let gate = &gate;
                    scope.spawn(move || {
                        barrier.wait();
                        gate.authorize(
                            chain.as_slice(),
                            invocation.as_slice(),
                            command,
                            op,
                            SESSION,
                            NOW,
                        )
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect()
        });
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 3);

        // What the winners spent is in the backend.
        drop(gate);
        let restarted = durable_gate(&world, &backend, NOW);
        let refusal = world
            .attempt_on(&restarted, &command, world.body(&command, 100))
            .unwrap_err();
        assert_eq!(
            refusal.cause(),
            RefusalCause::Verification(Denial::LimitExhausted)
        );
    }

    #[test]
    fn a_gate_refuses_to_open_over_a_row_it_cannot_place() {
        let world = World::new();
        let backend = Arc::new(FlakyBackend::new());
        backend
            .put(crate::authority_ledger::USAGE_NAMESPACE, &[0u8; 5], &[])
            .unwrap();
        let as_dyn: Arc<dyn StorageBackend> = backend;
        let opened = AuthorityGate::new_durable(
            public(&world.node),
            vec![public(&world.node)],
            GateSettings::default(),
            as_dyn,
            NOW,
        );
        assert!(opened.is_err());
    }

    #[test]
    fn server_measured_cost_and_bytes_enforce_limits_and_appear_in_receipts() {
        let command = navigate();
        let (measured_cost, measured_bytes) = measured_command_cost(
            &command,
            spine_protocol::cbor::to_vec(&command).unwrap().len(),
        );
        assert_eq!(measured_cost, 5);
        assert!(measured_bytes > 0);

        // Grant allows exactly one Navigate's measured cost, even if caller declares cost=0.
        let world = World::with_leaf_limits(Limits {
            cost: Some(measured_cost),
            bytes: Some(measured_bytes * 2),
            ..Limits::default()
        });
        let body1 = world.body(&command, 1);
        assert_eq!(body1.cost, 0);
        assert_eq!(body1.bytes, 0);
        let auth = world.attempt(&command, body1).unwrap();
        assert_eq!(auth.decision.cost, measured_cost);
        assert_eq!(auth.decision.bytes, measured_bytes);

        let receipt = world
            .gate
            .receipt(&world.node, &auth, [0xaa; 32], [0xbb; 32], NOW)
            .unwrap();
        assert_eq!(receipt.body.cost, measured_cost);
        assert_eq!(receipt.body.bytes, measured_bytes);

        // Second call with declared cost=0 exceeds measured cost ceiling -> step 11.
        let err = world
            .attempt(&command, world.body(&command, 2))
            .unwrap_err();
        assert_eq!(err.step(), 11);
        assert_eq!(
            err.cause(),
            RefusalCause::Verification(Denial::LimitExhausted)
        );
    }

    #[test]
    fn signed_revocation_feed_enforces_monotonic_sequence_and_effect_class_staleness() {
        let publisher = key(42);
        let pub_key = public(&publisher);
        let world = World::new();
        let mut gate = AuthorityGate::single_user(
            public(&world.node),
            GateSettings {
                revocation_bounds: RevocationBounds {
                    read: 300,
                    reversible: 60,
                    irreversible: 10,
                },
                ..GateSettings::default()
            },
        );
        gate.set_revocation_bounds(RevocationBounds {
            read: 300,
            reversible: 60,
            irreversible: 10,
        });

        let head1 = FeedHead::issue(&publisher, 1, NOW - 20, &[]).unwrap();
        let (count, as_of) = gate
            .load_revocation_feed(&head1, Vec::new(), pub_key, NOW)
            .unwrap();
        assert_eq!(count, 0);
        assert_eq!(as_of, NOW - 20);
        assert_eq!(gate.last_feed_sequence(&pub_key), Some(1));

        // Feed is 20s old: Read (<=300s) and Reversible (<=60s) pass, Irreversible (<=10s) fails step 8.
        let read_cmd = BrowserCommand::GetUR;
        assert!(world
            .attempt_on(&gate, &read_cmd, world.body(&read_cmd, 1))
            .is_ok());
        let nav_cmd = navigate();
        let err = world
            .attempt_on(&gate, &nav_cmd, world.body(&nav_cmd, 2))
            .unwrap_err();
        assert_eq!(err.step(), 8);
        assert_eq!(
            err.cause(),
            RefusalCause::Verification(Denial::RevocationDataStale)
        );

        // Re-loading identical head1 is idempotent (does not error or freshen as_of).
        assert_eq!(
            gate.load_revocation_feed(&head1, Vec::new(), pub_key, NOW)
                .unwrap(),
            (0, NOW - 20)
        );

        // Sequence 2 revokes leaf grant and freshens as_of to NOW.
        let rev = Revocation::issue(&world.node, world.leaf.id().unwrap(), NOW, [9u8; 16]).unwrap();
        let head2 = FeedHead::issue(&publisher, 2, NOW, std::slice::from_ref(&rev)).unwrap();
        let (count, as_of) = gate
            .load_revocation_feed(&head2, vec![rev], pub_key, NOW)
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(as_of, NOW);

        // Rollback to head1 is refused.
        assert_eq!(
            gate.load_revocation_feed(&head1, Vec::new(), pub_key, NOW),
            Err(FeedError::SequenceRollback)
        );

        // Now even Read command fails step 8 as Revoked.
        let err = world
            .attempt_on(&gate, &read_cmd, world.body(&read_cmd, 3))
            .unwrap_err();
        assert_eq!(err.step(), 8);
        assert_eq!(err.cause(), RefusalCause::Verification(Denial::Revoked));
    }
}
