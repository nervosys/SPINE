// Allow fire-and-forget async patterns for distributed operations
#![allow(clippy::let_underscore_future)]

use anyhow::{Context, Result};
use axum::{routing::get, Router};
use dashmap::DashMap;
use prometheus::{Encoder, TextEncoder};
use serde::{Deserialize, Serialize};
#[cfg(feature = "research")]
use spine_cluster::{ClusterNode, NodeCapabilities};
use spine_core::authority::Authorized;
use spine_core::authority_audit::{Admission, AuthContext, AuthorityNode};
use spine_core::outbound;
use spine_protocol::body::{
    ERR_ACTION_UNSUPPORTED, ERR_BATCH_TOO_LARGE, ERR_CAPABILITY_DENIED, ERR_DELETE_REFUSED,
    ERR_EXECUTION_FAILED, ERR_INTERNAL, ERR_INVALID_PEER_ID, ERR_INVALID_REQUEST, ERR_INVALID_SEED,
    ERR_KNOWLEDGE_CAPACITY, ERR_LOOKUP_FAILED, ERR_LOOKUP_UNAVAILABLE, ERR_MALFORMED_RECORD,
    ERR_MESH_CALL_FAILED, ERR_NAMESPACE_UNAVAILABLE, ERR_NO_PAGE, ERR_OVERLOADED, ERR_PARSE_ERROR,
    ERR_PUBLISH_FAILED, ERR_RATE_LIMIT, ERR_RECORD_EXPIRED, ERR_RECORD_REJECTED,
    ERR_RESOURCE_NOT_FOUND, ERR_SESSION_CAPACITY, ERR_SESSION_EXPIRED, ERR_SESSION_NOT_FOUND,
};
use spine_protocol::connection::{
    response_ok_body, Connection, ConnectionError, ConnectionReader, ConnectionWriter, Incoming,
};
use spine_protocol::frame::{CloseCode, Frame, FrameError, FrameType, MAX_FRAME};
use spine_protocol::native;
use spine_protocol::{BrowserCommand, ToolOutcome, WireError};
use spine_transport::WebSocketStream;
use spine_wasm::WasmRuntime;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tracing::{debug, error, info, instrument, span, warn, Instrument, Level};
use uuid::Uuid;

mod config;
#[allow(dead_code)]
mod ct;
mod namespace;
mod telemetry;
#[allow(dead_code)]
mod tls;
mod vdom;
use config::SpineConfig;
use telemetry::*;
use tls::*;
use vdom::VirtualDom;

#[derive(Serialize, Deserialize, Clone)]
struct Session {
    current_url: Option<String>,
    current_html: Option<String>,
    /// Cached VDOM from last ExecuteBinary
    current_vdom: Option<VirtualDom>,
    /// Cached parsed UnifiedRepresentation (invalidated on navigation)
    #[serde(skip)]
    cached_ur: Option<spine_parser::UnifiedRepresentation>,
    /// Reactive state variables
    state: std::collections::HashMap<String, serde_json::Value>,
    /// Current HLB binary for reactivity
    current_binary: Option<spine_protocol::SpineBinary>,
    /// Last detach/import time. Zero is a legacy record granted one retention interval.
    #[serde(default)]
    retained_at: u64,
    #[serde(skip)]
    detached_since: Option<std::time::Instant>,
}

impl Session {
    fn new() -> Self {
        Self {
            current_url: None,
            current_html: None,
            current_vdom: None,
            cached_ur: None,
            state: std::collections::HashMap::new(),
            current_binary: None,
            retained_at: unix_now(),
            detached_since: Some(std::time::Instant::now()),
        }
    }
}

/// Connections own this lease across awaited commands; aborts also detach the session.
struct RateLease {
    state: Arc<BrowserState>,
    id: String,
}
impl Drop for RateLease {
    fn drop(&mut self) {
        self.state.rate_limits.remove(&self.id);
    }
}

struct SessionLease {
    state: Arc<BrowserState>,
    id: String,
}
impl Drop for SessionLease {
    fn drop(&mut self) {
        let mut active = self.state.session_gate.lock().unwrap();
        if let Some(mut session) = self.state.sessions.get_mut(&self.id) {
            session.retained_at = unix_now();
            session.detached_since = Some(std::time::Instant::now());
        }
        active.remove(&self.id);
        self.state.rate_limits.remove(&self.id);
    }
}

#[derive(Serialize, Deserialize)]
struct SessionSnapshot {
    version: u32,
    sessions: std::collections::BTreeMap<String, Session>,
    knowledge: std::collections::BTreeMap<String, Vec<KnowledgeEntry>>,
}

/// The knowledge buckets the cluster fills, which belong to no session:
/// `cluster_shared` for synced knowledge and `cluster_consensus` for committed
/// proposals. Both are saved with the snapshot, so both are kept on restore.
const CLUSTER_KNOWLEDGE_BUCKETS: [&str; 2] = ["cluster_shared", "cluster_consensus"];

/// Drops restored knowledge that belongs to nothing: a bucket that is neither
/// a cluster bucket nor the knowledge of a session that was kept. What is
/// left is held to the bounds the live write path (`append_knowledge`)
/// applies: an entry over `MAX_KNOWLEDGE_ENTRY_BYTES` is dropped, and a bucket
/// over `MAX_KNOWLEDGE_ENTRIES_PER_SESSION` entries keeps its first
/// `MAX_KNOWLEDGE_ENTRIES_PER_SESSION` in stored (insertion) order, the
/// oldest, and drops the rest. The rule is deterministic: the same snapshot
/// always restores the same entries. The daemon-wide byte budget is not
/// applied here; a snapshot past it still loads whole, by design, and is
/// charged afterwards. A warning gives counts, never contents.
fn retain_restorable_knowledge(
    knowledge: &mut std::collections::BTreeMap<String, Vec<KnowledgeEntry>>,
    has_session: impl Fn(&str) -> bool,
) {
    knowledge.retain(|id, _| CLUSTER_KNOWLEDGE_BUCKETS.contains(&id.as_str()) || has_session(id));
    for (id, entries) in knowledge.iter_mut() {
        let before = entries.len();
        entries.retain(|entry| {
            spine_core::knowledge::entry_bytes(&entry.key, &entry.value, &entry.tags)
                <= spine_core::knowledge::MAX_KNOWLEDGE_ENTRY_BYTES
        });
        let oversize = before - entries.len();
        let kept = entries.len();
        entries.truncate(MAX_KNOWLEDGE_ENTRIES_PER_SESSION);
        let over_cap = kept - entries.len();
        if oversize > 0 || over_cap > 0 {
            warn!(
                bucket_len = id.len(),
                oversize_dropped = oversize,
                over_cap_dropped = over_cap,
                kept = entries.len(),
                "Restored knowledge exceeded the live bounds; entries dropped"
            );
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct KnowledgeEntry {
    key: String,
    value: serde_json::Value,
    tags: Vec<String>,
    timestamp_ns: u64,
}

/// Most cluster proposals and plans held at once, and most votes kept on
/// one proposal. A peer chooses the ids and the cluster listener takes
/// messages from anyone who can reach it, so without these the maps grow
/// with what a peer sends. At the cap a new entry is dropped and logged;
/// nothing is evicted, so a peer that fills the map blocks new proposals
/// until proposals are committed.
#[cfg(feature = "research")]
const MAX_CLUSTER_PROPOSALS: usize = 256;
#[cfg(feature = "research")]
const MAX_CLUSTER_PLANS: usize = 256;
#[cfg(feature = "research")]
const MAX_VOTES_PER_PROPOSAL: usize = 1024;

#[cfg(feature = "research")]
#[derive(Clone)]
struct KnowledgeProposal {
    key: String,
    value: serde_json::Value,
    tags: Vec<String>,
    votes: Vec<KnowledgeVote>,
    origin_node: spine_cluster::NodeId,
}

#[cfg(feature = "research")]
#[derive(Clone)]
struct KnowledgeVote {
    voter_id: spine_cluster::NodeId,
    approved: bool,
    confidence: f32,
}

struct BrowserState {
    resources: spine_core::resources::ResourceStore,
    sessions: DashMap<String, Session>,
    /// Serializes admission/import/reaping and protects connected sessions.
    session_gate: std::sync::Mutex<std::collections::HashSet<String>>,
    snapshot_gate: Mutex<()>,
    knowledge_base: DashMap<String, Vec<KnowledgeEntry>>,
    /// Bytes held in `knowledge_base`, over every session and bucket.
    knowledge_budget: spine_core::knowledge::KnowledgeBudget,
    #[cfg(feature = "research")]
    proposals: DashMap<Uuid, KnowledgeProposal>,
    #[cfg(feature = "research")]
    plans: DashMap<Uuid, spine_protocol::SwarmPlan>,
    fetcher: outbound::Fetcher,
    #[cfg(feature = "research")]
    cluster: Mutex<ClusterNode>,
    /// Rate limiter: session_id -> (tokens, last_update)
    rate_limits: DashMap<String, (f64, std::time::Instant)>,
    /// Cached WasmRuntime (expensive to create, safe to reuse). Shared
    /// by `Arc` so a program can run on a blocking thread.
    wasm_runtime: Arc<spine_wasm::WasmRuntime>,
    /// Process-wide permits for programs compiling and running at once.
    execute_permits: Arc<tokio::sync::Semaphore>,
    /// Shared native connection admission, including unfinished handshakes.
    connections: Arc<spine_core::connections::ConnectionBudget>,
    /// Server start time for uptime calculation
    start_time: std::time::Instant,
    /// Shutdown signal: when true, stop accepting new connections
    shutting_down: std::sync::atomic::AtomicBool,
    /// The last session persistence attempt failed; cleared by the next success.
    persistence_failing: std::sync::atomic::AtomicBool,
    /// Becomes true when shutdown starts. Each native session watches it, sends
    /// `CLOSE(shutting_down)` once it is idle, and ends.
    shutdown: tokio::sync::watch::Sender<bool>,
    /// Server configuration
    config: SpineConfig,
    /// The namespace this node serves: names it publishes, plus records it has
    /// learned. This is what makes the node an *origin* in the agent web rather
    /// than only a proxy onto the human one.
    names: Arc<spine_name::LocalResolver>,
    /// The mesh this node resolves *through*, when it has joined one.
    ///
    /// `None` means the node is an origin but not a participant: it serves what
    /// it holds and cannot look anything up. That is a supported configuration,
    /// not a failure — a node with no seeds has nothing to route through.
    mesh_names: Option<Arc<spine_mesh::naming_mesh::MeshNameResolver>>,
    /// Owner renewal outcomes and the bootstrap at join, counted.
    namespace_counters: Arc<namespace::NamespaceCounters>,
    /// The authority carrier: the mode, and in mode `audit` the gate, the node
    /// key and the counters.
    authority: Arc<AuthorityNode>,
    /// The capability admission requirement (`namespace.capability_admission_bits`),
    /// shared by the local resolver, the mesh service and the renewal task.
    /// `None` when it is 0: no stamp is looked at.
    admission: Option<Arc<spine_name::AdmissionPolicy>>,
    /// Bounded idempotency cache for native `tool_call` invocations (Stage 9).
    tool_idempotency: spine_core::tools::ToolIdempotencyCache,
}

impl KnowledgeEntry {
    /// What the entry is charged against the daemon-wide knowledge budget.
    fn cost(&self) -> u64 {
        spine_core::knowledge::entry_cost(spine_core::knowledge::entry_bytes(
            &self.key,
            &self.value,
            &self.tags,
        ))
    }
}

impl BrowserState {
    /// Appends `entry` to the knowledge of `bucket` (a session id or a
    /// cluster bucket), holding it to the per-session entry cap, the entry
    /// size and the daemon-wide byte budget. The refusal carries the reason
    /// and the wire code that answers it.
    fn append_knowledge(
        &self,
        bucket: &str,
        entry: KnowledgeEntry,
    ) -> Result<(), spine_core::knowledge::Refusal> {
        let size = spine_core::knowledge::entry_bytes(&entry.key, &entry.value, &entry.tags);
        let mut held = self.knowledge_base.entry(bucket.to_string()).or_default();
        spine_core::knowledge::admit_entry(held.len(), MAX_KNOWLEDGE_ENTRIES_PER_SESSION, size)?;
        self.knowledge_budget
            .reserve(spine_core::knowledge::entry_cost(size))
            .map_err(spine_core::knowledge::Refusal::Capacity)?;
        held.push(entry);
        Ok(())
    }

    /// Deletes the entries of the session `session_id` whose key is exactly
    /// `key`, releases what they were charged from the daemon-wide budget and
    /// returns how many there were. Zero when the session holds none (or no
    /// knowledge at all), so a repeat is a no-op. Other sessions' and the
    /// cluster buckets' entries are never looked at.
    fn delete_knowledge(&self, session_id: &str, key: &str) -> usize {
        match self.knowledge_base.get_mut(session_id) {
            Some(mut held) => spine_core::knowledge::delete_matching(
                &mut *held,
                |entry| entry.key == key,
                KnowledgeEntry::cost,
                &self.knowledge_budget,
            ),
            None => 0,
        }
    }

    fn create_session(self: &Arc<Self>) -> Option<SessionLease> {
        let mut active = self.session_gate.lock().unwrap();
        if self.sessions.len() >= self.config.server.max_sessions {
            return None;
        }
        let id = Uuid::new_v4().to_string();
        self.sessions.insert(id.clone(), Session::new());
        active.insert(id.clone());
        Some(SessionLease {
            state: self.clone(),
            id,
        })
    }

    #[cfg(feature = "research")]
    fn import_session(&self, id: String, mut session: Session) -> bool {
        let _gate = self.session_gate.lock().unwrap();
        if !spine_core::session_store::valid_id(&id)
            || self.sessions.len() >= self.config.server.max_sessions
            || self.sessions.contains_key(&id)
        {
            return false;
        }
        session.retained_at = unix_now();
        session.detached_since = Some(std::time::Instant::now());
        self.sessions.insert(id, session);
        true
    }

    fn reap_sessions(&self) -> Vec<String> {
        let active = self.session_gate.lock().unwrap();
        let ttl = std::time::Duration::from_secs(self.config.server.session_retention_secs);
        let ids: Vec<_> = self
            .sessions
            .iter()
            .filter(|e| {
                !active.contains(e.key()) && e.detached_since.is_some_and(|t| t.elapsed() >= ttl)
            })
            .map(|e| e.key().clone())
            .collect();
        for id in &ids {
            self.sessions.remove(id);
            if let Some((_, entries)) = self.knowledge_base.remove(id) {
                self.knowledge_budget
                    .release(entries.iter().map(KnowledgeEntry::cost).sum());
            }
            self.rate_limits.remove(id);
        }
        ids
    }

    async fn save_sessions(self: &Arc<Self>) -> anyhow::Result<()> {
        let _serial = self.snapshot_gate.lock().await;
        let state = self.clone();
        tokio::task::spawn_blocking(move || {
            let snapshot = {
                let active = state.session_gate.lock().unwrap();
                let now = unix_now();
                SessionSnapshot {
                    version: 1,
                    sessions: state
                        .sessions
                        .iter()
                        .map(|e| {
                            let mut session = e.value().clone();
                            if active.contains(e.key()) {
                                session.retained_at = now;
                            }
                            (e.key().clone(), session)
                        })
                        .collect(),
                    knowledge: state
                        .knowledge_base
                        .iter()
                        .map(|e| (e.key().clone(), e.value().clone()))
                        .collect(),
                }
            };
            spine_core::session_store::write(
                std::path::Path::new("spine-sessions-v1.json"),
                &snapshot,
            )
        })
        .await?
    }

    fn load_sessions(&self) -> anyhow::Result<()> {
        use spine_core::session_store::{read, valid_id, MAX_LEGACY_BYTES, MAX_SNAPSHOT_BYTES};
        let manifest = std::path::Path::new("spine-sessions-v1.json");
        let mut snapshot = if manifest.exists() {
            let snapshot: SessionSnapshot = read(manifest, MAX_SNAPSHOT_BYTES)?;
            anyhow::ensure!(
                snapshot.version == 1,
                "unsupported session snapshot version"
            );
            snapshot
        } else {
            // One-time migration. An authoritative manifest prevents old files resurrecting records.
            let mut snapshot = SessionSnapshot {
                version: 1,
                sessions: Default::default(),
                knowledge: Default::default(),
            };
            let mut total = 0u64;
            for directory in ["sessions", "knowledge"] {
                let dir = std::path::Path::new(directory);
                if !dir.exists() {
                    continue;
                }
                let mut count = 0usize;
                for entry in std::fs::read_dir(dir)? {
                    let path = entry?.path();
                    if path.extension().and_then(|s| s.to_str()) != Some("json") {
                        continue;
                    }
                    let Some(id) = path
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .filter(|id| valid_id(id))
                    else {
                        continue;
                    };
                    count += 1;
                    anyhow::ensure!(
                        count <= self.config.server.max_sessions + 1,
                        "legacy session record count exceeds configured limit"
                    );
                    total = total.saturating_add(std::fs::metadata(&path)?.len());
                    anyhow::ensure!(
                        total <= MAX_SNAPSHOT_BYTES,
                        "legacy session data exceeds byte limit"
                    );
                    if directory == "sessions" {
                        snapshot
                            .sessions
                            .insert(id.into(), read(&path, MAX_LEGACY_BYTES)?);
                    } else {
                        snapshot
                            .knowledge
                            .insert(id.into(), read(&path, MAX_LEGACY_BYTES)?);
                    }
                }
            }
            snapshot
        };
        anyhow::ensure!(
            snapshot.sessions.len() <= self.config.server.max_sessions,
            "persisted session count exceeds configured limit"
        );
        anyhow::ensure!(
            snapshot.knowledge.len()
                <= self.config.server.max_sessions + CLUSTER_KNOWLEDGE_BUCKETS.len(),
            "persisted knowledge count exceeds configured limit"
        );
        let now = unix_now();
        let ttl = self.config.server.session_retention_secs;
        snapshot.sessions.retain(|id, session| {
            if !valid_id(id) {
                return false;
            }
            let Some(age) = spine_core::session_store::restored_age(session.retained_at, now, ttl)
            else {
                return false;
            };
            session.retained_at = now.saturating_sub(age);
            session.detached_since = Some(
                std::time::Instant::now()
                    .checked_sub(std::time::Duration::from_secs(age))
                    .unwrap_or_else(std::time::Instant::now),
            );
            true
        });
        // The cluster buckets survive a restart like a session's knowledge does;
        // restored entries are charged to the byte budget below.
        let sessions = &snapshot.sessions;
        retain_restorable_knowledge(&mut snapshot.knowledge, |id| sessions.contains_key(id));
        // Commit migration/expiry before exposing state or starting listeners. Fail closed on corruption.
        spine_core::session_store::write(manifest, &snapshot)?;
        for (id, session) in snapshot.sessions {
            self.sessions.insert(id, session);
        }
        // Only what is kept after the drops above is charged. A snapshot an
        // older daemon wrote past the budget loads whole; new entries are
        // refused until enough is released.
        for (id, knowledge) in snapshot.knowledge {
            self.knowledge_budget
                .charge(knowledge.iter().map(KnowledgeEntry::cost).sum());
            self.knowledge_base.insert(id, knowledge);
        }
        Ok(())
    }

    fn check_rate_limit(&self, session_id: &str) -> bool {
        let max_tokens = self.config.server.rate_limit_burst;
        let refill_rate = self.config.server.rate_limit_per_sec; // tokens per second

        let mut entry = self
            .rate_limits
            .entry(session_id.to_string())
            .or_insert((max_tokens, std::time::Instant::now()));
        let (tokens, last_update) = entry.value_mut();

        let now = std::time::Instant::now();
        let elapsed = now.duration_since(*last_update).as_secs_f64();
        *tokens = (*tokens + elapsed * refill_rate).min(max_tokens);
        *last_update = now;

        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Wall-clock seconds since the Unix epoch, for record freshness.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Directed writes are transport delivery attempts, not storage acknowledgements.
/// Report local persistence independently and preserve partial mesh failures.
async fn publication_report(
    state: &BrowserState,
    record: spine_name::NameRecord,
    log: Option<spine_name::SuccessionLog>,
) -> serde_json::Value {
    let mut sent = 0;
    let mut failed = 0;
    let mut broadcast = false;
    let mut replication_error = None;
    if let Some(mesh) = &state.mesh_names {
        // A rotated name's record is admitted and replicated with its log.
        let outcome = match log {
            Some(log) => mesh.publish_with_log(record.clone(), log).await,
            None => mesh.publish(record.clone()).await,
        };
        match outcome {
            Ok(report) => {
                sent = report.sent;
                failed = report.failed;
                broadcast = report.broadcast;
            }
            Err(error) => replication_error = Some(error.to_string()),
        }
    }
    serde_json::json!({
        "status": "published", "name": record.name.to_string(), "stored": true,
        "local_persistent": !state.config.namespace.records_path.is_empty(),
        "replicas": sent, "replication_sent": sent, "replication_failed": failed,
        "replication_broadcast": broadcast, "replication_error": replication_error,
        "replication_acknowledged": 0, "durable": false,
        "retry": "mesh maintenance reoffers live records; remote persistence is not acknowledged"
    })
}

/// The capability admission cost of a record about to be published here
/// (spec 02, section 11). Run before anything is stored: the evaluation the
/// record's stamp needs is made on a blocking thread, behind the policy's
/// permits, and remembered, so the verdict `LocalResolver::publish` takes next is
/// a cache hit. A refusal is the same `record_rejected` a record refused by
/// policy gets, its message beginning `capability admission:`; the wire code
/// table is unchanged. With no requirement set this does nothing.
async fn admit_publication(
    state: &BrowserState,
    record: &spine_name::NameRecord,
) -> Result<(), WireError> {
    let Some(policy) = &state.admission else {
        return Ok(());
    };
    let now = unix_now();
    if record.validate(now).is_err() {
        // Not worth an evaluation; the publication says why it is refused.
        return Ok(());
    }
    spine_mesh::naming_mesh::warm_admission(policy, record, now)
        .await
        .map_err(|e| {
            fail(ERR_RECORD_REJECTED, format!("record rejected: {e}")).with_details(
                serde_json::json!({
                    "required_bits": policy.required_bits(),
                    "reason": e.reason(),
                }),
            )
        })
}

/// Resolve one name, honouring a caller-supplied content-hash validator.
///
/// The pure mapping from what the resolver says to the wire outcome, and the
/// evidence each outcome carries, is `spine_core::name_outcome`; this function
/// only decides what to ask. A `resolved` answer carries the succession log the
/// node holds; a retired, compromised or revoked name answers its own outcome
/// with its evidence (`docs/spec/00-wire.md` 12.5).
async fn resolve_one(
    state: &Arc<BrowserState>,
    raw: &str,
    if_none_match: Option<[u8; 32]>,
) -> spine_protocol::NameResolution {
    use spine_core::name_outcome;
    use spine_name::Resolver;

    let uri = match spine_name::SpineUri::parse(raw) {
        Ok(u) => u,
        Err(e) => {
            return spine_protocol::NameResolution::Invalid {
                name: raw.to_string(),
                reason: e.to_string(),
            }
        }
    };

    match state.names.resolve(&uri).await {
        Ok(resolution) if resolution.provenance == spine_name::Provenance::StaleCache => {
            // A stale cache entry is a fallback, not an authoritative hit: try
            // refreshing from the mesh first so rotations, renewals, revocations
            // and equivocations take effect once the TTL lapses, and fall back
            // to the stale copy only if the mesh cannot answer.
            match resolve_over_mesh(state, &uri).await {
                Ok(Some(record)) => {
                    let cached = state.names.cache_record(record.clone());
                    name_outcome::from_mesh(&state.names, raw, &uri, &record, cached.as_ref().err())
                }
                Err(_) => {
                    // If the walk taught us the name is retired or compromised,
                    // answer with that evidence rather than serving a stale copy.
                    if let Err(e) = state.names.resolve(&uri).await {
                        if let Some(evidence) = name_outcome::refusal(&state.names, raw, &uri, &e) {
                            return evidence;
                        }
                    }
                    name_outcome::resolved(
                        &state.names,
                        raw,
                        &resolution.record,
                        resolution.provenance,
                    )
                }
                Ok(None) => name_outcome::resolved(
                    &state.names,
                    raw,
                    &resolution.record,
                    resolution.provenance,
                ),
            }
        }
        Ok(resolution) => {
            // The validator exchange: if the caller already holds this exact
            // representation, say so and send no body. The hash is the content's
            // own, so unlike an ETag the caller can verify the claim itself.
            // Only an answer that would have been `resolved` can be unchanged.
            let answer = name_outcome::resolved(
                &state.names,
                raw,
                &resolution.record,
                resolution.provenance,
            );
            if let (Some(theirs), Some(ours)) = (if_none_match, resolution.record.content_hash) {
                if theirs == ours
                    && matches!(answer, spine_protocol::NameResolution::Resolved { .. })
                {
                    return spine_protocol::NameResolution::Unchanged {
                        ttl_secs: resolution.record.remaining_ttl(state.names.now()) as u32,
                    };
                }
            }
            answer
        }
        // A still-valid negative entry is an answer, not a miss: it is the whole
        // point of caching the absence. Both surface as `NotFound` from the
        // resolver, so ask the cache which this was before walking the mesh.
        // Publishing or renewing a name clears the entry, so this cannot mask a
        // newly published record.
        Err(spine_name::NameError::NotFound(_)) if state.names.is_negative_cached(&uri) => {
            spine_protocol::NameResolution::NotFound {
                name: raw.to_string(),
            }
        }
        // Not held locally: this is where the node stops being a directory and
        // starts being a participant. Cache what the walk returns, so the next
        // ask for the same name is answered without another round trip.
        Err(spine_name::NameError::NotFound(_)) => match resolve_over_mesh(state, &uri).await {
            Ok(Some(record)) => {
                // The log that came with the record was offered to the local
                // resolver already, so a rotated name's record can be cached. A
                // refusal here is about the name's standing (the log retires
                // it, it is compromised, the record needs a log this node does
                // not hold) and `from_mesh` answers it with its outcome.
                let cached = state.names.cache_record(record.clone());
                name_outcome::from_mesh(&state.names, raw, &uri, &record, cached.as_ref().err())
            }
            Ok(None) => {
                // Remember the miss: an agent retrying a name nobody has should
                // not re-walk the keyspace every time.
                state.names.cache_negative(&uri);
                spine_protocol::NameResolution::NotFound {
                    name: raw.to_string(),
                }
            }
            Err(reason) => {
                // A lookup can teach this node that the name is retired (the
                // log was adopted into the local resolver by
                // `resolve_over_mesh`): then the answer is that outcome with
                // its evidence, not a bare failure.
                match state.names.resolve(&uri).await {
                    Err(e) => name_outcome::refusal(&state.names, raw, &uri, &e).unwrap_or(
                        spine_protocol::NameResolution::Unavailable {
                            name: raw.to_string(),
                            reason,
                        },
                    ),
                    Ok(_) => spine_protocol::NameResolution::Unavailable {
                        name: raw.to_string(),
                        reason,
                    },
                }
            }
        },
        // Retired, compromised and revoked names answer with their evidence;
        // any other refusal is the caller's error, as before.
        Err(e) => name_outcome::refusal(&state.names, raw, &uri, &e).unwrap_or_else(|| {
            spine_protocol::NameResolution::Invalid {
                name: raw.to_string(),
                reason: e.to_string(),
            }
        }),
    }
}

/// Walk the mesh for a name, if this node has joined one.
async fn resolve_over_mesh(
    state: &Arc<BrowserState>,
    uri: &spine_name::SpineUri,
) -> Result<Option<spine_name::NameRecord>, String> {
    let Some(mesh) = state.mesh_names.as_ref() else {
        return Ok(None);
    };
    if mesh.peer_count().await == 0 {
        return Err("namespace has no reachable peers; only local names are available".into());
    }
    match mesh.resolve_with_log(uri).await {
        Ok((record, log)) => {
            // The local resolver needs the log to admit, and so cache, a
            // rotated name's record. A refusal only costs the cache entry.
            if let Some(log) = log {
                if let Err(error) = state.names.offer_log(log) {
                    debug!(%error, "succession log from the mesh was not kept");
                }
            }
            Ok(Some(record))
        }
        Err(spine_mesh::naming_mesh::NameMeshError::NotFound(_)) => Ok(None),
        Err(e) => {
            // A lookup that taught the mesh service the name is retired or
            // compromised: adopt every log (or conflicting log pair for an
            // equivocation proof) into the local resolver so `resolve_one`
            // answers `Retired` or `Compromised` with its full evidence.
            if matches!(
                &e,
                spine_mesh::naming_mesh::NameMeshError::Name(
                    spine_name::NameError::Retired(_) | spine_name::NameError::Equivocated(_)
                )
            ) {
                if let Some(key) = uri.public_key() {
                    for log in mesh.logs_to_send(key).await {
                        if let Err(error) = state.names.offer_log(log) {
                            debug!(%error, "succession or equivocation log from the mesh was not kept");
                        }
                    }
                }
            }
            Err(e.to_string())
        }
    }
}

/// The `ok` value of a command's reply. Most commands answer with a JSON-shaped
/// value; `read_resource` and `capability_query` answer with their typed
/// results so that byte fields reach the wire as CBOR byte strings.
enum Output {
    Json(serde_json::Value),
    Chunk(spine_protocol::resource::ResourceChunk),
    Capabilities(spine_protocol::CapabilityAdvertisement),
}

impl serde::Serialize for Output {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Output::Json(value) => value.serialize(serializer),
            Output::Chunk(chunk) => chunk.serialize(serializer),
            Output::Capabilities(ad) => ad.serialize(serializer),
        }
    }
}

/// A command's answer: the `ok` value, or the `err` to send. The frame
/// header's request id correlates it; nothing here carries an id.
type Answer = Result<Output, WireError>;

/// Programs compiling and running at once, process-wide. Each runs on a
/// blocking thread and can use a core for a while, so the pool is small.
const EXECUTE_CONCURRENCY: usize = 4;

/// How long `execute_binary` waits for an executor permit before it
/// answers `overloaded`.
const EXECUTE_PERMIT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Reactive state variables one session may hold.
const MAX_SESSION_STATE_ENTRIES: usize = 256;

/// Knowledge entries one session may hold.
const MAX_KNOWLEDGE_ENTRIES_PER_SESSION: usize = 1024;

/// Navigations (fetches) one `execute_binary` may request.
const MAX_NAVIGATIONS_PER_EXECUTE: usize = 4;

/// An `err` with a code from `spine_protocol::body`.
fn fail(code: &str, message: String) -> WireError {
    WireError::new(code, message)
}

/// The `err` for a failed navigation. The fetcher's error carries its wire
/// code (`outbound_address_denied`, ...), which passes through unchanged; an
/// HTTP status goes in `details.status`.
fn navigation_failure(error: &outbound::FetchError) -> WireError {
    let message = format!("the outbound request was refused or failed ({error})");
    let wire = fail(error.code(), message);
    match error.status() {
        Some(status) => wire.with_details(serde_json::json!({ "status": status })),
        None => wire,
    }
}

/// The `err` for a failed `read_resource`, by the error's variant.
fn read_failure(error: &spine_core::resources::ReadError) -> WireError {
    use spine_core::resources::ReadError;
    let code = match error {
        ReadError::NotFound => ERR_RESOURCE_NOT_FOUND,
        ReadError::InvalidRange(_) => ERR_INVALID_REQUEST,
        ReadError::Internal(_) => ERR_INTERNAL,
    };
    fail(code, error.to_string())
}

/// The `(owner, nonce)` pairs of the `delete_resource` commands one connection
/// has had a valid proof for, kept for the life of the connection so that a
/// proof cannot be replayed on it. At most
/// [`spine_protocol::resource::MAX_DELETE_NONCES_PER_CONNECTION`] are kept; a
/// delete beyond that is refused rather than forgetting one.
#[derive(Debug, Default)]
struct DeleteNonces {
    seen: std::collections::HashSet<([u8; 32], [u8; 16])>,
}

impl DeleteNonces {
    /// Records the pair. `false` if it was already there, or if the connection
    /// already holds the most it may.
    fn admit(&mut self, owner: [u8; 32], nonce: [u8; 16]) -> bool {
        if self.seen.len() >= spine_protocol::resource::MAX_DELETE_NONCES_PER_CONNECTION {
            return false;
        }
        self.seen.insert((owner, nonce))
    }
}

/// The answer to `delete_resource`. The proof is checked first, against the
/// `owner` the request names, this connection's `binding` and the request's
/// `nonce`, before the store is read, so a caller that cannot prove a key
/// learns nothing about what the store holds. A proof that does not verify is
/// `delete_refused`; so is a valid proof whose `(owner, nonce)` this
/// connection has already used, and any proof once the connection holds 1024
/// pairs (so a proof made for this connection cannot be replayed on it). A
/// valid, new proof is then looked up under that owner: a blob it owns is deleted
/// (`deleted: true`); no blob, or a blob another publisher holds, answers
/// `deleted: false` alike, so a caller with any key at all cannot tell the two
/// apart. The name record that binds the resource is not touched.
fn delete_resource(
    state: &BrowserState,
    binding: [u8; 32],
    used: &mut DeleteNonces,
    hash: [u8; 32],
    owner: [u8; 32],
    nonce: [u8; 16],
    proof: [u8; 64],
) -> Answer {
    use spine_core::resources::DeleteError;
    if !spine_protocol::resource::verify_delete_proof(&owner, &hash, &binding, &nonce, &proof) {
        return Err(fail(
            ERR_DELETE_REFUSED,
            "the delete proof does not verify".into(),
        ));
    }
    if !used.admit(owner, nonce) {
        return Err(fail(
            ERR_DELETE_REFUSED,
            "the delete proof was already used on this connection, or the connection has used too many"
                .into(),
        ));
    }
    match state.resources.delete_authorized(hash, |recorded_owner| {
        if state.names.equivocation(recorded_owner).is_some() {
            return false;
        }
        match state.names.succession_state(recorded_owner) {
            Some(state) => matches!(state.current(), spine_name::Current::Key(k) if k == owner),
            None => *recorded_owner == owner,
        }
    }) {
        Ok(()) => Ok(Output::Json(serde_json::json!({ "deleted": true }))),
        Err(DeleteError::NotFound | DeleteError::NotOwner) => {
            Ok(Output::Json(serde_json::json!({ "deleted": false })))
        }
        Err(error @ DeleteError::Internal(_)) => Err(fail(ERR_INTERNAL, error.to_string())),
    }
}

/// The `GetUR` answer for a session and the UR of its page.
fn ur_answer(session: &Session, ur: &spine_parser::UnifiedRepresentation) -> Output {
    let vdom_tree = session.current_vdom.as_ref().map(|v| v.to_tree());
    let vdom_ur = session.current_vdom.as_ref().map(|v| v.to_ur());
    Output::Json(serde_json::json!({
        "parsed_ur": serde_json::to_value(ur).unwrap_or_default(),
        "vdom_tree": vdom_tree,
        "vdom_ur": vdom_ur,
    }))
}

#[instrument(skip_all)]
async fn handle_command(
    state: &Arc<BrowserState>,
    session_id: &str,
    command: BrowserCommand,
    request_id: u64,
) -> Answer {
    let timer = COMMAND_LATENCY.start_timer();
    COMMANDS_TOTAL.inc();
    // The frame id names the request in traces; only the research build's
    // cluster search forwards it.
    #[cfg(not(feature = "research"))]
    let _ = request_id;

    let response = match command {
        BrowserCommand::NamespaceStatus => {
            let result = match &state.mesh_names {
                Some(mesh) => {
                    let key: String = mesh
                        .local_key()
                        .as_bytes()
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    let peers=mesh.peers().await.into_iter().map(|p| {
                        let key:String=p.info.id.as_bytes().iter().map(|b|format!("{b:02x}")).collect();
                        serde_json::json!({"agent_id":p.agent_id,"public_key":key,"endpoints":p.info.endpoints})
                    }).collect::<Vec<_>>();
                    serde_json::json!({"enabled":true,"agent_id":mesh.agent_id(),"public_key":key,"peers":peers,
                        "connectivity":if peers.is_empty(){"local_only"}else{"connected"},"tasks_enabled":state.config.namespace.tasks_enabled})
                }
                None => serde_json::json!({"enabled":false,"connectivity":"local_only","peers":[]}),
            };
            Ok(Output::Json(result))
        }
        BrowserCommand::MeshCall {
            peer_id,
            peer_key,
            payload,
        } => match (&state.mesh_names, uuid::Uuid::parse_str(&peer_id)) {
            (Some(mesh), Ok(id)) => mesh
                .application_call(spine_mesh::AgentId(id), peer_key, payload)
                .await
                .map(Output::Json)
                .map_err(|e| fail(ERR_MESH_CALL_FAILED, e.to_string())),
            (None, _) => Err(fail(
                ERR_NAMESPACE_UNAVAILABLE,
                "namespace is unavailable".into(),
            )),
            (_, Err(_)) => Err(fail(ERR_INVALID_PEER_ID, "peer id must be a UUID".into())),
        },
        BrowserCommand::ReadResource {
            hash,
            offset,
            max_bytes,
        } => match state.resources.read(hash, offset, max_bytes) {
            Ok(chunk) => Ok(Output::Chunk(chunk)),
            Err(e) => Err(read_failure(&e)),
        },
        BrowserCommand::PublishResource {
            record,
            content_type,
            data,
        } => {
            type Published = (spine_name::NameRecord, Option<spine_name::SuccessionLog>);
            // The admission cost, before the bytes are stored (the closure
            // below is synchronous). A record that does not parse is left for
            // the closure to refuse.
            if state.admission.is_some() {
                if let Ok(parsed) = serde_json::from_value::<spine_name::NameRecord>(record.clone())
                {
                    admit_publication(state, &parsed).await?;
                }
            }
            let result = (|| -> Result<Published, WireError> {
                // As in `PublishName`: the succession log may ride beside the
                // record's fields.
                let log = spine_name::publication_log(&record)
                    .transpose()
                    .map_err(|e| {
                        fail(
                            ERR_MALFORMED_RECORD,
                            format!("malformed succession log: {e}"),
                        )
                    })?;
                let record: spine_name::NameRecord = serde_json::from_value(record)
                    .map_err(|e| fail(ERR_MALFORMED_RECORD, e.to_string()))?;
                if record.is_expired(unix_now()) {
                    return Err(fail(ERR_RECORD_EXPIRED, "record is expired".into()));
                }
                // The log is offered before the resource store judges the
                // record, which it does against the resolver's book. A valid
                // log is kept even if the publication then fails.
                if let Some(log) = &log {
                    if spine_name::log_inception_key(log)
                        .is_some_and(|key| record.name.public_key() != Some(&key))
                    {
                        return Err(fail(
                            ERR_RECORD_REJECTED,
                            "succession log is for another name".into(),
                        ));
                    }
                    state
                        .names
                        .offer_log(log.clone())
                        .map_err(|e| fail(ERR_RECORD_REJECTED, e.to_string()))?;
                }
                let (hash, created) = state
                    .resources
                    .put_as(
                        spine_core::resources::publisher_of(&record),
                        &record,
                        &content_type,
                        &data,
                    )
                    .map_err(|e| fail(ERR_PUBLISH_FAILED, e.to_string()))?;
                if let Err(e) = state.names.publish(record.clone()) {
                    // Drop the blob only if this request added it; an earlier
                    // publication of the same content still refers to it.
                    if created {
                        let _ = state.resources.remove(hash);
                    }
                    return Err(fail(ERR_RECORD_REJECTED, e.to_string()));
                }
                Ok((record, log))
            })();
            match result {
                Ok((record, log)) => {
                    let publication = publication_report(state, record, log).await;
                    Ok(Output::Json(publication))
                }
                Err(e) => Err(e),
            }
        }
        BrowserCommand::ResolveName {
            name,
            if_none_match,
        } => {
            let resolution = resolve_one(state, &name, if_none_match).await;
            Ok(Output::Json(
                serde_json::to_value(resolution).unwrap_or_default(),
            ))
        }

        BrowserCommand::ResolveNames { names } => {
            // One round trip for the whole batch. Each name resolves
            // independently, so a single bad name never fails the others.
            if names.len() > 256 {
                return Err(fail(
                    ERR_BATCH_TOO_LARGE,
                    "resolution batch exceeds 256 names".into(),
                ));
            }
            let mut results = Vec::with_capacity(names.len());
            for batch in names.chunks(16) {
                let mut tasks = Vec::new();
                for name in batch {
                    let state = state.clone();
                    let name = name.clone();
                    tasks.push(tokio::spawn(async move {
                        resolve_one(&state, &name, None).await
                    }));
                }
                // Await handles in input order; all sixteen tasks run concurrently.
                for task in tasks {
                    match task.await {
                        Ok(result) => results.push(result),
                        Err(_) => return Err(fail(ERR_INTERNAL, "resolution task failed".into())),
                    }
                }
            }
            Ok(Output::Json(serde_json::json!({
                "resolutions": serde_json::to_value(&results).unwrap_or_default(),
            })))
        }

        BrowserCommand::FindProviders { capability, limit } => {
            use spine_name::Resolver;
            match state.names.find_providers(&capability).await {
                Ok(mut providers) => {
                    // An empty local index is not an answer — "who can do X" is
                    // exactly the question the mesh exists to route.
                    if let Some(mesh) = state.mesh_names.as_ref() {
                        if mesh.peer_count().await > 0 {
                            match mesh.find_providers(&capability).await {
                                Ok(remote) => {
                                    for record in remote {
                                        if !record.is_expired(unix_now())
                                            && state.names.cache_record(record.clone()).is_ok()
                                        {
                                            match providers
                                                .iter()
                                                .position(|p| p.name == record.name)
                                            {
                                                Some(i) if record.supersedes(&providers[i]) => {
                                                    providers[i] = record
                                                }
                                                Some(_) => {}
                                                None => providers.push(record),
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    return Err(fail(
                                        ERR_LOOKUP_UNAVAILABLE,
                                        format!("capability lookup unavailable: {e}"),
                                    ))
                                }
                            }
                        }
                    }
                    // Ordered by name only. Nothing a provider declares about
                    // itself (endpoint count, publication time) moves it up
                    // the list or decides who survives `limit`; ranking is the
                    // caller's (`spine_agent::TrustPolicy`).
                    providers.sort_by_cached_key(|r| r.name.to_string());
                    if let Some(n) = limit {
                        providers.truncate(n);
                    }
                    // Carry succession logs for rotated providers so clients
                    // (`find_providers_ranked`) verify and retain them instead
                    // of dropping records with a `spine.succession` claim.
                    let mut logs = serde_json::Map::new();
                    for rec in &providers {
                        if let Some(key) = rec.name.public_key() {
                            if let Some(log) = state.names.succession_log(key) {
                                if !log.entries.is_empty() {
                                    if let Ok(val) = serde_json::to_value(log) {
                                        logs.insert(rec.name.to_string(), val);
                                    }
                                }
                            }
                        }
                    }
                    Ok(Output::Json(serde_json::json!({
                        "capability": capability,
                        "providers": serde_json::to_value(&providers).unwrap_or_default(),
                        "logs": serde_json::Value::Object(logs),
                        "count": providers.len(),
                    })))
                }
                Err(e) => Err(fail(ERR_LOOKUP_FAILED, e.to_string())),
            }
        }

        BrowserCommand::PublishName { record } => {
            // `spine name publish --log` sends the name's succession log beside
            // the record's fields; without it a rotated name's record is refused.
            let log = match spine_name::publication_log(&record) {
                Some(Ok(log)) => Some(log),
                Some(Err(e)) => {
                    return Err(fail(
                        ERR_MALFORMED_RECORD,
                        format!("malformed succession log: {e}"),
                    ))
                }
                None => None,
            };
            match serde_json::from_value::<spine_name::NameRecord>(record) {
                // publish() verifies the signature, so an unsigned or forged
                // record is rejected here rather than becoming servable state.
                Ok(record) => {
                    if record.is_expired(unix_now()) {
                        return Err(fail(ERR_RECORD_EXPIRED, "record is expired".into()));
                    }
                    admit_publication(state, &record).await?;
                    let published = match log.clone() {
                        Some(log) => state.names.publish_with_log(record.clone(), log),
                        None => state.names.publish(record.clone()),
                    };
                    match published {
                        Ok(()) => {
                            let publication = publication_report(state, record, log).await;
                            Ok(Output::Json(publication))
                        }
                        Err(e) => {
                            // If offering `log` caused the local resolver to learn a
                            // retirement or equivocation proof, propagate that log into
                            // the mesh book as well so peers querying this node learn it.
                            if matches!(
                                e,
                                spine_name::NameError::Equivocated(_)
                                    | spine_name::NameError::Retired(_)
                            ) {
                                if let (Some(mesh), Some(log)) = (&state.mesh_names, log) {
                                    let _ = mesh.offer_log(log).await;
                                }
                            }
                            Err(fail(ERR_RECORD_REJECTED, format!("record rejected: {e}")))
                        }
                    }
                }
                Err(e) => Err(fail(ERR_MALFORMED_RECORD, format!("malformed record: {e}"))),
            }
        }

        BrowserCommand::FetchName {
            name,
            if_none_match,
        } => {
            // Resolve first, then hand back the endpoints to dial. Fetching the
            // bytes is the transport layer's job; conflating the two here would
            // hide which half failed.
            let resolution = resolve_one(state, &name, if_none_match).await;
            let endpoints = match &resolution {
                spine_protocol::NameResolution::Resolved { record, .. } => {
                    serde_json::from_value::<spine_name::NameRecord>(record.clone())
                        .map(|r| {
                            r.endpoints_by_priority()
                                .into_iter()
                                .map(|e| format!("{}://{}", e.transport, e.address))
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default()
                }
                _ => Vec::new(),
            };
            Ok(Output::Json(serde_json::json!({
                "resolution": serde_json::to_value(&resolution).unwrap_or_default(),
                "endpoints": endpoints,
            })))
        }

        BrowserCommand::CrawlNames {
            seed,
            max_depth,
            max_visits,
        } => match spine_name::SpineUri::parse(&seed) {
            Ok(seed_uri) => {
                use spine_name::Resolver;
                let mut budget = spine_name::CrawlBudget::default();
                if let Some(d) = max_depth {
                    budget = budget.with_max_depth(d);
                }
                if let Some(v) = max_visits {
                    budget = budget.with_max_visits(v);
                }
                let mut frontier = spine_name::CrawlFrontier::new(budget);
                frontier.seed(seed_uri);

                let mut visited = Vec::new();
                while let Some(visit) = frontier.next_visit() {
                    match state.names.resolve(&visit.uri).await {
                        Ok(res) => {
                            frontier.expand(&visit.uri, &res.record.links, visit.depth);
                            visited.push(serde_json::json!({
                                "name": visit.uri.to_string(),
                                "depth": visit.depth,
                                "capabilities": res.record.capabilities,
                                "links": res.record.links.len(),
                            }));
                        }
                        Err(_) => visited.push(serde_json::json!({
                            "name": visit.uri.to_string(),
                            "depth": visit.depth,
                            "unresolved": true,
                        })),
                    }
                }

                Ok(Output::Json(serde_json::json!({
                    "visited": visited,
                    // Reporting what was *not* walked keeps a bounded crawl
                    // from reading as an exhaustive one.
                    "skipped": frontier.skipped().len(),
                    "pending": frontier.pending(),
                })))
            }
            Err(e) => Err(fail(ERR_INVALID_SEED, format!("invalid seed name: {e}"))),
        },

        BrowserCommand::Navigate { url } => {
            match state.fetcher.fetch_text_for(session_id, &url).await {
                Ok(html) => {
                    // Transpile HTML to HLB for agentic interaction
                    #[cfg(feature = "research")]
                    let hlb = spine_human::HumanTranspiler::transpile(&html, "", "")
                        .unwrap_or_else(|e| {
                            warn!(error_kind = %std::any::type_name_of_val(&e), "Page transpilation failed");
                            spine_protocol::SpineBinary {
                                instructions: vec![],
                                data: vec![],
                                render_start: 0,
                                exported_functions: std::collections::BTreeMap::new(),
                                capabilities: vec![],
                            }
                        });
                    // Without the research feature there is no transpiler: the
                    // session gets the same empty binary a failed transpile yields.
                    #[cfg(not(feature = "research"))]
                    let hlb = spine_protocol::SpineBinary {
                        instructions: vec![],
                        data: vec![],
                        render_start: 0,
                        exported_functions: std::collections::BTreeMap::new(),
                        capabilities: vec![],
                    };

                    if let Some(mut session) = state.sessions.get_mut(session_id) {
                        session.current_url = Some(url);
                        session.current_html = Some(html);
                        session.current_binary = Some(hlb);
                        session.current_vdom = None;
                        session.cached_ur = None; // Invalidate cached UR on navigation
                    } else {
                        return Err(fail(ERR_SESSION_EXPIRED, "Session expired".into()));
                    }
                    Ok(Output::Json(
                        serde_json::json!({"status": "success", "session_id": session_id}),
                    ))
                }
                Err(e) => Err(navigation_failure(&e)),
            }
        }
        BrowserCommand::GetUR => {
            // Under the map guard this only reads. Parsing a page can take
            // very long (a deeply nested one costs time quadratic in its
            // depth), so it runs on the blocking pool behind an executor
            // permit, like `ExecuteBinary`, and no guard is held across it.
            let html = {
                let Some(session) = state.sessions.get(session_id) else {
                    return Err(fail(ERR_SESSION_NOT_FOUND, "Session not found".to_string()));
                };
                if let Some(ur) = &session.cached_ur {
                    return Ok(ur_answer(&session, ur));
                }
                match &session.current_html {
                    Some(html) => html.clone(),
                    None => {
                        return Err(fail(ERR_NO_PAGE, "No page loaded in session".to_string()));
                    }
                }
            };

            // Same permit pool and refusal as `ExecuteBinary`: both are CPU
            // work that cannot be cancelled once started.
            let permit = match tokio::time::timeout(
                EXECUTE_PERMIT_WAIT,
                state.execute_permits.clone().acquire_owned(),
            )
            .await
            {
                Ok(Ok(permit)) => permit,
                _ => {
                    return Err(fail(
                        ERR_OVERLOADED,
                        "the executor is busy; retry later".to_string(),
                    ));
                }
            };
            let parsed = tokio::task::spawn_blocking(move || {
                // The permit is held until the parse ends, even if the
                // client has gone.
                let _permit = permit;
                let parsed = spine_parser::parse_html(&html);
                (html, parsed)
            })
            .await;
            let (html, parsed) = match parsed {
                Ok(done) => done,
                Err(_) => {
                    return Err(fail(
                        ERR_PARSE_ERROR,
                        "the loaded page does not parse: the parser stopped".to_string(),
                    ));
                }
            };
            let ur = match parsed {
                Ok(ur) => ur,
                Err(e) => {
                    return Err(fail(
                        ERR_PARSE_ERROR,
                        format!("the loaded page does not parse: {e}"),
                    ));
                }
            };

            let Some(mut session) = state.sessions.get_mut(session_id) else {
                return Err(fail(ERR_SESSION_NOT_FOUND, "Session not found".to_string()));
            };
            if session.current_html.as_deref() == Some(html.as_str()) {
                session.cached_ur = Some(ur);
                match &session.cached_ur {
                    Some(ur) => Ok(ur_answer(&session, ur)),
                    None => Err(fail(ERR_NO_PAGE, "No page loaded in session".to_string())),
                }
            } else {
                // The page changed while it was parsed: this is the answer to
                // the request as it was made, and is not cached.
                Ok(ur_answer(&session, &ur))
            }
        }
        BrowserCommand::GetRawHTML => {
            if let Some(session) = state.sessions.get(session_id) {
                if let Some(html) = &session.current_html {
                    Ok(Output::Json(serde_json::json!({ "html": html })))
                } else {
                    Err(fail(ERR_NO_PAGE, "No page loaded".to_string()))
                }
            } else {
                Err(fail(ERR_SESSION_NOT_FOUND, "Session not found".to_string()))
            }
        }
        BrowserCommand::ExecuteBinary(bin) => {
            info!(
                "Executing HLB with {} instructions and {} capabilities",
                bin.instructions.len(),
                bin.capabilities.len()
            );

            // In mode `required` the invocation covers `execute_binary` alone
            // (one resource per invocation), so a program that declares a
            // capability to navigate, store or search is refused before it runs:
            // the grant for `node/binaries` does not cover `node/outbound`,
            // `node/knowledge` or the cluster.
            if state.authority.mode() == spine_protocol::hello::AuthorityMode::Required {
                if let Some(cap) =
                    spine_core::actions::capability_beyond_computation(&bin.capabilities)
                {
                    return Err(fail(
                        ERR_CAPABILITY_DENIED,
                        format!("this node requires authority: a program that declares \"{cap}\" would act on resources its invocation does not cover"),
                    ));
                }
            }

            // Capability check
            for cap in &bin.capabilities {
                match cap.as_str() {
                    "network" | "storage" | "memory" | "search" => {
                        // Allowed with no further check here: a node in mode
                        // `required` refused a program that declares one above.
                    }
                    _ => {
                        return Err(fail(
                            ERR_CAPABILITY_DENIED,
                            format!("Unauthorized or unknown capability: {}", cap),
                        ));
                    }
                }
            }

            // Refused here, before the permit and before the program is
            // copied for the blocking thread; the compiler checks it again.
            if bin.instructions.len() > spine_wasm::MAX_INSTRUCTIONS {
                return Err(fail(
                    ERR_EXECUTION_FAILED,
                    format!(
                        "execution failed: program has {} instructions, exceeds MAX_INSTRUCTIONS ({})",
                        bin.instructions.len(),
                        spine_wasm::MAX_INSTRUCTIONS
                    ),
                ));
            }

            // Compiling and running is CPU work that cannot be cancelled
            // once started, so it runs on a blocking thread behind a
            // process-wide permit, and a saturated executor answers
            // `overloaded` instead of queueing. The bound on how long a
            // run takes is the fuel plus the host budgets inside
            // `spine_wasm` (see its `MAX_*` constants), not a timeout.
            let permit = match tokio::time::timeout(
                EXECUTE_PERMIT_WAIT,
                state.execute_permits.clone().acquire_owned(),
            )
            .await
            {
                Ok(Ok(permit)) => permit,
                _ => {
                    return Err(fail(
                        ERR_OVERLOADED,
                        "the executor is busy; retry later".to_string(),
                    ));
                }
            };
            let runtime = state.wasm_runtime.clone();
            let program = bin.clone();
            let ran = tokio::task::spawn_blocking(move || {
                // The permit is held until the work ends, even if the
                // client has gone.
                let _permit = permit;
                runtime.execute(&program)
            })
            .await;

            // A program that fails to compile, instantiate or run is the
            // client's error, not the daemon's: answer it and keep serving.
            let result = match ran {
                Ok(Ok(result)) => result,
                Ok(Err(e)) => {
                    return Err(fail(ERR_EXECUTION_FAILED, format!("execution failed: {e}")));
                }
                Err(_) => {
                    return Err(fail(
                        ERR_EXECUTION_FAILED,
                        "execution failed: the executor stopped".to_string(),
                    ));
                }
            };

            // Everything the program asked for is checked here, before
            // any of it is carried out: a refusal leaves no partial effect.
            // The declared capabilities are what the action needs, not a
            // list the daemon grants.
            let declares = |cap: &str| bin.capabilities.iter().any(|c| c == cap);
            let mut navigations = 0usize;
            let mut stores = 0usize;
            let mut store_cost = 0u64;
            for action in &result.actions {
                let needs = match action {
                    spine_wasm::WasmAction::Navigate(_) => {
                        navigations += 1;
                        Some("network")
                    }
                    spine_wasm::WasmAction::Search(_) => Some("search"),
                    spine_wasm::WasmAction::StoreKnowledge { key, value, tags } => {
                        stores += 1;
                        store_cost = store_cost.saturating_add(spine_core::knowledge::entry_cost(
                            spine_core::knowledge::entry_bytes(key, value, tags),
                        ));
                        Some("storage")
                    }
                    spine_wasm::WasmAction::QueryKnowledge { .. }
                    | spine_wasm::WasmAction::Reason(_) => None,
                };
                if let Some(cap) = needs {
                    if !declares(cap) {
                        return Err(fail(
                            ERR_CAPABILITY_DENIED,
                            format!("the program requested an action that needs the \"{cap}\" capability, which it did not declare"),
                        ));
                    }
                }
                // The response cannot say an action was skipped, so one this
                // daemon does not perform refuses the whole program.
                if let Some(name) =
                    spine_core::actions::unsupported_action(action, cfg!(feature = "research"))
                {
                    return Err(fail(
                        ERR_ACTION_UNSUPPORTED,
                        format!("the \"{name}\" action is not supported by this daemon"),
                    ));
                }
            }
            if navigations > MAX_NAVIGATIONS_PER_EXECUTE {
                return Err(fail(
                    ERR_EXECUTION_FAILED,
                    format!(
                        "execution failed: {navigations} navigations requested, at most {MAX_NAVIGATIONS_PER_EXECUTE} allowed"
                    ),
                ));
            }
            if let Some(session) = state.sessions.get(session_id) {
                let new_names: std::collections::HashSet<&str> = result
                    .events
                    .iter()
                    .filter(|e| matches!(e.name.as_str(), "state_declared" | "state_updated"))
                    .filter_map(|e| e.payload.get("name").and_then(|v| v.as_str()))
                    .filter(|n| !session.state.contains_key(*n))
                    .collect();
                if session.state.len() + new_names.len() > MAX_SESSION_STATE_ENTRIES {
                    return Err(fail(
                        ERR_EXECUTION_FAILED,
                        format!(
                            "execution failed: a session may hold at most {MAX_SESSION_STATE_ENTRIES} state variables"
                        ),
                    ));
                }
            }
            let held = state
                .knowledge_base
                .get(session_id)
                .map_or(0, |entries| entries.len());
            if held + stores > MAX_KNOWLEDGE_ENTRIES_PER_SESSION {
                return Err(fail(
                    ERR_KNOWLEDGE_CAPACITY,
                    format!(
                        "a session may hold at most {MAX_KNOWLEDGE_ENTRIES_PER_SESSION} knowledge entries"
                    ),
                ));
            }

            // The daemon-wide byte budget, reserved for every store now so a
            // refusal leaves no partial effect. Each stored entry keeps its
            // share; one the session is gone for is released below.
            state
                .knowledge_budget
                .reserve(store_cost)
                .map_err(|reason| fail(ERR_KNOWLEDGE_CAPACITY, reason))?;

            // Store binary in session for reactivity
            if let Some(mut session) = state.sessions.get_mut(session_id) {
                session.current_binary = Some(bin.clone());
            }

            // Update session VDOM and compute patches
            let new_vdom = VirtualDom::from_wasm(&result);
            let mut patches = Vec::new();

            if let Some(mut session) = state.sessions.get_mut(session_id) {
                if let Some(old_vdom) = &session.current_vdom {
                    patches = new_vdom.diff(old_vdom);
                }
                session.current_vdom = Some(new_vdom);

                // Handle state events from WASM
                for event in &result.events {
                    match event.name.as_str() {
                        "state_declared" | "state_updated" => {
                            if let (Some(name), Some(value)) = (
                                event.payload.get("name").and_then(|v| v.as_str()),
                                event.payload.get("value"),
                            ) {
                                session.state.insert(name.to_string(), value.clone());
                            }
                        }
                        _ => {}
                    }
                }
            }

            // Handle agentic actions from WASM
            for action in &result.actions {
                match action {
                    spine_wasm::WasmAction::Navigate(url) => {
                        info!("WASM requested navigation");
                        let state_clone = state.clone();
                        let url_clone = url.clone();
                        let sid_clone = session_id.to_string();
                        tokio::spawn(async move {
                            if let Ok(html) = state_clone
                                .fetcher
                                .fetch_text_for(&sid_clone, &url_clone)
                                .await
                            {
                                if let Some(mut session) = state_clone.sessions.get_mut(&sid_clone)
                                {
                                    session.current_url = Some(url_clone);
                                    session.current_html = Some(html);
                                    session.cached_ur = None;
                                }
                            }
                        });
                    }
                    spine_wasm::WasmAction::Search(query) => {
                        info!("WASM requested search");
                        #[cfg(feature = "research")]
                        {
                            let cluster = state.cluster.lock().await;
                            let _ = cluster.broadcast_search(query.clone(), request_id.to_string());
                        }
                        #[cfg(not(feature = "research"))]
                        let _ = query;
                    }
                    spine_wasm::WasmAction::StoreKnowledge { key, value, tags } => {
                        info!("WASM requested knowledge storage");
                        if let Some(_session) = state.sessions.get_mut(session_id) {
                            // Store in local KB, under the session's own id
                            // exactly as the `store_knowledge` command does.
                            // The program's key stays in the entry; it does
                            // not choose which entry list is written.
                            let entry = KnowledgeEntry {
                                key: key.clone(),
                                value: value.clone(),
                                tags: tags.clone(),
                                timestamp_ns: std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_nanos()
                                    as u64,
                            };
                            state
                                .knowledge_base
                                .entry(session_id.to_string())
                                .or_default()
                                .push(entry);

                            #[cfg(feature = "research")]
                            {
                                let cluster = state.cluster.lock().await;
                                let _ = cluster.broadcast_knowledge(
                                    key.clone(),
                                    value.clone(),
                                    tags.clone(),
                                );
                            }
                        } else {
                            // Reserved with the others; nothing was stored.
                            state
                                .knowledge_budget
                                .release(spine_core::knowledge::entry_cost(
                                    spine_core::knowledge::entry_bytes(key, value, tags),
                                ));
                        }
                    }
                    spine_wasm::WasmAction::QueryKnowledge {
                        query: _,
                        tags: _,
                        limit: _,
                    } => {
                        info!("WASM requested knowledge query");
                    }
                    spine_wasm::WasmAction::Reason(query) => {
                        info!("WASM requested reasoning");
                        let _ = query;
                    }
                }
            }

            Ok(Output::Json(serde_json::json!({
                "status": "executed",
                "stats": {
                    "instructions_executed": result.stats.instructions_executed,
                    "compile_time_us": result.stats.compile_time_us,
                    "execution_time_us": result.stats.execution_time_us,
                    "wasm_size_bytes": result.stats.wasm_size_bytes,
                    "memory_used_bytes": result.stats.memory_used_bytes,
                },
                "elements": result.elements,
                "events": result.events,
                "actions": result.actions,
                "latent_streams_count": result.latent_streams.len(),
                "value": result.value,
                "patches": patches,
            })))
        }
        BrowserCommand::StoreKnowledge { key, value, tags } => {
            // The same count `execute_binary` holds a session to, and a bound
            // on one entry (the frame limit is the only other).
            let entry = KnowledgeEntry {
                key: key.clone(),
                value: value.clone(),
                tags: tags.clone(),
                timestamp_ns: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u64,
            };
            state
                .append_knowledge(session_id, entry)
                .map_err(|refusal| {
                    fail(refusal.code(), format!("store_knowledge failed: {refusal}"))
                })?;

            // Broadcast to cluster
            #[cfg(feature = "research")]
            {
                let cluster = state.cluster.lock().await;
                let _ = cluster.broadcast_knowledge(key, value, tags);
            }
            #[cfg(not(feature = "research"))]
            let _ = (key, value, tags);

            Ok(Output::Json(
                serde_json::json!({ "status": "knowledge_stored" }),
            ))
        }
        BrowserCommand::QueryKnowledge { query, tags, limit } => {
            // Filter under the read guard and clone only what is returned, at
            // most `MAX_KNOWLEDGE_QUERY_RESULTS`.
            let limit = spine_core::knowledge::query_limit(limit);
            let results: Vec<KnowledgeEntry> = state
                .knowledge_base
                .get(session_id)
                .map(|entries| {
                    entries
                        .iter()
                        .filter(|e| {
                            let matches_tags =
                                tags.is_empty() || tags.iter().all(|t| e.tags.contains(t));
                            let matches_query = query.is_empty() || e.key.contains(&query);
                            matches_tags && matches_query
                        })
                        .take(limit)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            Ok(Output::Json(serde_json::json!({ "results": results })))
        }
        BrowserCommand::GetBinaryCapabilities => {
            // What the current binary declared; a declaration the daemon
            // checks actions against, not a grant.
            let capabilities = state
                .sessions
                .get(session_id)
                .and_then(|s| s.current_binary.as_ref().map(|b| b.capabilities.clone()))
                .unwrap_or_default();
            Ok(Output::Json(
                serde_json::json!({ "capabilities": capabilities }),
            ))
        }
        // `handle_session` answers these two before a session is involved.
        // `answer_job` answers the deletes too, without creating a session.
        BrowserCommand::ToolCall(_)
        | BrowserCommand::CapabilityQuery(_)
        | BrowserCommand::DeleteResource { .. }
        | BrowserCommand::DeleteKnowledge { .. } => Err(fail(
            ERR_INTERNAL,
            "this command is not served by a session".into(),
        )),
    };

    timer.observe_duration();
    response
}

/// Resource store accounting, read off the async threads. `None`: unreadable.
async fn resource_usage(state: &Arc<BrowserState>) -> Option<spine_core::resources::ResourceUsage> {
    let state = state.clone();
    tokio::task::spawn_blocking(move || state.resources.usage().ok())
        .await
        .ok()
        .flatten()
}

/// Optional short-timeout HTTP readiness probe for an external dependency
/// configured by environment variable (e.g. `SPINE_MODEL_PROBE_URL` or
/// `SPINE_BRIDGE_PROBE_URL`). Returns `(configured, healthy)`.
async fn probe_optional_http_dependency(env_var: &str) -> (bool, bool) {
    let url = match std::env::var(env_var) {
        Ok(val) if !val.trim().is_empty() => val.trim().to_string(),
        _ => return (false, false),
    };
    let client = match reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(1))
        .build()
    {
        Ok(c) => c,
        Err(_) => return (true, false),
    };
    let healthy = client
        .get(&url)
        .send()
        .await
        .map(|resp| resp.status().is_success())
        .unwrap_or(false);
    (true, healthy)
}

/// Dependency state for `/ready`.
async fn dependencies(state: &Arc<BrowserState>) -> spine_core::operations::Dependencies {
    let mut namespace_peers = 0;
    if let Some(mesh) = &state.mesh_names {
        namespace_peers = mesh.peer_count().await;
    }
    let (model_backend_configured, model_backend_healthy) =
        probe_optional_http_dependency("SPINE_MODEL_PROBE_URL").await;
    let (bridge_configured, bridge_healthy) =
        probe_optional_http_dependency("SPINE_BRIDGE_PROBE_URL").await;
    spine_core::operations::Dependencies {
        persistence_failing: state
            .persistence_failing
            .load(std::sync::atomic::Ordering::Relaxed),
        storage_unavailable: resource_usage(state).await.is_none(),
        namespace_enabled: state.mesh_names.is_some(),
        namespace_peers,
        seeds_configured: !state.config.namespace.seeds.is_empty()
            || !state.config.namespace.dns_seeds.is_empty(),
        seeds_reached: state.namespace_counters.snapshot().seeds_reached,
        seeds_failed: state.namespace_counters.snapshot().seeds_failed,
        model_backend_configured,
        model_backend_healthy,
        bridge_configured,
        bridge_healthy,
    }
}

/// Everything `/metrics` reports beyond the process-wide registry.
async fn metrics_snapshot(state: &Arc<BrowserState>) -> spine_core::operations::MetricsSnapshot {
    use spine_core::operations::{CacheCounts, MeshSnapshot, MetricsSnapshot};
    let mut mesh = None;
    if let Some(resolver) = &state.mesh_names {
        mesh = Some(MeshSnapshot {
            peers: resolver.peer_count().await,
            pending_lookups: resolver.pending_lookups(),
            pending_calls: resolver.pending_application_calls(),
            metrics: resolver.metrics().await,
        });
    }
    let cache = state.names.cache_stats();
    let usage = resource_usage(state).await;
    MetricsSnapshot {
        sessions_limit: state.config.server.max_sessions,
        draining: state
            .shutting_down
            .load(std::sync::atomic::Ordering::Relaxed),
        connections: state.connections.snapshot(),
        outbound: state.fetcher.snapshot(),
        execute_permits_in_use: EXECUTE_CONCURRENCY
            .saturating_sub(state.execute_permits.available_permits()),
        execute_permits_limit: EXECUTE_CONCURRENCY,
        persistence_failing: state
            .persistence_failing
            .load(std::sync::atomic::Ordering::Relaxed),
        resource_bytes: usage.map(|u| u.bytes),
        resource_limit_bytes: state.resources.limit_bytes(),
        resource_blobs: usage.map_or(0, |u| u.blobs as u64),
        resource_publishers: usage.map_or(0, |u| u.publishers as u64),
        resource_top_publisher_bytes: usage.map_or(0, |u| u.top_publisher_bytes),
        records_held: state.names.local_len(),
        cache: CacheCounts {
            hits: cache.hits,
            stale_hits: cache.stale_hits,
            negative_hits: cache.negative_hits,
            misses: cache.misses,
            evictions: cache.evictions,
        },
        activity: state.namespace_counters.snapshot(),
        admission: state
            .admission
            .as_ref()
            .map(|policy| policy.counts())
            .unwrap_or_default(),
        authority: state.authority.counts(),
        mesh,
    }
}

/// The node's authority state for the configured mode. Mode `audit` needs the
/// node key (`[namespace] key_path`, created on first use as the namespace does)
/// and keeps the usage ledger in the node's record store when it has one.
/// Mode `required` needs the node key to exist already (a node does not make
/// the root of its own authority as a side effect of starting), a durable
/// ledger, and a revocation source it can read now.
fn build_authority(
    config: &SpineConfig,
    backend: &Arc<dyn spine_storage::StorageBackend>,
) -> Result<AuthorityNode> {
    match config.authority.mode {
        config::AuthorityMode::Off => Ok(AuthorityNode::off()),
        config::AuthorityMode::Audit => {
            let signer = namespace::load_or_create_key(&config.namespace.key_path)
                .context("authority.mode = \"audit\" needs the node key")?;
            let ledger = (!config.namespace.records_path.is_empty()).then(|| backend.clone());
            let settings = spine_core::authority_audit::AuditSettings {
                trusted_roots: config.authority.trusted_root_keys()?,
                skew_secs: config.authority.skew_secs,
                max_invocation_age_secs: config.authority.max_invocation_age_secs,
            };
            let mut node = AuthorityNode::audit(&settings, signer, ledger, unix_now())?;
            if !config.authority.revocations_path.is_empty()
                || !config.authority.revocations_feed_name.is_empty()
            {
                node.attach_revocations(revocation_settings(config), unix_now())?;
            }
            if !config.authority.self_root_path.is_empty() {
                node.ensure_self_root(
                    std::path::Path::new(&config.authority.self_root_path),
                    spine_core::authority_files::DEFAULT_TTL_SECS,
                    unix_now(),
                )?;
            }
            Ok(node)
        }
        config::AuthorityMode::Required => {
            anyhow::ensure!(
                std::path::Path::new(&config.namespace.key_path).exists(),
                "authority.mode = \"required\" needs the node key at {} to exist: make it with \
                 `spine authority keygen` before the first start",
                config.namespace.key_path
            );
            let signer = namespace::load_or_create_key(&config.namespace.key_path)
                .context("authority.mode = \"required\" needs the node key")?;
            let settings = spine_core::authority_audit::AuditSettings {
                trusted_roots: config.authority.trusted_root_keys()?,
                skew_secs: config.authority.skew_secs,
                max_invocation_age_secs: config.authority.max_invocation_age_secs,
            };
            anyhow::ensure!(
                !config.namespace.records_path.is_empty(),
                "authority.mode = \"required\" needs a durable usage ledger (namespace.records_path)"
            );
            let node = AuthorityNode::required(
                &settings,
                signer,
                backend.clone(),
                revocation_settings(config),
                unix_now(),
            )?;
            if !config.authority.self_root_path.is_empty() {
                node.ensure_self_root(
                    std::path::Path::new(&config.authority.self_root_path),
                    spine_core::authority_files::DEFAULT_TTL_SECS,
                    unix_now(),
                )?;
            }
            Ok(node)
        }
    }
}

/// Where the node reads its revocations from, and how often and how stale.
fn revocation_settings(config: &SpineConfig) -> spine_core::authority_audit::RevocationSettings {
    spine_core::authority_audit::RevocationSettings {
        path: std::path::PathBuf::from(&config.authority.revocations_path),
        reload_secs: config.authority.revocations_reload_secs,
        max_age_secs: config.authority.revocations_max_age_secs,
        bounds: Some(config.authority.revocation_bounds()),
        feed_name: (!config.authority.revocations_feed_name.is_empty())
            .then(|| config.authority.revocations_feed_name.clone()),
    }
}

/// Resolves and fetches the configured Layer 2 revocation feed resource and
/// applies its signed bundle to `state.authority`.
async fn sync_revocation_feed(state: &Arc<BrowserState>) -> Result<usize> {
    let Some(feed_name) = state.authority.revocations_feed_name() else {
        return Ok(0);
    };
    let uri = spine_name::SpineUri::parse(feed_name)
        .map_err(|e| anyhow::anyhow!("invalid revocations_feed_name: {e}"))?;
    let inception_key = uri
        .public_key()
        .copied()
        .ok_or_else(|| anyhow::anyhow!("revocations_feed_name must be a did: name"))?;
    let resolution = resolve_one(state, feed_name, None).await;
    let record_val = match resolution {
        spine_protocol::NameResolution::Resolved { record, .. } => record,
        other => anyhow::bail!("revocation feed name did not resolve to Resolved: {other:?}"),
    };
    let record: spine_name::NameRecord =
        serde_json::from_value(record_val).context("decoding resolved revocation feed record")?;
    let expected_hash = record
        .content_hash
        .ok_or_else(|| anyhow::anyhow!("revocation feed record carries no content_hash"))?;
    // Publisher key is the name's current key (accounting for any verified succession log).
    let publisher_key = match state.names.succession_state(&inception_key) {
        Some(s) => match s.current() {
            spine_name::Current::Key(k) => k,
            spine_name::Current::Retired => {
                anyhow::bail!("revocation feed name has been retired")
            }
        },
        None => inception_key,
    };

    // Try the local resource store first (in bounded chunks); if absent, fetch from the first TCP endpoint.
    let (content_type, bundle_bytes) = match read_local_resource_bounded(
        &state.resources,
        expected_hash,
        spine_core::authority_files::MAX_FEED_BUNDLE_BYTES,
    ) {
        Ok(pair) => pair,
        Err(spine_core::resources::ReadError::NotFound) => {
            fetch_revocation_feed_remote(&record, expected_hash).await?
        }
        Err(err) => anyhow::bail!("reading local revocation feed resource: {err}"),
    };
    spine_name::verify_resource(&expected_hash, &content_type, &bundle_bytes)
        .map_err(|e| anyhow::anyhow!("verifying revocation feed resource id: {e}"))?;
    state
        .authority
        .apply_revocation_feed_bundle(publisher_key, &bundle_bytes, unix_now())
}

fn read_local_resource_bounded(
    store: &spine_core::resources::ResourceStore,
    hash: [u8; 32],
    max_total: usize,
) -> std::result::Result<(String, Vec<u8>), spine_core::resources::ReadError> {
    let mut data = Vec::new();
    let mut content_type = String::new();
    loop {
        let remaining = max_total
            .saturating_sub(data.len())
            .min(spine_protocol::resource::MAX_RESOURCE_CHUNK as usize)
            as u32;
        if remaining == 0 {
            return Err(spine_core::resources::ReadError::Internal(anyhow::anyhow!(
                "local resource exceeded maximum bundle size"
            )));
        }
        let chunk = store.read(hash, data.len() as u64, remaining)?;
        if content_type.is_empty() {
            content_type = chunk.content_type;
        }
        data.extend_from_slice(&chunk.data);
        if chunk.complete || chunk.data.is_empty() {
            return Ok((content_type, data));
        }
    }
}

async fn fetch_revocation_feed_remote(
    record: &spine_name::NameRecord,
    expected_hash: [u8; 32],
) -> Result<(String, Vec<u8>)> {
    let endpoint = record
        .endpoints
        .iter()
        .find(|ep| ep.transport == "tcp")
        .ok_or_else(|| anyhow::anyhow!("revocation feed record lists no tcp endpoint"))?;
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::net::TcpStream::connect(&endpoint.address),
    )
    .await
    .context("timed out connecting to revocation feed origin")??;
    let mut conn = spine_protocol::native::client_connect(stream)
        .await
        .context("handshake with revocation feed origin failed")?;
    let mut data = Vec::new();
    let mut content_type = String::new();
    let mut req_id = 1u64;
    loop {
        let remaining = spine_core::authority_files::MAX_FEED_BUNDLE_BYTES
            .saturating_sub(data.len())
            .min(spine_protocol::resource::MAX_RESOURCE_CHUNK as usize)
            as u32;
        if remaining == 0 {
            anyhow::bail!("revocation feed resource exceeded maximum bundle size");
        }
        let cmd = BrowserCommand::ReadResource {
            hash: expected_hash,
            offset: data.len() as u64,
            max_bytes: remaining,
        };
        let body = spine_protocol::native::encode_command(&cmd)
            .map_err(|e| anyhow::anyhow!("encoding read_resource: {e}"))?;
        let frame = spine_protocol::frame::Frame {
            frame_type: spine_protocol::frame::FrameType::Request,
            request_id: req_id,
            body,
        };
        req_id += 1;
        spine_protocol::native::send_bounded(&mut conn, frame)
            .await
            .map_err(|e| anyhow::anyhow!("sending read_resource: {e}"))?;
        let reply_frame = tokio::time::timeout(std::time::Duration::from_secs(10), conn.recv())
            .await
            .context("timed out reading revocation feed resource")?
            .map_err(|e| anyhow::anyhow!("receiving revocation feed resource: {e}"))?
            .ok_or_else(|| anyhow::anyhow!("revocation feed origin closed stream early"))?;
        let reply: spine_protocol::body::Reply<spine_protocol::resource::ResourceChunk> =
            spine_protocol::native::decode_reply(&reply_frame.body)
                .map_err(|e| anyhow::anyhow!("decoding revocation feed reply: {e}"))?;
        let chunk = match reply {
            spine_protocol::body::Reply::Ok(chunk) => chunk,
            spine_protocol::body::Reply::Err(err) => {
                anyhow::bail!(
                    "revocation feed origin returned {}: {}",
                    err.code,
                    err.message
                )
            }
        };
        if content_type.is_empty() {
            content_type = chunk.content_type;
        }
        if chunk.data.len() + data.len() > spine_core::authority_files::MAX_FEED_BUNDLE_BYTES {
            anyhow::bail!("revocation feed resource exceeded maximum bundle size");
        }
        data.extend_from_slice(&chunk.data);
        if chunk.complete || chunk.data.is_empty() {
            break;
        }
    }
    spine_name::verify_resource(&expected_hash, &content_type, &data)
        .map_err(|e| anyhow::anyhow!("verifying remote feed resource id: {e}"))?;
    Ok((content_type, data))
}

#[tokio::main]
async fn main() -> Result<()> {
    let config = SpineConfig::try_load()?;
    init_telemetry("spine-core")?;
    info!("Starting SPINE Agentic Browser...");
    info!(
        "Config: host={}, port={}, max_sessions={}, tls={}",
        config.server.host, config.server.port, config.server.max_sessions, config.tls.enabled
    );

    let port = config.server.port;
    #[cfg(feature = "research")]
    let cluster_port = port + config.cluster.port_offset;
    #[cfg(feature = "research")]
    let cluster_addr: std::net::SocketAddr = format!("{}:{}", config.server.host, cluster_port)
        .parse()
        .context("invalid cluster address")?;

    #[cfg(feature = "research")]
    let capabilities = NodeCapabilities {
        supports_wasm: true,
        supports_chameleon: false,
        supports_speculation: false,
        max_sessions: config.server.max_sessions,
        region: Some(config.cluster.region.clone()),
        skills: config.cluster.skills.clone(),
    };

    #[cfg(feature = "research")]
    let mut cluster_node = ClusterNode::new(cluster_addr, capabilities);
    #[cfg(feature = "research")]
    cluster_node.start().await?;

    // Mode `required` runs only on a key the operator made: other start-up
    // steps create the node key if it is missing, which would leave a node whose
    // root of authority nobody holds. Checked before any of them runs.
    if config.authority.mode == config::AuthorityMode::Required {
        anyhow::ensure!(
            std::path::Path::new(&config.namespace.key_path).exists(),
            "authority.mode = \"required\" needs the node key at {} to exist: make it with \
             `spine authority keygen` before the first start",
            config.namespace.key_path
        );
    }
    // Join the namespace before serving, so the first client request already has
    // a mesh to route through. A node that cannot reach a seed still starts: it
    // serves the names it holds and says plainly that it is not routing.
    let name_backend: Arc<dyn spine_storage::StorageBackend> =
        if config.namespace.records_path.is_empty() {
            Arc::new(spine_storage::InMemoryBackend::new())
        } else {
            Arc::new(spine_storage::sqlite::SqliteBackend::open(
                &config.namespace.records_path,
            )?)
        };
    let migration = spine_storage::migrate_storage(name_backend.as_ref())
        .context("migrating node storage schema")?;
    if migration.migrated {
        info!(
            from = migration.from_version,
            to = migration.to_version,
            "Migrated persistent node storage schema"
        );
    }
    let authority = Arc::new(build_authority(&config, &name_backend)?);
    info!("{}", authority.startup_summary());
    // Mesh task RPCs now carry signed Layer 3 authority chains in `audit` and
    // `required` modes and verify through `authority`.
    let application = namespace::task_application(
        &config.namespace,
        name_backend.clone(),
        Some(authority.clone()),
    )?;
    // The mesh service's succession log book is kept beside the local one when
    // the namespace has a records path (its own namespaces, spec 02 decision 50).
    let mesh_log_store: Option<Arc<dyn spine_mesh::logbook_store::LogBookStore>> =
        if config.namespace.records_path.is_empty() {
            None
        } else {
            Some(Arc::new(namespace::BackendLogBookStore::new(
                name_backend.clone(),
            )))
        };
    // The records announced to this node (replicas, and the tombstones among
    // them) are kept in the same file under a namespace of their own; the node's
    // own published records stay where the local resolver keeps them (spec 02,
    // 10.10 decision 54).
    let mesh_replica_store: Option<Arc<dyn spine_mesh::replica_store::ReplicaStore>> =
        if config.namespace.records_path.is_empty() {
            None
        } else {
            Some(Arc::new(namespace::BackendReplicaStore::new(
                name_backend.clone(),
            )))
        };
    let namespace_counters = Arc::new(namespace::NamespaceCounters::default());
    // The optional admission cost for a capability record (spec 02, section
    // 11). Off by default; when on, every path that accepts a capability record
    // shares this one policy and its verification cache.
    let admission: Option<Arc<spine_name::AdmissionPolicy>> = match config
        .namespace
        .capability_admission_bits
    {
        0 => None,
        bits => {
            info!(
                    "capability admission is required: a record that advertises a capability needs a \
                     proof-of-work stamp of at least {bits} leading zero bits for its publisher's key \
                     and the current day, or it is refused (namespace.capability_admission_bits)"
                );
            Some(Arc::new(spine_name::AdmissionPolicy::new(bits)?))
        }
    };
    let mesh_names = if config.namespace.enabled {
        match namespace::join_with_application(
            &config.namespace,
            &config.server.host,
            application,
            mesh_log_store,
            mesh_replica_store,
            namespace_counters.clone(),
            admission.clone(),
        )
        .await
        {
            Ok(resolver) => Some(resolver),
            Err(e) => {
                error!("failed to join the spine:// namespace: {e:#}");
                None
            }
        }
    } else {
        None
    };

    let mut local_names = spine_name::LocalResolver::persistent(unix_now, name_backend.clone())?;
    if let Some(policy) = &admission {
        local_names = local_names.with_admission(policy.clone());
    }
    let names = Arc::new(local_names);
    if let Some(mesh) = &mesh_names {
        for record in names.published_records()? {
            if !record.is_expired(unix_now()) {
                // The mesh store keeps its own log book, in memory: give it the
                // persisted log first, or a rotated name's record is refused.
                let log = record
                    .name
                    .public_key()
                    .and_then(|key| names.succession_log(key));
                if let Some(log) = log {
                    mesh.offer_log(log).await?;
                }
                // A record already held from before the requirement was set, or
                // from an earlier day, may carry no current stamp: it stays in
                // the local store but is not offered to the mesh, and owner
                // renewal makes it a stamp when it next renews. Anything else
                // that fails is fatal, as before.
                match mesh.publish_local(record).await {
                    Ok(()) => {}
                    Err(spine_mesh::naming_mesh::NameMeshError::Name(
                        spine_name::NameError::Admission(refused),
                    )) => {
                        warn!("a held capability record is not offered to the mesh: {refused}");
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
    }
    namespace::spawn_owner_renewal(
        names.clone(),
        mesh_names.clone(),
        &config.namespace,
        namespace_counters.clone(),
        admission.clone(),
    )?;
    spine_core::authority_audit::spawn_revocation_reload(authority.clone());
    let state = Arc::new(BrowserState {
        // A blob named by a record this node currently publishes is never
        // evicted, including after the record is renewed.
        resources: spine_core::resources::ResourceStore::new(name_backend)
            .with_reference_source({
                let names = names.clone();
                move || {
                    let now = unix_now();
                    let records = names
                        .published_records()
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                    Ok(records
                        .into_iter()
                        .filter(|record| !record.is_expired(now))
                        .filter_map(|record| record.content_hash)
                        .collect())
                }
            })
            // A resource's binding record is judged against the succession logs
            // the resolver holds: the current key of a rotated name, never a
            // superseded one (spec 02, section 10).
            .with_record_authority({
                let names = names.clone();
                move |record: &spine_name::NameRecord| {
                    names.authorise(record).map_err(anyhow::Error::from)
                }
            }),
        sessions: DashMap::new(),
        session_gate: Default::default(),
        snapshot_gate: Mutex::new(()),
        knowledge_base: DashMap::new(),
        knowledge_budget: spine_core::knowledge::KnowledgeBudget::new(
            spine_core::knowledge::MAX_KNOWLEDGE_BYTES,
        ),
        #[cfg(feature = "research")]
        proposals: DashMap::new(),
        #[cfg(feature = "research")]
        plans: DashMap::new(),
        fetcher: outbound::Fetcher::new(config.outbound.clone())?,
        #[cfg(feature = "research")]
        cluster: Mutex::new(cluster_node),
        rate_limits: DashMap::new(),
        wasm_runtime: Arc::new(WasmRuntime::new().expect("Failed to initialize WASM runtime")),
        execute_permits: Arc::new(tokio::sync::Semaphore::new(EXECUTE_CONCURRENCY)),
        connections: spine_core::connections::ConnectionBudget::new(
            config.server.max_connections,
            config.server.max_connections_per_ip,
        ),
        start_time: std::time::Instant::now(),
        shutting_down: std::sync::atomic::AtomicBool::new(false),
        persistence_failing: std::sync::atomic::AtomicBool::new(false),
        shutdown: tokio::sync::watch::channel(false).0,
        config: config.clone(),
        names,
        mesh_names,
        namespace_counters,
        authority,
        admission,
        tool_idempotency: spine_core::tools::ToolIdempotencyCache::new(),
    });

    if state.authority.revocations_feed_name().is_some() {
        match sync_revocation_feed(&state).await {
            Ok(count) => info!("authority: loaded {count} revocation(s) from Layer 2 feed"),
            Err(err) => warn!(
                "authority: initial Layer 2 revocation feed sync failed (fail-closed until refreshed): {err:#}"
            ),
        }
        if let Some(every) = state.authority.reload_interval() {
            let feed_state = state.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(every);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    if let Err(err) = sync_revocation_feed(&feed_state).await {
                        warn!("authority: periodic Layer 2 revocation feed sync failed: {err:#}");
                    }
                }
            });
        }
    }

    state.load_sessions().context("load retained sessions")?;
    info!("Loaded {} persisted sessions", state.sessions.len());

    // Start session persistence task
    let persistence_state = state.clone();
    let persist_secs = config.server.persistence_interval_secs;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(persist_secs));
        loop {
            interval.tick().await;
            if let Err(e) = persistence_state.save_sessions().await {
                persistence_state
                    .persistence_failing
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                error!("Failed to save sessions: {}", e);
            } else {
                persistence_state
                    .persistence_failing
                    .store(false, std::sync::atomic::Ordering::Relaxed);
                debug!("Sessions persisted to disk");
            }
        }
    });

    // Start metrics & health server
    let metrics_state = state.clone();
    let namespace_metrics_state = state.clone();
    let health_state = state.clone();
    let ready_state = state.clone();
    let metrics_app = Router::new()
        .route("/metrics", get(move || {
            let state = namespace_metrics_state.clone();
            async move {
            SESSIONS_ACTIVE.set(state.sessions.len() as i64);
            let encoder = TextEncoder::new();
            let metric_families = prometheus::gather();
            let mut buffer = vec![];
            let _ = encoder.encode(&metric_families, &mut buffer);
            let mut body = String::from_utf8(buffer).unwrap_or_default();
            body.push_str(&spine_core::operations::render_metrics(&metrics_snapshot(&state).await));
            body
            }
        }))
        .route("/health", get(move || {
            let state = health_state.clone();
            async move {
                let uptime = state.start_time.elapsed().as_secs();
                let connections = state.connections.snapshot();
                let active = connections.active;
                let sessions = state.sessions.len();
                let shutting_down = state.shutting_down.load(std::sync::atomic::Ordering::Relaxed);

                let status = if shutting_down { "draining" } else { "healthy" };
                let code = if shutting_down { 503u16 } else { 200 };

                let body = serde_json::json!({
                    "status": status,
                    "uptime_secs": uptime,
                    "active_connections": active,
                    "sessions": sessions,
                    "connections": connections,
                    "outbound": state.fetcher.snapshot(),
                    "version": env!("CARGO_PKG_VERSION"),
                });

                (
                    axum::http::StatusCode::from_u16(code).unwrap_or(axum::http::StatusCode::OK),
                    axum::response::Json(body),
                )
            }
        }))
        .route("/ready", get(move || {
            let state = ready_state.clone();
            async move {
                let shutting_down = state.shutting_down.load(std::sync::atomic::Ordering::Relaxed);
                let sessions = state.sessions.len();
                let max = state.config.server.max_sessions;
                let readiness = spine_core::operations::readiness_with(shutting_down, sessions, max, state.connections.snapshot(), dependencies(&state).await);
                let ready = readiness.ready;
                let mut body = serde_json::json!(readiness);
                body["namespace"] = serde_json::json!(match &state.mesh_names {
                    Some(mesh) if !mesh.peers().await.is_empty() => "peers_known",
                    Some(_) => "local_only",
                    None => "disabled",
                });
                body["tasks_enabled"] = serde_json::json!(state.config.namespace.tasks_enabled);
                body["pending_mesh_calls"] = serde_json::json!(state.mesh_names.as_ref().map_or(0, |mesh| mesh.pending_application_calls()));
                body["outbound"] = serde_json::json!(state.fetcher.snapshot());

                let code = if ready { 200u16 } else { 503 };
                (
                    axum::http::StatusCode::from_u16(code).unwrap_or(axum::http::StatusCode::OK),
                    axum::response::Json(body),
                )
            }
        }))
        .route("/dashboard", get(move || {
            let state = metrics_state.clone();
            async move {
                let mut html = String::from("<html><head><title>SPINE Dashboard</title>");
                html.push_str("<style>body{font-family:sans-serif;padding:20px;} table{border-collapse:collapse;width:100%;} th,td{border:1px solid #ddd;padding:8px;text-align:left;} th{background-color:#f2f2f2;}</style>");
                html.push_str("</head><body><h1>SPINE Session Monitor</h1>");
                html.push_str(&format!("<p>Active Sessions: {}</p>", state.sessions.len()));
                html.push_str("<table><tr><th>Session ID</th></tr>");
                for entry in state.sessions.iter() {
                    let id = entry.key();
                    let safe_id=id.replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;").replace('"',"&quot;");
                    html.push_str(&format!("<tr><td>{}</td></tr>",safe_id));
                }
                html.push_str("</table></body></html>");
                axum::response::Html(html)
            }
        }));

    let metrics_port = config.server.metrics_port;
    let metrics_host = config.server.metrics_bind_host().to_string();
    if !config.server.metrics_is_loopback() {
        warn!(
            "the metrics listener has no authentication and is bound to {}",
            metrics_host
        );
    }
    tokio::spawn(async move {
        let addr: std::net::SocketAddr = match format!("{}:{}", metrics_host, metrics_port).parse()
        {
            Ok(a) => a,
            Err(e) => {
                error!("Invalid metrics address: {}", e);
                return;
            }
        };
        info!("Health & metrics server on http://{}", addr);
        // axum 0.7 dropped `Server` in favour of binding the listener yourself
        // and handing it to `axum::serve`, so bind failures are now reported
        // separately from serve failures instead of being folded together.
        let listener = match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => l,
            Err(e) => {
                error!("Metrics server bind error: {}", e);
                return;
            }
        };
        if let Err(e) = axum::serve(listener, metrics_app).await {
            error!("Metrics server error: {}", e);
        }
    });

    // Start cluster event listener
    #[cfg(feature = "research")]
    let cluster_state = state.clone();
    #[cfg(feature = "research")]
    let event_rx = {
        let cluster = state.cluster.lock().await;
        cluster.get_event_receiver()
    };

    #[cfg(feature = "research")]
    tokio::spawn(async move {
        let mut rx = event_rx.lock().await;
        while let Some(event) = rx.recv().await {
            match event {
                spine_cluster::ClusterEvent::SessionTransferRequested {
                    session_id,
                    from_node,
                } => {
                    info!(
                        "Session transfer requested for {} from node {}",
                        session_id, from_node
                    );
                    // In a real implementation, we might need to acknowledge or prepare
                }
                spine_cluster::ClusterEvent::SessionDataReceived { session_id, data } => {
                    info!("Received session data for {}", session_id);
                    if let Ok(session) = serde_json::from_slice::<Session>(&data) {
                        if !cluster_state.import_session(session_id, session) {
                            warn!("Session import refused: invalid ID, duplicate or capacity");
                        }
                    }
                }
                spine_cluster::ClusterEvent::SearchRequested {
                    query,
                    request_id,
                    origin_node,
                } => {
                    info!(
                        "Distributed search {} requested from node {}",
                        request_id, origin_node
                    );

                    let mut results = Vec::new();
                    for session in cluster_state.sessions.iter() {
                        if let Some(html) = &session.current_html {
                            if html.to_lowercase().contains(&query.to_lowercase()) {
                                results.push(serde_json::json!({
                                    "session_id": session.key(),
                                    "url": session.current_url,
                                    "relevance": 0.95,
                                    "snippet": format!("Found match for '{}' in active session", query)
                                }));
                            }
                        }
                    }

                    let results_json = serde_json::Value::Array(results);
                    let cluster = cluster_state.cluster.lock().await;
                    let _ = cluster.send_search_results(origin_node, request_id, results_json);
                }
                spine_cluster::ClusterEvent::SearchResultReceived {
                    request_id,
                    results: _,
                    node_id,
                } => {
                    info!(
                        "Received search results for {} from node {}",
                        request_id, node_id
                    );
                    // In a real app, we'd push this to the client via a WebSocket or similar
                }
                spine_cluster::ClusterEvent::KnowledgeSynced {
                    key,
                    value,
                    tags,
                    origin_node,
                } => {
                    info!("Knowledge synced from node {}", origin_node);
                    // Store in a global/shared knowledge base or specific session if applicable
                    // For now, we'll store it in a "cluster_shared" session
                    let entry = KnowledgeEntry {
                        key,
                        value,
                        tags,
                        timestamp_ns: std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_nanos() as u64,
                    };
                    // Held to the per-session entry cap and the byte budget
                    // like any session's knowledge; a peer cannot grow it
                    // without bound.
                    if let Err(reason) = cluster_state.append_knowledge("cluster_shared", entry) {
                        warn!("Dropping synced knowledge: {reason}");
                    }
                }
                spine_cluster::ClusterEvent::SwarmSearchRequested {
                    query,
                    depth,
                    request_id: _,
                    origin_node,
                } => {
                    info!(
                        "Legacy swarm search at depth {} requested from node {}",
                        depth, origin_node
                    );
                    let _ = query;
                    warn!("Legacy swarm search unsupported; no scout session created");
                }
                spine_cluster::ClusterEvent::TaskDelegated {
                    task: _,
                    target_agent_id,
                    origin_node,
                } => {
                    info!(
                        "Legacy task event from node {} (target: {:?}); execution unsupported",
                        origin_node, target_agent_id
                    );
                    // Handle task delegation (e.g., assign to an idle autonomous session)
                }
                spine_cluster::ClusterEvent::KnowledgeProposed {
                    proposal_id,
                    key,
                    value,
                    tags,
                    origin_node,
                } => {
                    info!(
                        "Legacy knowledge proposal {} received from node {}",
                        proposal_id, origin_node
                    );

                    if cluster_state.proposals.len() >= MAX_CLUSTER_PROPOSALS
                        && !cluster_state.proposals.contains_key(&proposal_id)
                    {
                        warn!(
                            "dropping cluster proposal {}: {} are already held",
                            proposal_id, MAX_CLUSTER_PROPOSALS
                        );
                        continue;
                    }

                    // Store proposal
                    cluster_state.proposals.insert(
                        proposal_id,
                        KnowledgeProposal {
                            key: key.clone(),
                            value: value.clone(),
                            tags: tags.clone(),
                            votes: Vec::new(),
                            origin_node,
                        },
                    );

                    // No automatic confidence vote: this path has no evaluator.
                }
                spine_cluster::ClusterEvent::KnowledgeVoteReceived {
                    proposal_id,
                    voter_id,
                    approved,
                    confidence,
                } => {
                    info!(
                        "Vote received for proposal {} from node {}: approved={}, confidence={:.2}",
                        proposal_id, voter_id, approved, confidence
                    );

                    if let Some(mut proposal) = cluster_state.proposals.get_mut(&proposal_id) {
                        // One vote per voter id: a later vote replaces the earlier
                        // one. The id is whatever the sender wrote, so this stops
                        // a repeated message counting twice, not a peer that
                        // invents voters.
                        let vote = KnowledgeVote {
                            voter_id,
                            approved,
                            confidence,
                        };
                        if let Some(earlier) =
                            proposal.votes.iter_mut().find(|v| v.voter_id == voter_id)
                        {
                            *earlier = vote;
                        } else if proposal.votes.len() < MAX_VOTES_PER_PROPOSAL {
                            proposal.votes.push(vote);
                        } else {
                            warn!(
                                "dropping a vote on proposal {}: {} are already held",
                                proposal_id, MAX_VOTES_PER_PROPOSAL
                            );
                            continue;
                        }

                        // Check if consensus reached using weighted voting
                        let cluster = cluster_state.cluster.lock().await;
                        let total_nodes = cluster.get_healthy_nodes().len() + 1; // +1 for self

                        // Compute weighted approval score using voter confidence
                        let weighted_approval: f32 = proposal
                            .votes
                            .iter()
                            .filter(|v| v.approved)
                            .map(|v| v.confidence)
                            .sum();
                        let total_confidence: f32 =
                            proposal.votes.iter().map(|v| v.confidence).sum();
                        let weighted_ratio = if total_confidence > 0.0 {
                            weighted_approval / total_confidence
                        } else {
                            0.0
                        };

                        // Log vote breakdown by voter
                        for vote in proposal.votes.iter() {
                            debug!(
                                "  Voter {}: approved={}, confidence={:.2}",
                                vote.voter_id, vote.approved, vote.confidence
                            );
                        }

                        let approved_votes = proposal.votes.iter().filter(|v| v.approved).count();
                        let threshold = cluster.get_consensus_threshold();
                        info!(
                            "Proposal {} from node {}: {}/{} votes ({:.1}% weighted approval)",
                            proposal_id,
                            proposal.origin_node,
                            approved_votes,
                            total_nodes,
                            weighted_ratio * 100.0
                        );

                        if (approved_votes as f32 / total_nodes as f32) >= threshold {
                            info!(
                                "Consensus reached for proposal {}. Committing...",
                                proposal_id
                            );
                            let _ = cluster.commit_knowledge(
                                proposal_id,
                                proposal.key.clone(),
                                proposal.value.clone(),
                                proposal.tags.clone(),
                            );
                        }
                    }
                }
                spine_cluster::ClusterEvent::KnowledgeCommitted {
                    proposal_id,
                    key,
                    value,
                    tags,
                } => {
                    info!("Knowledge proposal {} committed", proposal_id);

                    let entry = KnowledgeEntry {
                        key,
                        value,
                        tags,
                        timestamp_ns: std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_nanos() as u64,
                    };
                    if let Err(reason) = cluster_state.append_knowledge("cluster_consensus", entry)
                    {
                        warn!("Dropping committed knowledge: {reason}");
                    }
                    cluster_state.proposals.remove(&proposal_id);
                }
                spine_cluster::ClusterEvent::SwarmPlanProposed { plan, origin_node } => {
                    info!(
                        "Legacy swarm plan {} proposed by node {} ({} tasks)",
                        plan.id,
                        origin_node,
                        plan.tasks.len()
                    );
                    if cluster_state.plans.len() >= MAX_CLUSTER_PLANS
                        && !cluster_state.plans.contains_key(&plan.id)
                    {
                        warn!(
                            "dropping cluster plan {}: {} are already held",
                            plan.id, MAX_CLUSTER_PLANS
                        );
                        continue;
                    }
                    cluster_state.plans.insert(plan.id, plan);
                }
                spine_cluster::ClusterEvent::PlanTaskUpdated {
                    plan_id,
                    task_id,
                    status,
                    result,
                    node_id,
                } => {
                    info!(
                        "Plan task {} updated by node {}: status={:?}",
                        task_id, node_id, status
                    );
                    if let Some(mut plan) = cluster_state.plans.get_mut(&plan_id) {
                        if let Some(task) = plan.tasks.iter_mut().find(|t| t.id == task_id) {
                            task.status = status;
                            task.result = result;
                        }
                    }
                }
                _ => {}
            }
        }
    });

    let addr = format!("{}:{}", config.server.host, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("TCP listening on {}", addr);

    // WebSocket listener on port + offset
    let ws_port = port + config.server.ws_port_offset;
    let ws_addr = format!("{}:{}", config.server.host, ws_port);
    let ws_listener = TcpListener::bind(&ws_addr).await?;
    info!("WebSocket listening on ws://{}", ws_addr);

    #[cfg(feature = "quic")]
    anyhow::ensure!(
        !config.tls.mutual_tls,
        "optional native QUIC does not enforce client-certificate mutual TLS"
    );

    // QUIC listener on port + offset. When TLS is configured (server-auth),
    // present the configured certificate chain and key rather than discarding
    // an ephemeral self-signed certificate.
    #[cfg(feature = "quic")]
    let quic_port = port + config.server.quic_port_offset;
    #[cfg(feature = "quic")]
    {
        let quic_addr: std::net::SocketAddr = format!("{}:{}", config.server.host, quic_port)
            .parse()
            .context("invalid QUIC address")?;
        let quic_builder = spine_protocol::QuicEndpointBuilder::new();
        let quic_endpoint = if config.tls.enabled {
            let certs = spine_core::tls::load_certs(std::path::Path::new(&config.tls.cert_path))
                .context("failed to load QUIC TLS certificate chain")?;
            let key = spine_core::tls::load_private_key(std::path::Path::new(&config.tls.key_path))
                .context("failed to load QUIC TLS private key")?;
            quic_builder.build_server_with_cert_chain(quic_addr, certs, key)?
        } else {
            quic_builder.build_server(quic_addr)?
        };
        info!("QUIC listening on {}", quic_addr);

        let quic_state = Arc::clone(&state);
        tokio::spawn(async move {
            while let Some(incoming) = quic_endpoint.accept().await {
                if quic_state
                    .shutting_down
                    .load(std::sync::atomic::Ordering::Relaxed)
                {
                    incoming.refuse();
                    continue;
                }
                let Some(admission) = quic_state
                    .connections
                    .try_acquire(incoming.remote_address().ip())
                else {
                    incoming.refuse();
                    continue;
                };
                let quic_state = Arc::clone(&quic_state);
                tokio::spawn(async move {
                    let _admission = admission;
                    match tokio::time::timeout(std::time::Duration::from_secs(10), incoming).await {
                        Ok(Ok(connection)) => {
                            info!("New QUIC connection from {}", connection.remote_address());
                            match tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                connection.accept_bi(),
                            )
                            .await
                            {
                                Ok(Ok((send, recv))) => {
                                    // A QUIC connection whose exporter cannot
                                    // be read is dropped, not served as an
                                    // unbound one.
                                    let mut cb = [0u8; 32];
                                    if connection
                                        .export_keying_material(
                                            &mut cb,
                                            spine_protocol::identify::WIRE_CHANNEL_BINDING_LABEL,
                                            &[],
                                        )
                                        .is_err()
                                    {
                                        debug!("QUIC channel binding export failed");
                                    } else {
                                        let stream = spine_transport::QuicStream::new(send, recv);
                                        serve_native_with_channel(
                                            stream,
                                            quic_state,
                                            cb.to_vec(),
                                            false,
                                        )
                                        .await;
                                    }
                                }
                                Ok(Err(e)) => debug!("QUIC stream accept failed: {e}"),
                                Err(_) => debug!("QUIC stream accept deadline exceeded"),
                            }
                        }
                        Ok(Err(e)) => debug!("QUIC connection failed: {e}"),
                        Err(_) => debug!("QUIC connection deadline exceeded"),
                    }
                });
            }
        });
    }

    // Explicit TLS policy also applies to the WebSocket listener.
    let tls_acceptor = configured_acceptor(&config.tls)?;
    // Watchdog: periodically reap idle sessions
    let watchdog_state = Arc::clone(&state);
    let watchdog_secs = config.server.session_watchdog_secs;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(watchdog_secs));
        loop {
            interval.tick().await;
            let reaped = watchdog_state.reap_sessions();
            if !reaped.is_empty() {
                #[cfg(feature = "research")]
                {
                    let cluster = watchdog_state.cluster.lock().await;
                    for id in &reaped {
                        cluster.remove_session(id);
                    }
                }
                info!(
                    reaped = reaped.len(),
                    remaining = watchdog_state.sessions.len(),
                    "Expired detached sessions"
                );
                if let Err(error) = watchdog_state.save_sessions().await {
                    error!(%error, "Failed to persist session expiry");
                }
            }
        }
    });

    // Graceful shutdown signal
    let shutdown_state = Arc::clone(&state);
    let shutdown_timeout = std::time::Duration::from_secs(config.server.shutdown_timeout_secs);
    let shutdown_notify = Arc::new(tokio::sync::Notify::new());
    let shutdown_notify_signal = Arc::clone(&shutdown_notify);
    tokio::spawn(async move {
        let signal = async {
            if let Err(error) = tokio::signal::ctrl_c().await {
                warn!(%error,"console shutdown signal is unavailable");
                std::future::pending::<()>().await;
            }
        };
        if std::env::var("SPINE_MANAGED_CHILD").as_deref() == Ok("1") {
            use tokio::io::AsyncReadExt;
            let mut control = tokio::io::stdin();
            // One byte or EOF from the private parent pipe requests draining.
            // Parent termination closes the pipe; no network admin endpoint is exposed.
            tokio::select! {_=signal=>{},_=control.read_u8()=>{}}
        } else {
            signal.await;
        }
        info!("Shutdown signal received — draining connections...");
        shutdown_state
            .shutting_down
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // Sessions that are idle, or finish their current command, send
        // CLOSE(shutting_down). Nothing waits for a slow peer: each close is
        // bounded by the connection layer's one-second write timeout, and the
        // drain below has its own deadline.
        shutdown_state.shutdown.send_replace(true);

        // Save sessions before shutdown
        if let Err(e) = shutdown_state.save_sessions().await {
            error!("Failed to save sessions during shutdown: {}", e);
        } else {
            info!("Sessions persisted successfully");
        }

        // Wait for active connections to drain (up to timeout)
        let deadline = tokio::time::Instant::now() + shutdown_timeout;
        loop {
            let active = shutdown_state.connections.active();
            if active == 0 {
                info!("All connections drained");
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                warn!(
                    "Shutdown timeout — {} connections still active, forcing exit",
                    active
                );
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }

        info!("SPINE server shut down");
        shutdown_notify_signal.notify_one();
    });

    loop {
        tokio::select! {
            // Shutdown gate
            _ = shutdown_notify.notified() => {
                info!("Accept loop terminated by shutdown signal");
                break;
            }

            // Accept TCP connections
            result = listener.accept() => {
                let (socket, addr) = result?;

                let Some(admission) = state.connections.try_acquire(addr.ip()) else {
                    drop(socket);
                    continue;
                };

                // During shutdown the connection is still accepted: the handshake
                // runs and `serve_native` answers it with CLOSE(shutting_down).
                let span = span!(Level::INFO, "connection", remote_addr = %addr, transport = "tcp");
                let _enter = span.enter();
                info!("New TCP connection from {}", addr);

                let conn_state = Arc::clone(&state);
                let tls_acceptor = tls_acceptor.clone();

                tokio::spawn(async move {
                    let _admission = admission;
                    if let Some(acceptor) = tls_acceptor {
                        match tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(socket)).await {
                            Ok(Ok(tls_stream)) => {
                                let Some(cb) = tls_server_channel_binding(&tls_stream) else {
                                    debug!("TLS channel binding export failed");
                                    return;
                                };
                                serve_native_with_channel(tls_stream, conn_state.clone(), cb, false).await;
                            }
                            Ok(Err(e)) => debug!("TLS handshake failed: {}", e),
                            Err(_) => debug!("TLS handshake deadline exceeded"),
                        }
                    } else {
                        serve_native(socket, conn_state.clone(), addr.ip().to_canonical().is_loopback()).await;
                    }
                });
            }

            // Accept WebSocket connections
            result = ws_listener.accept() => {
                let (socket, addr) = result?;

                let Some(admission) = state.connections.try_acquire(addr.ip()) else {
                    drop(socket);
                    continue;
                };
                info!("New WebSocket connection from {}", addr);

                let conn_state = Arc::clone(&state);
                let acceptor = tls_acceptor.clone();
                tokio::spawn(async move {
                    let _admission = admission;
                    if let Some(acceptor) = acceptor {
                        match tokio::time::timeout(std::time::Duration::from_secs(10), acceptor.accept(socket)).await {
                            Ok(Ok(stream)) => {
                                let Some(cb) = tls_server_channel_binding(&stream) else {
                                    debug!("WebSocket TLS channel binding export failed");
                                    return;
                                };
                                handle_websocket_with_channel(stream, conn_state, cb, false).await;
                            }
                            Ok(Err(e)) => debug!("WebSocket TLS handshake failed: {e}"),
                            Err(_) => debug!("WebSocket TLS handshake deadline exceeded"),
                        }
                    } else {
                        handle_websocket(socket, conn_state, addr.ip().to_canonical().is_loopback()).await;
                    }
                });
            }
        }
    }

    // Final session save on clean shutdown
    if let Err(e) = state.save_sessions().await {
        error!("Failed to save sessions on exit: {}", e);
    }
    info!("Server exited cleanly");
    Ok(())
}

/// Export the 32-byte RFC 5705 TLS 1.3 channel binding for a server TLS stream.
/// `None` when the export fails: the caller drops the connection and does not
/// serve it as an unbound one.
fn tls_server_channel_binding(
    stream: &tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
) -> Option<Vec<u8>> {
    let mut cb = [0u8; 32];
    stream
        .get_ref()
        .1
        .export_keying_material(
            &mut cb,
            spine_protocol::identify::WIRE_CHANNEL_BINDING_LABEL,
            None,
        )
        .map(|out| out.to_vec())
        .ok()
}

/// `loopback`: the peer's address is a loopback address.
async fn handle_websocket<S>(stream: S, state: Arc<BrowserState>, loopback: bool)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    handle_websocket_with_channel(stream, state, Vec::new(), loopback).await;
}

async fn handle_websocket_with_channel<S>(
    stream: S,
    state: Arc<BrowserState>,
    channel_binding: Vec<u8>,
    loopback: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    match tokio::time::timeout(
        std::time::Duration::from_secs(10),
        spine_transport::WebSocketServerBridge::accept(stream),
    )
    .await
    {
        Ok(Ok(bridge)) => {
            serve_native_with_channel(
                WebSocketStream::new(bridge),
                state,
                channel_binding,
                loopback,
            )
            .await;
        }
        Ok(Err(e)) => debug!("WebSocket upgrade failed: {e}"),
        Err(_) => debug!("WebSocket upgrade deadline exceeded"),
    }
}

/// Runs the spine-wire v1 handshake on `stream` and, if it succeeds, the
/// session. The handshake deadline is `server.hello_timeout_secs`; a
/// client that does not complete it is sent `CLOSE(timeout)` and dropped, which
/// releases its admission when the caller's task ends.
///
/// `loopback`: the peer's address is a loopback address.
async fn serve_native<S>(stream: S, state: Arc<BrowserState>, loopback: bool)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_native_with_channel(stream, state, Vec::new(), loopback).await;
}

/// Like [`serve_native`], on a transport whose channel-binding value is
/// `channel_binding` (empty when it has none).
async fn serve_native_with_channel<S>(
    stream: S,
    state: Arc<BrowserState>,
    channel_binding: Vec<u8>,
    loopback: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // No channel binding and not loopback: in mode `required` an
    // `AUTH_REQUEST` on this connection is refused unless the operator allows
    // it (`admit_auth_job`).
    let unbound_remote = channel_binding.is_empty() && !loopback;
    let deadline = std::time::Duration::from_secs(state.config.server.hello_timeout_secs);
    // HELLO_ACK reports the node's authority mode: `off`, `audit` or
    // `required`. `audit` checks an `AUTH_REQUEST` and enforces nothing;
    // `required` refuses what the gate refuses. The per-connection `binding`
    // (32 bytes from the operating system's random source) and `time` (the
    // system clock) are drawn by `negotiate`, once for every connection.
    let mut local = native::local_config();
    local.max_frame = state.config.server.max_frame_bytes;
    local.max_inflight = state.config.server.max_inflight;
    local.agent = state.config.server.hello_agent.clone();
    local.authority = state.authority.mode();
    match Connection::server_handshake(stream, &local, deadline).await {
        Ok(mut conn) => {
            if !channel_binding.is_empty() {
                if let Err(e) = conn.set_channel_binding(channel_binding) {
                    debug!("invalid server channel binding: {e}");
                    return;
                }
            }
            // Admission refused after the handshake: the daemon is draining.
            if state
                .shutting_down
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                conn.close(CloseCode::ShuttingDown, "the server is shutting down")
                    .await;
                return;
            }
            handle_session(conn, state, unbound_remote).await
        }
        Err(e) => debug!("native handshake failed: {e}"),
    }
}

/// What a connection's reader and command loop queue for its writer.
enum Outgoing {
    /// A frame to send after the state checks, for example a `RESPONSE`.
    Frame(Frame),
    /// A frame the reader produced for the peer (a `PONG`, an `overloaded`
    /// `RESPONSE`), written without consulting the in-flight table.
    Answer(Frame),
    /// A `CLOSE`; the writer sends it, shuts down, and ends the session.
    Close(CloseCode, String),
}

/// One accepted request, waiting for its turn or running.
struct Job {
    request_id: u64,
    body: Vec<u8>,
    /// The key the connection proved with `IDENTIFY`, if it did. It is read
    /// for the log and for one rule: an `AUTH_REQUEST` on an identified
    /// connection must be signed by that key (`admit_auth_job`). An identity
    /// grants nothing, so an identified connection and an anonymous one get the
    /// same answers to a plain `REQUEST` (`docs/spec/00-wire.md` 6.6; the
    /// acceptance test `an_identified_client_gets_the_answers_an_anonymous_one_gets`).
    identity: Option<[u8; 32]>,
    /// The digest of this connection's handshake
    /// (`spine_protocol::identify::Transcript::digest`): what its receipts carry.
    transcript: [u8; 32],
    /// This connection's `HELLO_ACK.binding`: what a `delete_resource` proof
    /// is bound to.
    binding: [u8; 32],
    /// The `session` an invocation on this connection must carry
    /// (`spine_protocol::identify::session_value`): the handshake transcript
    /// and the transport's channel binding.
    session: [u8; 32],
    /// The connection has no channel binding and its peer is not on a
    /// loopback address (see `transport_admits_authority`).
    unbound_remote: bool,
    /// The request arrived as an `AUTH_REQUEST`: `body` is `{auth, command}`
    /// and not a command.
    auth: bool,
}

/// An identity for the log: the key in hex, or `anonymous`. Never a metric
/// label: keys are free to mint, so they would make the label set unbounded.
fn identity_label(identity: Option<[u8; 32]>) -> String {
    match identity {
        Some(key) => key.iter().map(|byte| format!("{byte:02x}")).collect(),
        None => "anonymous".to_string(),
    }
}

/// Returns when the connection has been declared over (or the signal's owner
/// is gone, which also means over).
async fn flagged(signal: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = signal.wait_for(|over| *over).await.map(|_| ());
}

/// The `RESPONSE` frame for `answer`. An answer that cannot be encoded becomes
/// an `internal` error, so the request id is released and the client is not
/// left waiting.
fn response_frame(request_id: u64, answer: &Answer) -> Frame {
    let encoded = match answer {
        Ok(output) => response_ok_body(output).map_err(|e| e.to_string()),
        Err(error) => native::error_body(error).map_err(|e| e.to_string()),
    };
    let body = match encoded {
        Ok(body) => body,
        Err(message) => {
            warn!("Response could not be encoded: {message}");
            native::error_body(&fail(
                ERR_INTERNAL,
                format!("response could not be encoded: {message}"),
            ))
            .unwrap_or_else(|_| vec![0xa0])
        }
    };
    Frame {
        frame_type: FrameType::Response,
        request_id,
        body,
    }
}

/// The `RESPONSE` frame for `answer`, as it will be sent on a connection whose
/// `max_frame` is given: an answer too large to send is replaced here by the
/// `internal` error the writer would have sent in its place, so that a receipt
/// made from the frame's body is a receipt for the body the client gets.
fn fit_response(request_id: u64, answer: &Answer, max_frame: u32) -> Frame {
    let frame = response_frame(request_id, answer);
    let length = 11 + frame.body.len() as u64;
    let max = max_frame.min(MAX_FRAME);
    if length <= u64::from(max) {
        return frame;
    }
    let error = ConnectionError::Frame(FrameError::LengthTooLarge { length, max });
    warn!("Response could not be sent: {error}");
    response_frame(
        request_id,
        &Err(fail(
            ERR_INTERNAL,
            format!("response could not be sent: {error}"),
        )),
    )
}

/// Why a queued frame did not get written.
enum WriteFailure {
    /// The write deadline passed with the frame partly written.
    Deadline,
    /// The connection layer refused or failed the write.
    Failed(ConnectionError),
}

/// Writes one queued frame under [`native::WRITE_DEADLINE`].
async fn write_once<S>(
    writer: &mut ConnectionWriter<S>,
    frame: Frame,
    checked: bool,
) -> Result<(), WriteFailure>
where
    S: AsyncWrite + Unpin + Send,
{
    let written = tokio::time::timeout(native::WRITE_DEADLINE, async {
        if checked {
            writer.send(frame).await
        } else {
            writer.answer(frame).await
        }
    })
    .await;
    match written {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(WriteFailure::Failed(e)),
        Err(_) => Err(WriteFailure::Deadline),
    }
}

/// Writes a queued frame. Returns false when the connection is over and
/// nothing more should be written. A response that cannot be sent but leaves
/// the connection usable (for example one over the frame limit) is replaced by
/// an `internal` error, so the request id is released.
async fn write_queued<S>(writer: &mut ConnectionWriter<S>, frame: Frame, checked: bool) -> bool
where
    S: AsyncWrite + Unpin + Send,
{
    let request_id = frame.request_id;
    let is_response = frame.frame_type == FrameType::Response;
    match write_once(writer, frame, checked).await {
        Ok(()) => true,
        Err(WriteFailure::Deadline) => {
            // The stream may hold a partial frame: write nothing more.
            warn!("Write deadline exceeded; abandoning the connection");
            writer.abandon();
            false
        }
        Err(WriteFailure::Failed(e)) => {
            if writer.is_dead() {
                debug!("Failed to send frame: {e}");
                return false;
            }
            if matches!(e, ConnectionError::Unusable) {
                // The reader finished the connection (a violation, the peer
                // went away). A `CLOSE` it asked for may still be queued
                // behind this frame, so keep draining.
                debug!("Dropping a frame for a finished connection");
                return true;
            }
            if !is_response || !checked {
                debug!("Failed to send frame: {e}");
                return false;
            }
            warn!("Response could not be sent: {e}");
            let body = match native::error_body(&fail(
                ERR_INTERNAL,
                format!("response could not be sent: {e}"),
            )) {
                Ok(body) => body,
                Err(_) => return false,
            };
            let replacement = Frame {
                frame_type: FrameType::Response,
                request_id,
                body,
            };
            write_once(writer, replacement, true).await.is_ok()
        }
    }
}

/// The single owner of a connection's write half. Writes what the other two
/// loops queue, in order. It ends after a `CLOSE`, a failed or timed-out
/// write, or when every sender is gone and the queue is empty; whichever it
/// is, the connection is then over and the other loops are told so.
async fn write_responses<S>(
    mut writer: ConnectionWriter<S>,
    mut queue: tokio::sync::mpsc::Receiver<Outgoing>,
    over: Arc<tokio::sync::watch::Sender<bool>>,
) where
    S: AsyncWrite + Unpin + Send,
{
    while let Some(item) = queue.recv().await {
        let go_on = match item {
            Outgoing::Frame(frame) => write_queued(&mut writer, frame, true).await,
            Outgoing::Answer(frame) => write_queued(&mut writer, frame, false).await,
            Outgoing::Close(code, message) => {
                writer.close(code, &message).await;
                false
            }
        };
        if !go_on {
            break;
        }
    }
    over.send_replace(true);
}

/// The single owner of a connection's read half: reads frames for as long as
/// the connection lives, whatever the command loop is doing.
///
/// - `PING` and the `overloaded` refusal come back from the reader as
///   [`Incoming::Reply`] and are queued for the writer at once.
/// - A `REQUEST` or `AUTH_REQUEST` the reader accepted (the table has room)
///   goes to the command loop. The queue has room for `max_inflight` jobs, and an id stays in the
///   table until its `RESPONSE` is written, so the queue cannot be full here.
/// - `STREAM_CANCEL` is delivered by the reader for an id in flight and
///   ignored: v1 defines it only for a stream, and no command streams.
/// - `IDENTIFY` (already verified by the connection layer) is logged; the
///   identity is attached to the jobs that follow and grants nothing.
/// - `PONG` answers a `PING` this daemon never sends and is ignored.
/// - A peer `CLOSE`, end of stream, or an i/o error ends the loop; a
///   violation or the idle deadline queues the `CLOSE` the reader wants first.
///
/// When the loop ends it declares the connection over, which stops the command
/// loop (a running command is dropped) and, through the closed queues, the
/// writer.
async fn read_requests<S>(
    mut reader: ConnectionReader<S>,
    queue: tokio::sync::mpsc::Sender<Outgoing>,
    jobs: tokio::sync::mpsc::Sender<Job>,
    over: Arc<tokio::sync::watch::Sender<bool>>,
    mut over_seen: tokio::sync::watch::Receiver<bool>,
    idle: std::time::Duration,
    unbound_remote: bool,
) where
    S: AsyncRead + Unpin + Send,
{
    loop {
        // `recv_timeout` suspends its deadline while a request is in flight.
        // A read dropped part-way through a frame is fine: the connection is
        // over when `over_seen` fires and is not read again.
        let received = tokio::select! {
            _ = flagged(&mut over_seen) => break,
            received = reader.recv_timeout(idle) => received,
        };
        match received {
            Ok(Some(Incoming::Frame(frame))) => match frame.frame_type {
                FrameType::Request | FrameType::AuthRequest => {
                    let job = Job {
                        request_id: frame.request_id,
                        auth: frame.frame_type == FrameType::AuthRequest,
                        body: frame.body,
                        identity: reader.identity(),
                        binding: reader.binding(),
                        session: reader.session_binding(),
                        unbound_remote,
                        transcript: reader.transcript().digest(),
                    };
                    if jobs.send(job).await.is_err() {
                        break;
                    }
                }
                FrameType::StreamCancel => {
                    debug!(
                        "Ignoring STREAM_CANCEL for request {}: nothing streams",
                        frame.request_id
                    );
                }
                FrameType::Identify => {
                    // The connection layer has verified the proof. The key is
                    // recorded with the connection and logged; it grants
                    // nothing.
                    debug!(
                        "Connection identified as {}",
                        identity_label(reader.identity())
                    );
                }
                _ => {}
            },
            Ok(Some(Incoming::Reply(frame))) => {
                if queue.send(Outgoing::Answer(frame)).await.is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(ConnectionError::Closed(close)) => {
                debug!("Client closed the connection: {}", close.code);
                break;
            }
            Err(e) => {
                if matches!(e, ConnectionError::Timeout) {
                    debug!("Connection idle too long");
                } else {
                    error!("Connection error: {}", e);
                }
                if let Some(close) = e.close_to_send() {
                    let code = close.close_code().unwrap_or(CloseCode::ProtocolViolation);
                    let _ = queue.send(Outgoing::Close(code, close.message)).await;
                }
                break;
            }
        }
    }
    over.send_replace(true);
}

/// Runs the commands of one connection, one at a time in arrival order, and
/// queues each answer for the writer. Per-connection state (the session, the
/// rate buckets) lives here, so commands of one connection are never
/// concurrent.
///
/// Ends when the connection is over (a command that is running is dropped at
/// its next await point, and the session is detached as it is when the
/// connection ends normally), when the reader has gone and the queue is empty,
/// or on shutdown. On shutdown a command that is running finishes and is
/// answered, requests still waiting get no answer, and `CLOSE(shutting_down)`
/// goes out after the answers already queued.
async fn run_commands(
    state: Arc<BrowserState>,
    mut jobs: tokio::sync::mpsc::Receiver<Job>,
    queue: tokio::sync::mpsc::Sender<Outgoing>,
    mut over_seen: tokio::sync::watch::Receiver<bool>,
    max_frame: u32,
) {
    let mut session_lease: Option<SessionLease> = None;
    let mut delete_nonces = DeleteNonces::default();
    let tool_rate = RateLease {
        state: state.clone(),
        id: Uuid::new_v4().to_string(),
    };
    // The bucket for session commands is the connection's, so it applies
    // before a session exists and a refused command creates none.
    let command_rate = RateLease {
        state: state.clone(),
        id: Uuid::new_v4().to_string(),
    };
    let mut shutdown = state.shutdown.subscribe();

    loop {
        // Between commands: on shutdown say so and end.
        let draining = *shutdown.borrow();
        if draining {
            let _ = queue
                .send(Outgoing::Close(
                    CloseCode::ShuttingDown,
                    "the server is shutting down".to_string(),
                ))
                .await;
            break;
        }
        let job = tokio::select! {
            _ = flagged(&mut over_seen) => break,
            _ = shutdown.changed() => continue,
            job = jobs.recv() => match job {
                Some(job) => job,
                None => break,
            },
        };
        let request_id = job.request_id;
        let transcript = job.transcript;
        let mut authorized: Option<Box<Authorized>> = None;
        let answer = tokio::select! {
            _ = flagged(&mut over_seen) => break,
            answer = answer_job(&state, &mut session_lease, &mut delete_nonces, &tool_rate, &command_rate, job, &mut authorized) => answer,
        };
        let response = fit_response(request_id, &answer, max_frame);
        // A command the gate authorised and that ran gets its receipt first,
        // while its id is in flight (`docs/spec/00-wire.md` 8.6).
        if let Some(authorized) = authorized {
            if let Some(body) =
                state
                    .authority
                    .issue_receipt(&authorized, &response.body, transcript, unix_now())
            {
                let receipt = Frame {
                    frame_type: FrameType::Receipt,
                    request_id,
                    body,
                };
                if queue.send(Outgoing::Frame(receipt)).await.is_err() {
                    break;
                }
            }
        }
        if queue.send(Outgoing::Frame(response)).await.is_err() {
            break;
        }
    }
}

/// What the node's authority state makes of an `AUTH_REQUEST` job: refuses it
/// in mode `off`, decodes its body, charges the connection's command bucket
/// (before the gate, so a flood costs the node no signature checks), asks the
/// gate on a blocking thread and leaves its authorisation, if it got one, in
/// `authorized`. Returns the command to run, or the answer that replaces it.
/// In mode `audit` a refused verdict is only counted: the command comes back.
async fn admit_auth_job(
    state: &Arc<BrowserState>,
    command_rate: &RateLease,
    job: &Job,
    authorized: &mut Option<Box<Authorized>>,
) -> Result<BrowserCommand, WireError> {
    let refuse = |code: &str, message: &str| fail(code, message.to_string());
    if let Some(Admission::Refuse { code, message }) = state.authority.refuse_if_off() {
        return Err(refuse(code, message));
    }
    if !spine_core::authority_audit::transport_admits_authority(
        state.authority.mode(),
        !job.unbound_remote,
        false,
        state.config.authority.allow_unbound_transport,
    ) {
        return Err(refuse(
            "authority_step_9",
            "this transport gives no channel binding and the peer is not local",
        ));
    }
    let request = match spine_protocol::auth::decode_auth_request(&job.body) {
        Ok(request) => request,
        Err(e) => {
            state.authority.note_malformed();
            return Err(e.to_wire());
        }
    };
    if !state.check_rate_limit(&command_rate.id) {
        state.authority.note_rate_limited();
        return Err(fail(ERR_RATE_LIMIT, "Rate limit exceeded".to_string()));
    }
    let context = AuthContext {
        identity: job.identity,
        session: job.session,
        now: unix_now(),
    };
    let node = state.authority.clone();
    let (request, admission) = tokio::task::spawn_blocking(move || {
        let admission = node.admit_auth(&request, &context);
        (request, admission)
    })
    .await
    .map_err(|e| fail(ERR_INTERNAL, format!("the authority check failed: {e}")))?;
    match admission {
        Admission::Refuse { code, message } => Err(refuse(code, message)),
        Admission::Run(authorization) => {
            *authorized = authorization;
            Ok(request.command)
        }
    }
}

/// The answer to one request: decodes it, applies the connection's rate
/// limits, creates the session on first use and runs the command. For an
/// `AUTH_REQUEST` it first asks the node's authority state
/// ([`admit_auth_job`]); `authorized` is left holding the gate's authorisation
/// only if the command was then run.
async fn answer_job(
    state: &Arc<BrowserState>,
    session_lease: &mut Option<SessionLease>,
    delete_nonces: &mut DeleteNonces,
    tool_rate: &RateLease,
    command_rate: &RateLease,
    job: Job,
    authorized: &mut Option<Box<Authorized>>,
) -> Answer {
    let request_id = job.request_id;
    // An `AUTH_REQUEST` has been charged to the command bucket already.
    let charged = job.auth;
    let command = if job.auth {
        admit_auth_job(state, command_rate, &job, authorized).await?
    } else {
        // Mode `required`: a plain request is refused before its body is read,
        // so it has no effect at all (no session, no rate-limit charge).
        if let Some(Admission::Refuse { code, message }) =
            state.authority.refuse_plain_if_required()
        {
            return Err(fail(code, message.to_string()));
        }
        let command = match native::decode_command(&job.body) {
            Ok(command) => command,
            // C.7: a well-formed frame whose request cannot be served is an
            // error response, not the end of the connection. The code says
            // whether the command is unknown or its fields are wrong.
            Err(e) => return Err(e.to_wire()),
        };
        if let Admission::Refuse { code, message } =
            state.authority.admit_plain(&command, job.identity)
        {
            return Err(fail(code, message.to_string()));
        }
        command
    };
    match command {
        BrowserCommand::CapabilityQuery(query) => {
            let capabilities = spine_core::tools::capabilities()
                .into_iter()
                .filter(|capability| match &query.selector {
                    spine_protocol::CapabilitySelector::All => true,
                    spine_protocol::CapabilitySelector::Exact(uri) => &capability.uri == uri,
                    spine_protocol::CapabilitySelector::Prefix(prefix) => {
                        capability.uri.starts_with(prefix)
                    }
                    spine_protocol::CapabilitySelector::Semantic { .. } => false,
                })
                .collect();
            let agent_id = match &state.mesh_names {
                Some(mesh) => spine_name::SpineUri::did(*mesh.local_key().as_bytes()).to_string(),
                None => "spine-core:local-unattested".into(),
            };
            let advertisement = spine_protocol::CapabilityAdvertisement {
                agent_id,
                capabilities,
            };
            Ok(Output::Capabilities(advertisement))
        }
        BrowserCommand::ToolCall(call) => {
            // Propagate only the sanitized W3C traceparent header (`00-<hex>-<hex>-<hex>`)
            // and tool name into tracing spans; never record tool args or return payloads.
            let traceparent = call.trace.as_ref().map(|t| t.to_traceparent());
            let _tool_span = tracing::info_span!(
                "tool_call",
                request_id = request_id,
                tool = %call.name,
                traceparent = traceparent.as_deref().unwrap_or("")
            )
            .entered();
            let outcome = if state.check_rate_limit(&tool_rate.id) {
                let wasm = Arc::clone(&state.wasm_runtime);
                state
                    .tool_idempotency
                    .invoke(call, |c| spine_core::tools::invoke_with_wasm(c, &wasm))
            } else {
                // Not run: no receipt for it.
                authorized.take();
                ToolOutcome::Err {
                    code: ERR_RATE_LIMIT.into(),
                    message: "tool request rate exceeded".into(),
                    details: None,
                }
            };
            outcome.into_reply().into_result().map(Output::Json)
        }
        command => {
            let req_span = span!(Level::INFO, "request", request_id = request_id);
            debug!(
                "Received request {request_id} from {}",
                identity_label(job.identity)
            );

            // Rate limit first: a refused command creates no session.
            if !charged && !state.check_rate_limit(&command_rate.id) {
                return Err(fail(ERR_RATE_LIMIT, "Rate limit exceeded".to_string()));
            }

            // The deletes need no session of their own, and a delete creates
            // none: `delete_knowledge` on a connection with no session
            // deleted nothing, and `delete_resource` is bound to the connection
            // by its proof.
            let command = match command {
                BrowserCommand::DeleteResource {
                    hash,
                    owner,
                    nonce,
                    proof,
                } => {
                    COMMANDS_TOTAL.inc();
                    return delete_resource(
                        state,
                        job.binding,
                        delete_nonces,
                        hash,
                        owner,
                        nonce,
                        proof,
                    );
                }
                BrowserCommand::DeleteKnowledge { key } => {
                    COMMANDS_TOTAL.inc();
                    let deleted = session_lease
                        .as_ref()
                        .map_or(0, |lease| state.delete_knowledge(&lease.id, &key));
                    return Ok(Output::Json(serde_json::json!({ "deleted": deleted })));
                }
                other => other,
            };

            if session_lease.is_none() {
                *session_lease = state.create_session();
                if let Some(lease) = session_lease.as_ref() {
                    #[cfg(feature = "research")]
                    state
                        .cluster
                        .lock()
                        .await
                        .register_local_session(lease.id.clone());
                    #[cfg(not(feature = "research"))]
                    let _ = lease;
                } else {
                    // No close code means "busy", so the connection stays
                    // open: the client may retry, or hang up. The command did
                    // not run, so there is no receipt.
                    authorized.take();
                    return Err(fail(
                        ERR_SESSION_CAPACITY,
                        "Server busy: maximum sessions reached".into(),
                    ));
                }
            }
            let id = match session_lease.as_ref() {
                Some(lease) => lease.id.clone(),
                None => {
                    authorized.take();
                    return Err(fail(
                        ERR_SESSION_CAPACITY,
                        "Server busy: maximum sessions reached".into(),
                    ));
                }
            };

            handle_command(state, &id, command, request_id)
                .instrument(req_span)
                .await
        }
    }
}

/// Serves one established native connection, with reading, executing and
/// writing as three independent loops:
///
/// - a reader task (`read_requests`) that never waits for a command, so a
///   `PING` is answered, a request over `max_inflight` is refused with
///   `overloaded`, and a closed connection is noticed while a command runs;
/// - the command loop (`run_commands`), run inline, which executes the
///   connection's commands one at a time in arrival order;
/// - a writer task (`write_responses`) that owns the write half.
///
/// The channels between them are bounded: at most `max_inflight` requests are
/// accepted at a time, and the writer's queue holds their answers plus a few
/// control frames, with back-pressure on the reader beyond that. Both spawned
/// tasks live in a `JoinSet` that is drained before this function returns, so
/// no task outlives the connection, and dropping this future aborts them.
async fn handle_session<S>(conn: Connection<S>, state: Arc<BrowserState>, unbound_remote: bool)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let idle = std::time::Duration::from_secs(state.config.server.idle_timeout_secs);
    let (reader, writer) = conn.split();
    let capacity = reader.max_inflight().max(1) as usize;
    let max_frame = reader.max_frame();
    let (queue_tx, queue_rx) = tokio::sync::mpsc::channel::<Outgoing>(capacity + 16);
    let (jobs_tx, jobs_rx) = tokio::sync::mpsc::channel::<Job>(capacity);
    let (over_tx, over_rx) = tokio::sync::watch::channel(false);
    let over: Arc<tokio::sync::watch::Sender<bool>> = Arc::new(over_tx);

    let mut tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    tasks.spawn(write_responses(writer, queue_rx, Arc::clone(&over)));
    tasks.spawn(read_requests(
        reader,
        queue_tx.clone(),
        jobs_tx,
        Arc::clone(&over),
        over.subscribe(),
        idle,
        unbound_remote,
    ));

    run_commands(state, jobs_rx, queue_tx, over_rx, max_frame).await;
    // The command loop ended (shutdown, or the connection is over): the reader
    // stops, which closes the writer's queue after what is queued is written.
    over.send_replace(true);
    while tasks.join_next().await.is_some() {}
}

// The `research` feature adds fields to `BrowserState` (a cluster node and its
// proposal maps) that need a running cluster, so these tests build the state
// of the default build only.
#[cfg(all(test, not(feature = "research")))]
mod tests {
    use super::*;

    /// A state with in-memory storage, no mesh, the default configuration and
    /// authority mode `off`: every field built as `main` builds it, without
    /// the research-only fields and without the optional store closures.
    fn test_state() -> Arc<BrowserState> {
        let config = SpineConfig::default();
        let name_backend: Arc<dyn spine_storage::StorageBackend> =
            Arc::new(spine_storage::InMemoryBackend::new());
        let names = Arc::new(
            spine_name::LocalResolver::persistent(unix_now, name_backend.clone())
                .expect("in-memory name resolver"),
        );
        let authority =
            Arc::new(build_authority(&config, &name_backend).expect("authority mode off"));
        Arc::new(BrowserState {
            resources: spine_core::resources::ResourceStore::new(name_backend),
            sessions: DashMap::new(),
            session_gate: Default::default(),
            snapshot_gate: Mutex::new(()),
            knowledge_base: DashMap::new(),
            knowledge_budget: spine_core::knowledge::KnowledgeBudget::new(
                spine_core::knowledge::MAX_KNOWLEDGE_BYTES,
            ),
            fetcher: outbound::Fetcher::new(config.outbound.clone()).expect("default outbound"),
            rate_limits: DashMap::new(),
            wasm_runtime: Arc::new(WasmRuntime::new().expect("wasm runtime")),
            execute_permits: Arc::new(tokio::sync::Semaphore::new(EXECUTE_CONCURRENCY)),
            connections: spine_core::connections::ConnectionBudget::new(
                config.server.max_connections,
                config.server.max_connections_per_ip,
            ),
            start_time: std::time::Instant::now(),
            shutting_down: std::sync::atomic::AtomicBool::new(false),
            persistence_failing: std::sync::atomic::AtomicBool::new(false),
            shutdown: tokio::sync::watch::channel(false).0,
            config: config.clone(),
            names,
            mesh_names: None,
            namespace_counters: Arc::new(namespace::NamespaceCounters::default()),
            authority,
            admission: None,
            tool_idempotency: spine_core::tools::ToolIdempotencyCache::new(),
        })
    }

    /// The JSON of a success answer; panics on an error or another payload.
    fn ok_json(answer: Answer) -> serde_json::Value {
        match answer {
            Ok(Output::Json(value)) => value,
            Ok(_) => panic!("expected a JSON answer"),
            Err(e) => panic!("expected success, got {}: {}", e.code, e.message),
        }
    }

    /// The wire code of an error answer; panics on a success.
    fn err_code(answer: Answer) -> String {
        match answer {
            Err(e) => e.code,
            Ok(_) => panic!("expected an error answer"),
        }
    }

    const PAGE: &str = "<html><head><title>Hello</title></head><body><p>hi</p></body></html>";

    /// Gives the session a page, as a navigation would.
    fn set_page(state: &Arc<BrowserState>, id: &str, html: &str) {
        state.sessions.get_mut(id).expect("session").current_html = Some(html.to_string());
    }

    fn is_cached(state: &Arc<BrowserState>, id: &str) -> bool {
        state.sessions.get(id).expect("session").cached_ur.is_some()
    }

    /// The two buckets the cluster fills (`cluster_shared` for synced
    /// knowledge, `cluster_consensus` for committed proposals) go through
    /// `append_knowledge` like a session's own knowledge: the entry cap, the
    /// entry size and the daemon-wide byte budget all apply.
    #[test]
    fn the_cluster_buckets_are_bounded_like_a_session() {
        let state = test_state();
        let entry = |value: serde_json::Value| KnowledgeEntry {
            key: "k".to_string(),
            value,
            tags: Vec::new(),
            timestamp_ns: 0,
        };
        for bucket in ["cluster_shared", "cluster_consensus"] {
            for _ in 0..MAX_KNOWLEDGE_ENTRIES_PER_SESSION {
                state
                    .append_knowledge(bucket, entry(serde_json::json!(1)))
                    .expect("under the cap");
            }
            let refused = state
                .append_knowledge(bucket, entry(serde_json::json!(1)))
                .expect_err("over the entry cap");
            assert_eq!(refused.code(), ERR_KNOWLEDGE_CAPACITY, "{bucket}");
            let huge =
                serde_json::json!("x".repeat(spine_core::knowledge::MAX_KNOWLEDGE_ENTRY_BYTES));
            let refused = state
                .append_knowledge(bucket, entry(huge))
                .expect_err("over the entry size");
            assert_ne!(refused.code(), ERR_KNOWLEDGE_CAPACITY, "{bucket}");
        }
        // Both buckets drew on the one budget.
        assert!(state.knowledge_budget.used() > 0);
        assert!(state.knowledge_budget.used() <= spine_core::knowledge::MAX_KNOWLEDGE_BYTES);
    }

    /// Restoring a snapshot keeps both cluster buckets and the knowledge of a
    /// kept session, and drops knowledge of a session that was not kept.
    #[test]
    fn restore_keeps_both_cluster_buckets() {
        let entry = KnowledgeEntry {
            key: "k".to_string(),
            value: serde_json::json!(1),
            tags: Vec::new(),
            timestamp_ns: 0,
        };
        let mut knowledge = std::collections::BTreeMap::new();
        for bucket in ["cluster_shared", "cluster_consensus", "kept", "expired"] {
            knowledge.insert(bucket.to_string(), vec![entry.clone()]);
        }
        retain_restorable_knowledge(&mut knowledge, |id| id == "kept");
        let left: Vec<&str> = knowledge.keys().map(String::as_str).collect();
        assert_eq!(left, ["cluster_consensus", "cluster_shared", "kept"]);
    }

    fn knowledge_entry(key: &str, value: serde_json::Value) -> KnowledgeEntry {
        KnowledgeEntry {
            key: key.to_string(),
            value,
            tags: Vec::new(),
            timestamp_ns: 0,
        }
    }

    /// A snapshot within the caps restores unchanged, with the entries at the
    /// size limit and at the count limit kept.
    #[test]
    fn restore_keeps_a_snapshot_within_the_caps() {
        let at_size = "x".repeat(spine_core::knowledge::MAX_KNOWLEDGE_ENTRY_BYTES - 3);
        let mut full: Vec<KnowledgeEntry> = (0..MAX_KNOWLEDGE_ENTRIES_PER_SESSION)
            .map(|i| knowledge_entry(&format!("k{i}"), serde_json::json!(i)))
            .collect();
        full[0] = knowledge_entry("k", serde_json::json!(at_size));
        assert_eq!(
            spine_core::knowledge::entry_bytes(&full[0].key, &full[0].value, &full[0].tags),
            spine_core::knowledge::MAX_KNOWLEDGE_ENTRY_BYTES
        );
        let mut knowledge = std::collections::BTreeMap::new();
        knowledge.insert("cluster_shared".to_string(), full);
        retain_restorable_knowledge(&mut knowledge, |_| false);
        let held = &knowledge["cluster_shared"];
        assert_eq!(held.len(), MAX_KNOWLEDGE_ENTRIES_PER_SESSION);
        assert_eq!(held[0].key, "k");
        assert_eq!(held[1].key, "k1");
    }

    /// A bucket over the per-bucket cap keeps its first entries in stored
    /// order and drops the rest; another bucket is untouched.
    #[test]
    fn restore_cuts_an_over_cap_bucket_to_the_first_entries() {
        let over = MAX_KNOWLEDGE_ENTRIES_PER_SESSION + 5;
        let entries: Vec<KnowledgeEntry> = (0..over)
            .map(|i| knowledge_entry(&format!("k{i}"), serde_json::json!(i)))
            .collect();
        let mut knowledge = std::collections::BTreeMap::new();
        knowledge.insert("cluster_consensus".to_string(), entries.clone());
        knowledge.insert("kept".to_string(), entries[..3].to_vec());
        retain_restorable_knowledge(&mut knowledge, |id| id == "kept");
        let held = &knowledge["cluster_consensus"];
        assert_eq!(held.len(), MAX_KNOWLEDGE_ENTRIES_PER_SESSION);
        assert!(held.iter().zip(&entries).all(|(a, b)| a.key == b.key));
        assert_eq!(knowledge["kept"].len(), 3);
    }

    /// An entry the live path would refuse as too large is dropped; the
    /// entries around it stay, in order.
    #[test]
    fn restore_drops_an_oversize_entry() {
        let big = "x".repeat(spine_core::knowledge::MAX_KNOWLEDGE_ENTRY_BYTES);
        let mut knowledge = std::collections::BTreeMap::new();
        knowledge.insert(
            "kept".to_string(),
            vec![
                knowledge_entry("a", serde_json::json!(1)),
                knowledge_entry("big", serde_json::json!(big)),
                knowledge_entry("b", serde_json::json!(2)),
            ],
        );
        retain_restorable_knowledge(&mut knowledge, |id| id == "kept");
        let keys: Vec<&str> = knowledge["kept"].iter().map(|e| e.key.as_str()).collect();
        assert_eq!(keys, ["a", "b"]);
    }

    #[tokio::test]
    async fn get_ur_unknown_session_is_not_found() {
        let state = test_state();
        let answer = handle_command(&state, "no-such-session", BrowserCommand::GetUR, 1).await;
        assert_eq!(err_code(answer).as_str(), ERR_SESSION_NOT_FOUND);
    }

    #[tokio::test]
    async fn get_ur_without_a_page_is_no_page() {
        let state = test_state();
        let lease = state.create_session().expect("session");
        let answer = handle_command(&state, &lease.id, BrowserCommand::GetUR, 1).await;
        assert_eq!(err_code(answer).as_str(), ERR_NO_PAGE);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn get_ur_parses_caches_and_returns_the_permit() {
        let state = test_state();
        let lease = state.create_session().expect("session");
        set_page(&state, &lease.id, PAGE);
        assert!(!is_cached(&state, &lease.id));

        let answer = handle_command(&state, &lease.id, BrowserCommand::GetUR, 1).await;
        let json = ok_json(answer);
        assert_eq!(json["parsed_ur"]["title"], "Hello");
        assert!(is_cached(&state, &lease.id));
        assert_eq!(
            state.execute_permits.available_permits(),
            EXECUTE_CONCURRENCY
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn get_ur_answers_from_the_cache_with_no_permit() {
        let state = test_state();
        let lease = state.create_session().expect("session");
        set_page(&state, &lease.id, PAGE);
        ok_json(handle_command(&state, &lease.id, BrowserCommand::GetUR, 1).await);
        assert!(is_cached(&state, &lease.id));

        let _held = state
            .execute_permits
            .clone()
            .acquire_many_owned(EXECUTE_CONCURRENCY as u32)
            .await
            .expect("permits");
        // A cache miss would wait EXECUTE_PERMIT_WAIT and then refuse, so a
        // quicker success shows the cache answered.
        let answer = tokio::time::timeout(
            EXECUTE_PERMIT_WAIT / 2,
            handle_command(&state, &lease.id, BrowserCommand::GetUR, 2),
        )
        .await
        .expect("answered from the cache at once");
        assert_eq!(ok_json(answer)["parsed_ur"]["title"], "Hello");
    }

    // Waits the real EXECUTE_PERMIT_WAIT (2 s): tokio's `test-util` feature is
    // not enabled, so time cannot be paused.
    #[tokio::test(flavor = "multi_thread")]
    async fn get_ur_with_no_permit_free_is_overloaded() {
        let state = test_state();
        let lease = state.create_session().expect("session");
        set_page(&state, &lease.id, PAGE);

        let _held = state
            .execute_permits
            .clone()
            .acquire_many_owned(EXECUTE_CONCURRENCY as u32)
            .await
            .expect("permits");
        let answer = handle_command(&state, &lease.id, BrowserCommand::GetUR, 1).await;
        assert_eq!(err_code(answer).as_str(), ERR_OVERLOADED);
        assert!(!is_cached(&state, &lease.id));
    }

    #[tokio::test]
    async fn get_raw_html_returns_the_page_that_was_set() {
        let state = test_state();
        let lease = state.create_session().expect("session");
        set_page(&state, &lease.id, PAGE);
        let answer = handle_command(&state, &lease.id, BrowserCommand::GetRawHTML, 1).await;
        assert_eq!(ok_json(answer)["html"], PAGE);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn execute_binary_over_the_instruction_cap_is_refused_before_a_permit() {
        let state = test_state();
        let lease = state.create_session().expect("session");
        let bin = spine_protocol::SpineBinary {
            instructions: vec![spine_protocol::Instruction::Pop; spine_wasm::MAX_INSTRUCTIONS + 1],
            data: Vec::new(),
            render_start: 0,
            exported_functions: Default::default(),
            capabilities: Vec::new(),
        };
        // With every permit held, a run that reached the permit wait would
        // answer `overloaded` after EXECUTE_PERMIT_WAIT instead.
        let _held = state
            .execute_permits
            .clone()
            .acquire_many_owned(EXECUTE_CONCURRENCY as u32)
            .await
            .expect("permits");
        let answer = tokio::time::timeout(
            EXECUTE_PERMIT_WAIT / 2,
            handle_command(&state, &lease.id, BrowserCommand::ExecuteBinary(bin), 1),
        )
        .await
        .expect("refused at once");
        assert_eq!(err_code(answer).as_str(), ERR_EXECUTION_FAILED);
    }
}
