//! Mesh-backed name resolution — the piece that makes the namespace *federated*
//! rather than a per-process directory.
//!
//! The mesh already gossiped peers, routed multi-hop, and deduplicated by
//! message id. What it could not do was find something it did not already know
//! the address of. [`spine_name`] supplies the keyspace; this module drives a
//! Kademlia iterative lookup across it using the mesh as transport.
//!
//! ## How a lookup terminates
//!
//! [`Lookup`] is a state machine, not a loop that owns a socket. The caller
//! pumps it: it hands out the next wave of nodes to query, absorbs whatever
//! comes back, and reports when it has converged. Structuring it this way keeps
//! the convergence argument testable without a network, and lets the same logic
//! run over TCP, WebSocket, QUIC, or an in-process harness unchanged.
//!
//! Termination is guaranteed by two independent bounds: a node is queried at
//! most once (`queried` is monotonic), and the round counter is capped. The
//! usual Kademlia argument — each round strictly halves the distance — gives
//! O(log n) rounds in the common case; the cap covers the adversarial one, where
//! a malicious peer returns nodes that never get closer.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use spine_name::{
    log_inception_key, log_within_bounds, LogBook, LogChange, LogOffer, NameError, NameKey,
    NameRecord, NodeInfo, RoutingTable, SpineUri, SuccessionLog,
};

use crate::logbook_store::{LogBookStore, LogStoreError};
use crate::replica_store::ReplicaStore;
use crate::AgentId;

/// How many peers a lookup queries per round. Kademlia's α: enough parallelism
/// to hide one slow peer, small enough not to flood the mesh.
pub const ALPHA: usize = 3;

/// How many closest nodes a lookup tracks, and how many a node returns.
pub const K: usize = 20;

/// Hard cap on lookup rounds. Only reached when peers misbehave; the honest
/// case converges in O(log n).
pub const MAX_ROUNDS: usize = 16;

/// Most keyspace-to-mesh identity mappings a [`NameService`] remembers. Like the
/// transport's contact registries, the budget is fixed so that peers learned
/// from the network cannot grow it without limit. When it is full, learning a
/// new peer evicts the one whose mapping was least recently established or
/// refreshed by this node (and drops it from the routing table too). A peer this
/// node has not verified (see [`NameService::is_verified`]) never evicts a
/// verified one: at the limit it replaces only the least recently touched
/// unverified peer, or is not remembered at all.
pub const MAX_PEERS: usize = 1024;

/// How many of the nearest routing entries are examined when a peer list is
/// built for another node (a resolve answer, a hello ack), before the ones this
/// node has not verified are left out and at most [`K`] are kept. Wider than `K`
/// so that unverified entries sitting nearest the target do not crowd out the
/// verified ones just behind them; fixed so that the scan stays cheap however
/// many entries a peer managed to plant.
pub const PEER_LIST_SCAN: usize = 4 * K;

/// Distinct peers that must have answered a name lookup before it may settle on
/// the best record seen. One peer holding an old, validly signed record must not
/// be able to win the race and roll a name back, so the first answer is never
/// final. The effective target is `min(QUORUM, peers that can still answer)`, so
/// a small mesh settles as soon as everyone reachable has been heard.
pub const QUORUM: usize = 3;

/// Most succession logs a lookup response carries or a receiver keeps from one:
/// the record's (or the queried name's) plus one per provider, at most
/// `K + 1`. A response with more has the rest dropped and counted. Each log is
/// itself bounded by `spine_name::MAX_SUCCESSION_ENTRIES`, checked before the
/// log is verified.
pub const MAX_RESPONSE_LOGS: usize = K + 1;

/// Most names this node is waiting to fetch a succession log for at once (spec
/// 02, 10.11). A name that does not fit is not fetched for until a place frees
/// (see [`WANTED_LOG_HORIZON_SECS`]); it costs nothing but that.
pub const MAX_WANTED_LOGS: usize = 64;

/// Least time between two log fetches for the same name, in seconds of the
/// service's clock. A second `NeedLog` announcement for the name inside the
/// window sends nothing.
pub const LOG_FETCH_INTERVAL_SECS: u64 = 60;

/// How long a sent log fetch may stay unanswered, in seconds, before its
/// lookup state is dropped. The mesh resolver's own lookup timeout does not
/// apply to a fetch (nothing waits on it), so this is what frees the state of a
/// peer that never answers.
pub const LOG_FETCH_TIMEOUT_SECS: u64 = 30;

/// How long a name stays in the wanted table, in seconds, after the first
/// `NeedLog` that put it there. Past it the entry is dropped, so a name whose
/// log never arrives does not hold a place for ever.
pub const WANTED_LOG_HORIZON_SECS: u64 = 300;

/// Most log fetches sent to one peer in one [`LOG_FETCH_PEER_WINDOW_SECS`]. The
/// per-name interval limits repeats of one name; this limits a peer that
/// announces many different names it has no logs for.
pub const MAX_LOG_FETCHES_PER_PEER: usize = 8;

/// The window, in seconds, [`MAX_LOG_FETCHES_PER_PEER`] is counted over.
pub const LOG_FETCH_PEER_WINDOW_SECS: u64 = 60;

/// Most endpoints kept per referred or announced node; the rest are dropped.
pub const MAX_NODE_ENDPOINTS: usize = 8;

/// Longest endpoint string kept, in bytes; a longer one is dropped.
pub const MAX_ENDPOINT_BYTES: usize = 256;

/// Bound an endpoint list received from a peer: over-long entries are dropped
/// and at most [`MAX_NODE_ENDPOINTS`] survive. Excess is discarded rather than
/// failing the message that carried it.
pub fn bound_endpoints(endpoints: &[String]) -> Vec<String> {
    endpoints
        .iter()
        .filter(|e| e.len() <= MAX_ENDPOINT_BYTES)
        .take(MAX_NODE_ENDPOINTS)
        .cloned()
        .collect()
}

/// Bound a referral list received from a peer: at most [`K`] nodes, each with
/// its endpoints bounded by [`bound_endpoints`].
pub fn bound_referrals(closer: &[KeyspacePeer]) -> Vec<KeyspacePeer> {
    closer
        .iter()
        .take(K)
        .map(|p| {
            KeyspacePeer::new(
                NodeInfo::new(
                    p.info.id,
                    bound_endpoints(&p.info.endpoints),
                    p.info.last_seen,
                ),
                p.agent_id,
            )
        })
        .collect()
}

/// A signed record as it travels the mesh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnnouncedRecord {
    pub record: NameRecord,
    /// The record name's succession log (spec 02, section 10), when it has a
    /// non-empty one. Absent for every name without a log: the field is then
    /// not serialised at all, so the encoding, and the envelope signature over
    /// it, are exactly what they were before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log: Option<SuccessionLog>,
}

impl AnnouncedRecord {
    pub fn new(record: NameRecord) -> Self {
        Self { record, log: None }
    }

    /// A record announced with its name's succession log. An empty log is not
    /// carried.
    pub fn with_log(record: NameRecord, log: Option<SuccessionLog>) -> Self {
        Self {
            record,
            log: log.filter(|l| !l.entries.is_empty()),
        }
    }
}

/// What a resolution request is asking for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolveQuery {
    /// Resolve one name to its record.
    Name(SpineUri),
    /// Find providers of a capability term.
    Capability(String),
    /// Find the nodes closest to a keyspace point, with no record to fetch.
    ///
    /// Kademlia's FIND_NODE, and storing a record is what needs it: to put a
    /// record at the K closest nodes you first have to know which nodes those
    /// are, and a name lookup cannot tell you. A name lookup settles once a
    /// quorum has answered with a record — usually long before the walk has
    /// converged on the neighbourhood the record belongs in.
    Node(NameKey),
}

/// Most capability keys a record is placed at, besides its own name key.
///
/// A record may advertise arbitrarily many terms, and each key costs a
/// keyspace walk plus up to [`K`] sends on the publisher and a stored copy on
/// the receivers. The first `MAX_CAPABILITY_KEYS` terms in sorted order are
/// placed, so the choice is deterministic and a receiver computes the same set
/// the publisher did. Terms beyond the cap are discoverable only through the
/// nodes that happen to hold the record.
pub const MAX_CAPABILITY_KEYS: usize = 8;

/// The keyspace point a capability term routes to (case-insensitive).
pub fn capability_key(term: &str) -> NameKey {
    NameKey::of(format!("cap:{}", term.to_ascii_lowercase()).as_bytes())
}

/// The capability keys a record is placed at: one per advertised term, sorted
/// and deduplicated, capped at [`MAX_CAPABILITY_KEYS`].
pub fn capability_placement_keys(record: &NameRecord) -> Vec<NameKey> {
    let mut terms: Vec<String> = record
        .capabilities
        .iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    terms.sort();
    terms.dedup();
    terms
        .into_iter()
        .take(MAX_CAPABILITY_KEYS)
        .map(|t| capability_key(&t))
        .collect()
}

impl ResolveQuery {
    /// The keyspace point this query routes toward.
    ///
    /// Capability queries hash the term itself, so providers of `web.search`
    /// cluster near one point and a lookup converges on them the same way it
    /// converges on a name. This is what makes "who can do X" a routed question
    /// instead of a broadcast.
    pub fn target_key(&self) -> NameKey {
        match self {
            ResolveQuery::Name(uri) => uri.key(),
            ResolveQuery::Capability(term) => capability_key(term),
            ResolveQuery::Node(key) => *key,
        }
    }
}

/// A request for resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveRequest {
    /// Correlates the response. The mesh is fire-and-forget, so a reply has to
    /// carry the id that identifies which question it answers.
    pub request_id: u64,
    pub query: ResolveQuery,
}

/// A keyspace neighbour together with the mesh identity needed to address it.
///
/// The two routing spaces have to travel together. A bare [`NodeInfo`] says
/// *where a node sits in the keyspace* and what addresses it claims, but an
/// envelope is addressed to an [`AgentId`] — so a peer learned purely as a
/// `NodeInfo` is a peer nothing can send to. Referrals that omit the agent id
/// therefore look like progress and produce none: the lookup adds the node to
/// its shortlist, fails to dispatch to it, and marks it unreachable.
///
/// Pairing them at the point of referral is what lets a lookup walk to nodes it
/// was never manually introduced to, which is the whole point of a DHT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyspacePeer {
    pub info: NodeInfo,
    pub agent_id: AgentId,
}

impl KeyspacePeer {
    pub fn new(info: NodeInfo, agent_id: AgentId) -> Self {
        Self { info, agent_id }
    }

    /// Keyspace position — shorthand for `self.info.id`.
    pub fn key(&self) -> NameKey {
        self.info.id
    }
}

/// An answer to a [`ResolveRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveResponse {
    pub request_id: u64,
    /// The exact record, if this node holds it.
    pub record: Option<NameRecord>,
    /// Providers, for a capability query.
    #[serde(default)]
    pub providers: Vec<NameRecord>,
    /// Nodes closer to the target than this one — how a lookup makes progress
    /// when the answer is elsewhere. Carries mesh identities as well as keyspace
    /// positions, so the asker can actually dial what it is referred to.
    #[serde(default)]
    pub closer: Vec<KeyspacePeer>,
    /// Succession logs of the names in this answer: the queried name's, and one
    /// per provider that has one (at most [`MAX_RESPONSE_LOGS`]). Each log names
    /// its inception key in its first entry. Empty, and not serialised, when no
    /// name involved has a log. A name's log may be sent without its record
    /// (a retired name has none), which is how an asker learns of a retirement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<SuccessionLog>,
}

impl ResolveResponse {
    pub fn empty(request_id: u64) -> Self {
        Self {
            request_id,
            record: None,
            providers: Vec::new(),
            closer: Vec::new(),
            logs: Vec::new(),
        }
    }

    /// Whether this response answers the question outright.
    pub fn is_answer(&self) -> bool {
        self.record.is_some() || !self.providers.is_empty()
    }
}

/// A node introducing itself to a peer it reached by address alone.
///
/// Bootstrap's chicken-and-egg problem is that every other message is addressed
/// to an [`AgentId`], but a seed node is known only as `host:port`. So the hello
/// carries the sender's Ed25519 key explicitly rather than relying on the
/// recipient already holding it: the envelope signature verifies *against the
/// carried key*, which proves the sender holds the corresponding private key and
/// binds that key to the envelope's `from` agent id.
///
/// That is not a claim taken on trust. The key is simultaneously the sender's
/// keyspace position, so it cannot lie about where in the DHT it sits without
/// producing a signature it cannot make — the same self-certification a `did:`
/// name has, applied to node identity. What it *can* lie about is which
/// endpoints it claims, which costs a failed dial and nothing more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameHello {
    /// The sender's Ed25519 public key, and so its keyspace position.
    #[serde(with = "crate::cbor_bytes32")]
    pub public_key: [u8; 32],
    /// Addresses at which the sender can be reached.
    #[serde(default)]
    pub endpoints: Vec<String>,
}

/// The answer to a [`NameHello`]: who answered, and who else to talk to.
///
/// Returning neighbours here rather than making the newcomer run a separate
/// query is what turns one reachable seed into a populated routing table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameHelloAck {
    /// The responder's Ed25519 public key, verified the same way as [`NameHello`].
    #[serde(with = "crate::cbor_bytes32")]
    pub public_key: [u8; 32],
    /// Addresses at which the responder can be reached.
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Peers the responder knows, to seed the newcomer's routing table.
    #[serde(default)]
    pub closer: Vec<KeyspacePeer>,
}

/// The outcome of a completed lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupOutcome {
    /// The name resolved.
    Found(Box<NameRecord>),
    /// A capability query found providers.
    Providers(Vec<NameRecord>),
    /// A node query converged on these peers, nearest-first.
    Closest(Vec<NodeInfo>),
    /// The keyspace was exhausted without an answer.
    NotFound,
}

/// An in-flight iterative lookup.
///
/// Pump it: [`Lookup::next_wave`] yields nodes to query, [`Lookup::on_response`]
/// absorbs what they say, [`Lookup::outcome`] reports when it is done.
#[derive(Debug)]
pub struct Lookup {
    query: ResolveQuery,
    target: NameKey,
    /// Candidate nodes, nearest-first, capped at K.
    shortlist: Vec<NodeInfo>,
    /// Nodes already sent a request — the monotonic set that bounds the walk.
    queried: HashSet<NameKey>,
    /// Best answer seen so far.
    record: Option<NameRecord>,
    providers: Vec<NameRecord>,
    rounds: usize,
    /// Requests sent but not yet answered or timed out.
    ///
    /// Without this a lookup would declare itself exhausted the moment its
    /// shortlist ran dry, discarding answers from peers still in flight — which
    /// silently truncates a capability query to whatever its fastest peer knew.
    in_flight: usize,
    /// Peers that actually answered. Zero at the end of a walk means nothing was
    /// learned, which is not the same as the keyspace confirming absence.
    answered: usize,
    /// Set once no unqueried candidate remains, nothing is in flight, or the
    /// round cap is hit.
    exhausted: bool,
    /// The caller's clock, for rejecting records already expired at lookup time.
    /// Zero (the default) means no clock was supplied, so nothing is stale.
    now: u64,
    /// Queried peers that have neither answered nor timed out. Lets an
    /// identity-checked response count once, and only if it was asked.
    awaiting: HashSet<NameKey>,
    /// Records dropped because their head claim is beyond the log held and no
    /// log came with them (`NeedLog`).
    need_log: u64,
    /// Records dropped because key succession refused them: a superseded key, a
    /// retired or compromised name, or a stale or conflicting claim.
    succession_refused: u64,
    /// Whether peers a response refers to are added to the walk. A log fetch
    /// (see [`NameService::want_log`]) asks one peer and nobody else, so it
    /// ignores referrals.
    follow_referrals: bool,
}

impl Lookup {
    /// Start a lookup seeded with the closest nodes already known locally.
    pub fn new(query: ResolveQuery, seeds: Vec<NodeInfo>) -> Self {
        let target = query.target_key();
        let mut lookup = Self {
            query,
            target,
            shortlist: Vec::new(),
            queried: HashSet::new(),
            record: None,
            providers: Vec::new(),
            rounds: 0,
            in_flight: 0,
            answered: 0,
            exhausted: false,
            now: 0,
            awaiting: HashSet::new(),
            need_log: 0,
            succession_refused: 0,
            follow_referrals: true,
        };
        lookup.absorb_nodes(seeds);
        lookup
    }

    /// A lookup that asks `peer` and no one else: the response's referrals are
    /// never added to the walk, so it sends exactly one request.
    fn for_single_peer(query: ResolveQuery, peer: NodeInfo) -> Self {
        let mut lookup = Self::new(query, vec![peer]);
        lookup.follow_referrals = false;
        lookup
    }

    /// Supply the caller's clock. A record expired at `now` is never accepted as
    /// an answer (it still counts as its peer having answered); `blob:` names
    /// are immutable and never expire.
    pub fn set_clock(&mut self, now: u64) {
        self.now = now;
    }

    /// Whether a record is stale at the lookup's clock.
    fn is_stale(&self, record: &NameRecord) -> bool {
        !record.name.is_immutable() && record.is_expired(self.now)
    }

    /// Size, lifetime and (when a clock was supplied) post-dating checks on a
    /// record a peer returned. Without a clock the bound on `published_at`
    /// cannot be applied, the same way nothing counts as stale.
    fn admissible(&self, record: &NameRecord) -> bool {
        record.validate_size().is_ok()
            && record.validate_lifetime().is_ok()
            && (self.now == 0 || record.validate_not_postdated(self.now).is_ok())
    }

    /// Candidates not yet queried.
    fn unqueried(&self) -> usize {
        self.shortlist
            .iter()
            .filter(|n| !self.queried.contains(&n.id))
            .count()
    }

    /// A name lookup's settling rule: some record has been accepted, and at
    /// least `min(QUORUM, answered + in flight + unqueried)` peers have answered.
    /// Peers still in flight or not yet asked count as able to answer, so the
    /// walk keeps going while the quorum is attainable and stops as soon as it
    /// is met or no one else can be heard.
    fn name_settled(&self) -> bool {
        if self.record.is_none() {
            return false;
        }
        let reachable = self.answered + self.in_flight + self.unqueried();
        self.answered >= QUORUM.min(reachable)
    }

    /// The keyspace point being sought.
    pub fn target(&self) -> &NameKey {
        &self.target
    }

    /// The query being resolved.
    pub fn query(&self) -> &ResolveQuery {
        &self.query
    }

    /// Nodes queried so far.
    pub fn queried_count(&self) -> usize {
        self.queried.len()
    }

    /// Rounds issued so far.
    pub fn rounds(&self) -> usize {
        self.rounds
    }

    /// The next up-to-α nodes to query, nearest-first.
    ///
    /// Returns empty when the lookup is finished — either it has an answer, it
    /// has run out of unqueried candidates, or it has hit [`MAX_ROUNDS`].
    pub fn next_wave(&mut self) -> Vec<NodeInfo> {
        if self.is_done() {
            return Vec::new();
        }
        if self.rounds >= MAX_ROUNDS {
            self.exhausted = true;
            return Vec::new();
        }

        let wave: Vec<NodeInfo> = self
            .shortlist
            .iter()
            .filter(|n| !self.queried.contains(&n.id))
            .take(ALPHA)
            .cloned()
            .collect();

        if wave.is_empty() {
            // Only truly out of options once nothing is still outstanding.
            if self.in_flight == 0 {
                self.exhausted = true;
            }
            return Vec::new();
        }

        for node in &wave {
            self.queried.insert(node.id);
            self.awaiting.insert(node.id);
        }
        self.in_flight += wave.len();
        self.rounds += 1;
        wave
    }

    /// Absorb a peer's response.
    ///
    /// Counts one answer without knowing who sent it, so it trusts the caller to
    /// deliver each peer's response once. Anything reading responses off the
    /// wire should use [`Lookup::on_response_from`].
    pub fn on_response(&mut self, response: &ResolveResponse) {
        self.on_response_with(response, &LogBook::new());
    }

    /// [`Lookup::on_response`], judging records against the succession logs in
    /// `book` (the holder's). With an empty book that is `NameRecord::verify`.
    pub fn on_response_with(&mut self, response: &ResolveResponse, book: &LogBook) {
        self.in_flight = self.in_flight.saturating_sub(1);
        self.answered += 1;
        self.absorb(response, book);
    }

    /// Absorb a response from a known sender. `from` are the keyspace positions
    /// the sender may occupy; the response counts only if one of them was asked
    /// and has not yet answered, and then counts exactly once. Returns whether
    /// it was accepted. This is what makes "distinct peers answered" true: a
    /// peer cannot meet the quorum by answering repeatedly, and an unsolicited
    /// response cannot count at all.
    pub fn on_response_from(&mut self, from: &[NameKey], response: &ResolveResponse) -> bool {
        self.on_response_from_with(from, response, &LogBook::new())
    }

    /// [`Lookup::on_response_from`], judging records against the succession
    /// logs in `book`.
    pub fn on_response_from_with(
        &mut self,
        from: &[NameKey],
        response: &ResolveResponse,
        book: &LogBook,
    ) -> bool {
        let Some(key) = from.iter().find(|k| self.awaiting.contains(*k)).copied() else {
            return false;
        };
        self.awaiting.remove(&key);
        self.in_flight = self.in_flight.saturating_sub(1);
        self.answered += 1;
        self.absorb(response, book);
        true
    }

    /// Whether a response from one of `from` would be counted: one was asked and
    /// has not answered. Lets the service do work for a response only if it will
    /// be used.
    fn would_accept(&self, from: &[NameKey]) -> bool {
        from.iter().any(|k| self.awaiting.contains(k))
    }

    /// Records dropped so far for want of a log (`NeedLog`) and because key
    /// succession refused them, in that order.
    pub fn succession_refusals(&self) -> (u64, u64) {
        (self.need_log, self.succession_refused)
    }

    /// The admission check of one record from a peer: the holder's
    /// [`LogBook::authorise`], counting the succession outcomes.
    fn admits(&mut self, record: &NameRecord, book: &LogBook) -> bool {
        match book.authorise(record) {
            Ok(()) => true,
            Err(NameError::NeedSuccessionLog { .. }) => {
                self.need_log += 1;
                false
            }
            Err(
                NameError::SupersededKey(_)
                | NameError::Retired(_)
                | NameError::Equivocated(_)
                | NameError::SuccessionRefused { .. },
            ) => {
                self.succession_refused += 1;
                false
            }
            Err(_) => false,
        }
    }

    fn absorb(&mut self, response: &ResolveResponse, book: &LogBook) {
        // What an earlier response gave was judged against the logs held then.
        // A log learned since (this response's own logs are taken before this
        // is called) may have superseded the key that signed it, or retired the
        // name: judge it again, so a superseded-key record from one peer cannot
        // outlive the rotation another peer reports. Nothing to do, and no
        // signature work, while no log is held at all.
        if !book.is_empty() {
            if self
                .record
                .as_ref()
                .is_some_and(|held| book.authorise(held).is_err())
            {
                self.record = None;
                self.succession_refused += 1;
            }
            let before = self.providers.len();
            self.providers.retain(|p| book.authorise(p).is_ok());
            self.succession_refused += (before - self.providers.len()) as u64;
        }

        // A record only counts if it verifies, actually answers *this* query and
        // is not already expired. A peer that returns someone else's record, a
        // forgery or a lapsed one must not be able to redirect the lookup; the
        // peer still counts as having answered.
        if let Some(record) = &response.record {
            if self.admissible(record)
                && !self.is_stale(record)
                && self.admits(record, book)
                && self.matches_query(record)
            {
                let better = match &self.record {
                    Some(existing) => record.supersedes(existing),
                    None => true,
                };
                if better {
                    self.record = Some(record.clone());
                }
            }
        }

        // A response never needs more than K providers, so a longer list is
        // padding, and each entry costs a signature check.
        for provider in response.providers.iter().take(K) {
            if self.admissible(provider)
                && !self.is_stale(provider)
                && self.admits(provider, book)
                && self.wants_capability(provider)
                && !self.providers.iter().any(|p| p.name == provider.name)
            {
                self.providers.push(provider.clone());
            }
        }

        if self.follow_referrals {
            self.absorb_nodes(
                bound_referrals(&response.closer)
                    .into_iter()
                    .map(|p| p.info)
                    .collect(),
            );
        }
    }

    /// Mark a node as unreachable so the lookup stops waiting on it.
    pub fn on_timeout(&mut self, node: &NameKey) {
        if self.awaiting.remove(node) {
            self.in_flight = self.in_flight.saturating_sub(1);
        }
        self.queried.insert(*node);
        self.shortlist.retain(|n| &n.id != node);
    }

    /// Peers that have answered this lookup, with or without the record.
    pub fn answered(&self) -> usize {
        self.answered
    }

    /// Requests sent but not yet answered.
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Whether the lookup has finished.
    pub fn is_done(&self) -> bool {
        if self.exhausted {
            return true;
        }
        match &self.query {
            // A name resolves to exactly one record, but the first answer is
            // not trusted to be the newest: settle on the best record seen once
            // the quorum has answered (see `name_settled`).
            ResolveQuery::Name(_) => self.name_settled(),
            // A capability query wants breadth, so it keeps going until the
            // keyspace is exhausted or it has collected K providers.
            ResolveQuery::Capability(_) => self.providers.len() >= K,
            // A node query has no early answer to stop on. Its result *is* the
            // converged shortlist, so it runs until the keyspace is exhausted.
            ResolveQuery::Node(_) => false,
        }
    }

    /// The result, if the lookup has finished.
    pub fn outcome(&self) -> Option<LookupOutcome> {
        if !self.is_done() {
            return None;
        }
        if matches!(self.query, ResolveQuery::Node(_)) {
            return Some(LookupOutcome::Closest(self.shortlist.clone()));
        }
        if let Some(record) = &self.record {
            return Some(LookupOutcome::Found(Box::new(record.clone())));
        }
        if !self.providers.is_empty() {
            return Some(LookupOutcome::Providers(self.providers.clone()));
        }
        Some(LookupOutcome::NotFound)
    }

    fn matches_query(&self, record: &NameRecord) -> bool {
        match &self.query {
            ResolveQuery::Name(uri) => record.name.key() == uri.key(),
            ResolveQuery::Capability(term) => record.has_capability(term),
            // A node query asks about the keyspace, not about names. Refusing
            // every record keeps a peer from ending the walk early by answering
            // a question that was not asked.
            ResolveQuery::Node(_) => false,
        }
    }

    fn wants_capability(&self, record: &NameRecord) -> bool {
        match &self.query {
            ResolveQuery::Capability(term) => record.has_capability(term),
            ResolveQuery::Name(_) | ResolveQuery::Node(_) => false,
        }
    }

    /// Merge candidates into the shortlist, keeping it sorted and capped.
    fn absorb_nodes(&mut self, nodes: Vec<NodeInfo>) {
        for node in nodes {
            if self.shortlist.iter().any(|n| n.id == node.id) {
                continue;
            }
            self.shortlist.push(node);
        }
        let target = self.target;
        self.shortlist.sort_by_key(|n| n.id.distance(&target));
        self.shortlist.truncate(K);
    }
}

/// A remembered mesh identity, stamped with this node's own logical clock.
#[derive(Debug, Clone, Copy)]
struct PeerSlot {
    agent: AgentId,
    /// Value of `NameService::peer_clock` when last established or refreshed.
    /// Local and strictly increasing, so eviction order is deterministic and
    /// cannot be influenced by anything a peer says.
    touched: u64,
    /// Whether this node has itself been shown, by a message verified against
    /// the key, that the peer holds the key it is filed under (a signed hello
    /// or ack, a signed response to a question it was asked, or a registration
    /// by the operator). A peer learned only from a referral is `false`: it may
    /// be dialled, which is how it becomes `true`, but it is never offered to
    /// anyone else. See [`NameService::is_verified`].
    verified: bool,
}

/// What a [`NameService`] has done with succession logs and the records they
/// refused. Counters only grow; the mesh resolver reports them as metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SuccessionStats {
    /// Logs adopted: a name's first, or a strict extension of the one held.
    pub logs_adopted: u64,
    /// Logs dropped before verification for being over the bounds: more than
    /// `MAX_SUCCESSION_ENTRIES` entries, a signature that is not 64 bytes, or
    /// more logs in one response than [`MAX_RESPONSE_LOGS`].
    pub logs_oversize: u64,
    /// Logs refused: they do not verify, are for a name the message was not
    /// about, or did not fit a full table.
    pub logs_rejected: u64,
    /// Equivocation proofs recorded: names that now fail closed.
    pub equivocations_found: u64,
    /// Records refused for a head claim beyond the log held, with no log
    /// carried.
    pub records_need_log: u64,
    /// Records refused by key succession: a superseded key, a retired or
    /// compromised name, or a stale or conflicting claim.
    pub records_refused: u64,
    /// Log fetches sent: one request to the announcer of a record refused for
    /// want of its log (see [`NameService::want_log`]).
    pub log_fetches_sent: u64,
    /// Log fetches not sent because a bound held: the name was fetched for
    /// less than [`LOG_FETCH_INTERVAL_SECS`] ago, the wanted table was full, or
    /// the announcer had had [`MAX_LOG_FETCHES_PER_PEER`] fetches in the window.
    pub log_fetches_suppressed: u64,
    /// Logs adopted from the response to a log fetch (a subset of
    /// `logs_adopted`).
    pub logs_fetched: u64,
    /// Offers refused because the durable log book (see
    /// [`NameService::restore_log_book`]) could not be written: the log or proof
    /// was not adopted and memory is unchanged. Not counted in `logs_rejected`.
    /// Also counts the deletes of bad rows at load that failed (the row stays and
    /// is counted as dropped again at the next start).
    pub log_store_failures: u64,
    /// Rows of the durable log book dropped at load: undecodable, not verifying
    /// from their key, or over a bound. Each is also deleted from the store, so
    /// the next start does not count it again, unless the delete failed.
    pub log_rows_dropped: u64,
}

/// What [`NameService::restore_log_book`] found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogBookRestore {
    /// Equivocation proofs restored.
    pub proofs: usize,
    /// Succession logs restored.
    pub logs: usize,
    /// Rows dropped (also added to [`SuccessionStats::log_rows_dropped`]).
    pub dropped: u64,
}

/// What [`NameService::restore_replicas`] found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplicaRestore {
    /// Records restored and held (tombstones included).
    pub loaded: usize,
    /// Of those, tombstones.
    pub tombstones: usize,
    /// Rows dropped (also added to [`ReplicaStats::rows_dropped`]): undecodable,
    /// expired, over a size, lifetime or time bound, not authorised by the log
    /// held, outranked by another row, or not fitting the capacity.
    pub dropped: u64,
}

/// What a [`NameService`] has done with its durable replica records and its
/// tombstones. Counters only grow; the mesh resolver reports them as metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplicaStats {
    /// Replica rows restored at start (see [`NameService::restore_replicas`]).
    pub rows_loaded: u64,
    /// Replica rows dropped at load. Each is also deleted from the store, so
    /// the next start does not count it again, unless the delete failed.
    pub rows_dropped: u64,
    /// Writes (or deletes) of replica rows that failed. The record is then held
    /// in memory only; it is not refused.
    pub store_failures: u64,
    /// Tombstones refused because the store held its share of them
    /// ([`spine_name::RecordStore::tombstone_limit`]).
    pub tombstones_refused: u64,
    /// Tombstones given up to make room, which happens only when the store is
    /// full and holds no live record.
    pub tombstones_evicted: u64,
}

/// What [`NameService::want_log`] decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogFetch {
    /// Send the request of lookup `request_id` to the nodes of `wave` (always
    /// the one announcer).
    Send {
        request_id: u64,
        wave: Vec<NodeInfo>,
    },
    /// A bound held; counted in [`SuccessionStats::log_fetches_suppressed`].
    Suppressed,
    /// Nothing to fetch: the name has no inception key, so it has no log.
    Skipped,
}

/// A name whose log this node has asked for.
#[derive(Debug, Clone, Copy)]
struct WantedLog {
    /// When the entry was made (the first `NeedLog` it was made for).
    first_wanted: u64,
    /// When the last fetch for it was sent.
    last_fetch: u64,
    /// The fetch's lookup, while it is unanswered.
    request_id: Option<u64>,
}

/// The bounded record of which logs are wanted and who has been asked.
#[derive(Debug, Default)]
struct LogWants {
    /// By inception key. At most [`MAX_WANTED_LOGS`].
    names: HashMap<[u8; 32], WantedLog>,
    /// Times of recent fetches, by the peer asked. Pruned to the window on
    /// every use, so it holds at most [`MAX_LOG_FETCHES_PER_PEER`] times for
    /// each peer fetched from in the last window.
    peers: HashMap<NameKey, Vec<u64>>,
}

/// Whether `then` is no more than `span` seconds before `now`. A `then` after
/// `now` (the clock stepped back) counts as long ago, so a bound never holds
/// on a stale future stamp.
fn within(now: u64, then: u64, span: u64) -> bool {
    then <= now && now - then < span
}

/// A node's naming service: the records it serves, the keyspace peers it knows,
/// and the lookups it has in flight.
#[derive(Debug)]
pub struct NameService {
    /// Where this node sits in the keyspace.
    local_key: NameKey,
    /// Records this node holds and serves.
    store: spine_name::RecordStore,
    /// Keyspace-aware peer table, distinct from the mesh's AgentId routing.
    routing: RoutingTable,
    /// Keyspace position -> mesh identity: the bridge between the two routing
    /// spaces. Kept beside the routing table rather than in the driver above it
    /// because [`NameService::handle_request`] has to *emit* mesh identities
    /// when it refers a peer onward, not merely consume them.
    ///
    /// Bounded by [`MAX_PEERS`].
    peers: HashMap<NameKey, PeerSlot>,
    /// Logical clock ordering `peers` updates, for eviction.
    peer_clock: u64,
    /// In-flight lookups by request id.
    lookups: HashMap<u64, Lookup>,
    next_request_id: u64,
    /// Counters for succession logs received and records they refused.
    succession: SuccessionStats,
    /// Names whose log was fetched for, for the rate bound.
    wants: LogWants,
    /// Where the log book is kept across restarts, if anywhere.
    log_store: Option<Arc<dyn LogBookStore>>,
    /// Where the records announced to this node are kept across restarts, if
    /// anywhere (see [`NameService::restore_replicas`]). The node's own
    /// published records are not written here: the local resolver keeps them.
    replica_store: Option<Arc<dyn ReplicaStore>>,
    /// Counters of the replica rows (the tombstone counters are the store's).
    replicas: ReplicaStats,
    /// The capability admission requirement, if the operator set one (spec 02,
    /// section 11). `None`: no stamp is looked at, as before it existed.
    admission: Option<Arc<spine_name::AdmissionPolicy>>,
}

impl NameService {
    /// A service for a node whose keyspace position is `local_key` — for a SPINE
    /// agent, its Ed25519 public key, so a node id is self-certifying exactly
    /// like a `did:` name.
    pub fn new(local_key: NameKey) -> Self {
        Self {
            local_key,
            store: spine_name::RecordStore::with_limits(local_key, spine_name::DEFAULT_CAPACITY),
            routing: RoutingTable::new(local_key),
            peers: HashMap::new(),
            peer_clock: 0,
            lookups: HashMap::new(),
            next_request_id: 1,
            succession: SuccessionStats::default(),
            wants: LogWants::default(),
            log_store: None,
            replica_store: None,
            replicas: ReplicaStats::default(),
            admission: None,
        }
    }

    /// Require a capability admission stamp of every record that advertises a
    /// capability, whether published here ([`NameService::publish`]) or
    /// announced by someone else ([`NameService::accept_announcement`]). Share
    /// the policy with the node's other record paths so its verification cache
    /// and counters are one.
    pub fn set_admission(&mut self, policy: Arc<spine_name::AdmissionPolicy>) {
        self.admission = Some(policy);
    }

    /// The admission policy, when this announcement would be judged by it: a
    /// requirement is set, the record advertises a capability, passes the cheap
    /// size and time checks and is one this node is responsible for. The
    /// caller (the mesh resolver) then runs `AdmissionPolicy::warm` on a
    /// blocking thread *before* taking the service lock, so the evaluation is
    /// not made on an async executor thread or under the lock.
    pub fn admission_to_warm(
        &self,
        record: &NameRecord,
        now: u64,
    ) -> Option<Arc<spine_name::AdmissionPolicy>> {
        let policy = self.admission.as_ref().filter(|p| p.required_bits() > 0)?;
        if record.capabilities.is_empty() || record.validate(now).is_err() {
            return None;
        }
        let responsible = self.is_responsible_for(&record.name.key())
            || capability_placement_keys(record)
                .iter()
                .any(|k| self.is_responsible_for(k));
        responsible.then(|| policy.clone())
    }

    /// The admission cost, judged after the cheap checks: a record the store
    /// would refuse (it does not verify against the name's log) or would not
    /// replace (an equal or newer one is held) is left to the store, so it
    /// costs no evaluation.
    fn admit(&self, record: &NameRecord, now: u64) -> Result<(), spine_name::NameError> {
        let Some(policy) = &self.admission else {
            return Ok(());
        };
        if self.store.logs().authorise(record).is_err() {
            return Ok(());
        }
        if self
            .store
            .get(&record.name)
            .is_some_and(|held| !record.supersedes(held))
        {
            return Ok(());
        }
        policy.check(record, now)?;
        Ok(())
    }

    /// A service whose store holds at most `capacity` records, for tests that
    /// need a full store without ten thousand records.
    #[cfg(test)]
    pub(crate) fn with_store_capacity(local_key: NameKey, capacity: usize) -> Self {
        let mut service = Self::new(local_key);
        service.store = spine_name::RecordStore::with_limits(local_key, capacity);
        service
    }

    /// This node's keyspace position.
    pub fn local_key(&self) -> &NameKey {
        &self.local_key
    }

    /// Store a signed record at time `now` (the caller's clock, Unix seconds).
    /// Verification happens inside the store, so an unverifiable announcement
    /// cannot enter.
    ///
    /// The outcome matters to whatever is above this: a record that was
    /// superseded by one already held must not be replicated onward, or two
    /// nodes holding different versions will announce at each other forever.
    /// That includes a record a held tombstone outranks.
    ///
    /// A record this node's own store refuses for want of room (the store is
    /// full and the record is the furthest from home, [`PutOutcome::Rejected`])
    /// is [`NameError::Capacity`], as at [`LocalResolver::publish`]: a
    /// publisher is told the name is not held here, so nothing above this
    /// replicates a record the node does not itself hold. The outcome is never
    /// `Rejected` for a caller that gets `Ok`.
    ///
    /// [`PutOutcome::Rejected`]: spine_name::PutOutcome::Rejected
    /// [`NameError::Capacity`]: spine_name::NameError::Capacity
    /// [`LocalResolver::publish`]: spine_name::LocalResolver::publish
    pub fn publish(
        &mut self,
        record: NameRecord,
        now: u64,
    ) -> Result<spine_name::PutOutcome, spine_name::NameError> {
        // The store verifies the signature; size, lifetime and the bound on
        // `published_at` are checked here so a record a peer would refuse is
        // never stored or replicated.
        record.validate(now)?;
        self.admit(&record, now)?;
        let key = record.name.key();
        let outcome = self.store.put(record, now);
        self.forget_dropped();
        match outcome? {
            spine_name::PutOutcome::Rejected => Err(spine_name::NameError::Capacity),
            outcome => {
                // The node's own record is the local resolver's to keep: a row
                // an earlier replica of this name left behind is deleted, so a
                // restart does not load it over what is published here.
                if matches!(
                    outcome,
                    spine_name::PutOutcome::Inserted | spine_name::PutOutcome::Updated
                ) {
                    self.remove_replica_row(&key);
                }
                Ok(outcome)
            }
        }
    }

    /// Write the record held under `key` to the replica store, if there is one.
    /// A failure is counted and logged and the record stays in memory: storage
    /// that is down degrades the node to memory-only, it does not refuse records.
    fn persist_replica(&mut self, key: &NameKey) {
        let Some(store) = &self.replica_store else {
            return;
        };
        let Some(record) = self.store.get_by_key(key) else {
            return;
        };
        if let Err(error) = store.save(record) {
            self.replicas.store_failures += 1;
            tracing::warn!(%error, "replica store: a record could not be written; it is held in memory only");
        }
    }

    fn remove_replica_row(&mut self, key: &NameKey) {
        let Some(store) = &self.replica_store else {
            return;
        };
        if let Err(error) = store.remove(key) {
            self.replicas.store_failures += 1;
            tracing::warn!(%error, "replica store: a row could not be deleted");
        }
    }

    /// Delete the rows of the records that left the store since the last call
    /// (evicted, lapsed, or no longer authorised by a log). A row left behind by
    /// a failed delete is harmless: it is judged again at the next load.
    fn forget_dropped(&mut self) {
        for key in self.store.take_dropped() {
            self.remove_replica_row(&key);
        }
    }

    /// Back the replica records with `store`: restore what it holds, then write
    /// every record announced to this node from here on and delete the rows of
    /// those that leave (spec 02, 10.10 decision 54).
    ///
    /// Call it once, before the node serves and after
    /// [`NameService::restore_log_book`], so that records of a rotated name are
    /// judged against the log held. Every row is judged as an announcement at
    /// `now` is: it must decode, pass [`NameRecord::validate`] (size, lifetime,
    /// not post-dated), not be expired, be authorised by the log held, and fit
    /// the store ([`spine_name::RecordStore::put`], with its capacity and its
    /// share for tombstones). A row that fails any of these is dropped and
    /// counted ([`ReplicaStats::rows_dropped`]), never served because it was on
    /// disk, and deleted so the next start does not count it again; a delete
    /// that fails is counted in [`ReplicaStats::store_failures`]. Tombstones are
    /// restored first, so under capacity pressure they are what stays. The
    /// responsibility test of [`NameService::accept_announcement`] is not
    /// repeated: it asks the routing table, which is empty at start. Only a store
    /// that cannot be read at all is an error ([`NameError::Storage`]), and then
    /// nothing is attached.
    pub fn restore_replicas(
        &mut self,
        store: Arc<dyn ReplicaStore>,
        now: u64,
    ) -> Result<ReplicaRestore, NameError> {
        let rows = store
            .load()
            .map_err(|e| NameError::Storage(e.to_string()))?;
        let mut report = ReplicaRestore {
            dropped: rows.unreadable as u64,
            ..ReplicaRestore::default()
        };
        let mut failures = rows.delete_failures as u64;
        let mut records = rows.records;
        // Tombstones first, then by key: what a full store keeps does not
        // depend on the order the backend listed the rows in.
        records.sort_by(|a, b| {
            b.is_tombstone()
                .cmp(&a.is_tombstone())
                .then_with(|| a.name.key().cmp(&b.name.key()))
        });
        self.store.track_dropped(true);
        let delete = |key: &NameKey, failures: &mut u64| {
            if let Err(error) = store.remove(key) {
                *failures += 1;
                tracing::warn!(%error, "replica store: a bad row could not be deleted");
            }
        };
        for record in records {
            let key = record.name.key();
            let admitted = record.validate(now).is_ok()
                && !record.is_expired(now)
                && matches!(
                    self.store.put(record, now),
                    Ok(spine_name::PutOutcome::Inserted | spine_name::PutOutcome::Updated)
                );
            if admitted {
                report.loaded += 1;
            } else {
                report.dropped += 1;
                delete(&key, &mut failures);
            }
        }
        // Rows of records that were restored and then evicted for room.
        for key in self.store.take_dropped() {
            report.loaded = report.loaded.saturating_sub(1);
            report.dropped += 1;
            delete(&key, &mut failures);
        }
        report.tombstones = self.store.tombstone_count();
        self.replicas.rows_loaded += report.loaded as u64;
        self.replicas.rows_dropped += report.dropped;
        self.replicas.store_failures += failures;
        if report.dropped > 0 {
            tracing::warn!(
                dropped = report.dropped,
                "replica store: rows dropped at load"
            );
        }
        self.replica_store = Some(store);
        Ok(report)
    }

    /// The counters of replica rows and of tombstones refused or given up.
    pub fn replica_stats(&self) -> ReplicaStats {
        ReplicaStats {
            tombstones_refused: self.store.tombstones_refused(),
            tombstones_evicted: self.store.tombstones_evicted(),
            ..self.replicas
        }
    }

    /// The record held for `uri`, expired or not.
    pub fn held(&self, uri: &SpineUri) -> Option<&NameRecord> {
        self.store.get(uri)
    }

    /// Accept a record announced by someone else.
    ///
    /// Distinct from [`NameService::publish`], which is how a node stores what
    /// it is itself publishing, and which is unconditional — a node must be able
    /// to serve its own names whether or not it happens to sit near their keys.
    ///
    /// An announcement is different. A signature proves only that the publisher
    /// holds the key for that name, and minting a `did:` name costs one keygen,
    /// so "it verified" is no reason to spend memory on it. A node keeps what it
    /// is near: records whose keys land outside its neighbourhood are refused,
    /// because a lookup for such a key would never be routed here and the copy
    /// would be pure cost.
    pub fn accept_announcement(
        &mut self,
        record: NameRecord,
        now: u64,
    ) -> Result<spine_name::PutOutcome, spine_name::NameError> {
        self.accept_announcement_with_log(record, None, now)
    }

    /// [`NameService::accept_announcement`] for an announcement that carries its
    /// name's succession log. The log is used only if this node is responsible
    /// for the record (so a declined announcement costs no signature work), is
    /// bounded and checked against the record's name before it is verified, and
    /// is then offered to the store (a log that does not verify, or conflicts,
    /// is counted and handled there). The record is then admitted against the
    /// best log held: a record for a name whose log is behind the record's head
    /// claim and carried none is refused ([`NameError::NeedSuccessionLog`]).
    pub fn accept_announcement_with_log(
        &mut self,
        record: NameRecord,
        log: Option<SuccessionLog>,
        now: u64,
    ) -> Result<spine_name::PutOutcome, spine_name::NameError> {
        // Cheapest checks first: refuse a record whose size, lifetime or
        // publication time alone disqualifies it. Tombstones travel this path
        // like any record: they have no endpoints and no capabilities, and
        // responsibility is judged by their name key.
        record.validate(now)?;
        // A record is also placed near each capability key it advertises, so a
        // capability walk converges on nodes that hold it. Responsibility for
        // any of those keys suffices; the set is capped, so a record cannot
        // claim a place in more than a few neighbourhoods.
        let responsible = self.is_responsible_for(&record.name.key())
            || capability_placement_keys(&record)
                .iter()
                .any(|k| self.is_responsible_for(k));
        if !responsible {
            return Ok(spine_name::PutOutcome::Rejected);
        }
        if let Some(log) = log {
            let wanted: HashSet<[u8; 32]> = record.name.public_key().copied().into_iter().collect();
            let _ = Self::take_log(
                &mut self.store,
                &mut self.succession,
                self.log_store.as_deref(),
                log,
                Some(&wanted),
            );
        }
        let key = record.name.public_key().copied();
        let route_key = record.name.key();
        // The admission cost: after the cheap checks above and the log is held,
        // before anything is stored or can be re-announced.
        self.admit(&record, now)?;
        let outcome = self.store.put(record, now);
        Self::count_refusal(&mut self.succession, &outcome);
        // Rows of what left the store (evicted, lapsed, or no longer authorised
        // by a log taken above) go before the new row is written, so a key that
        // lapsed and was stored again keeps its row.
        self.forget_dropped();
        if matches!(
            outcome,
            Ok(spine_name::PutOutcome::Inserted | spine_name::PutOutcome::Updated)
        ) {
            self.persist_replica(&route_key);
        }
        // The record is held, so its log is: nothing is wanted for the name.
        if outcome.is_ok() {
            if let Some(key) = key {
                self.wants.names.remove(&key);
            }
        }
        outcome
    }

    /// Decide whether to fetch the succession log of `name` from `from`, the
    /// peer that announced a record of it which was refused for want of the log
    /// ([`NameError::NeedSuccessionLog`]), and if so start the fetch.
    ///
    /// A fetch is an ordinary name lookup for `name` whose only candidate is
    /// `from`: the answer to a name request already carries the name's log
    /// ([`NameService::handle_request`]), also when the name has no record. It
    /// is tracked as a pending lookup, so the response is accepted by exactly
    /// the rule every response is: it must come from the peer asked, once, with
    /// the envelope verified against that peer's key
    /// ([`NameService::on_response_from_keys`]). Nothing unsolicited is
    /// accepted. The announced record is not kept; the publisher's next
    /// announcement, or the fetch's own answer, brings it again.
    ///
    /// `from` must be a peer whose envelope signature the caller has verified.
    /// The caller sends the request of the returned [`LogFetch::Send`] (the
    /// mesh resolver's `dispatch`), and nothing else.
    ///
    /// # Bounds, and why a hostile peer cannot use this to amplify
    ///
    /// One refused announcement causes at most one request, and it goes to the
    /// announcer itself: the fetch has one candidate, it ignores the referrals
    /// in the answer, and it is never retried, so no third party is ever
    /// contacted because of what a peer said. The request is small (a name) and
    /// the answer is bounded already ([`MAX_RESPONSE_LOGS`] logs, 64 entries
    /// each). The number of requests is bounded three ways, all in the
    /// service's own clock and none controlled by a peer: one per name per
    /// [`LOG_FETCH_INTERVAL_SECS`]; at most [`MAX_WANTED_LOGS`] names tracked at
    /// once, each for at most [`WANTED_LOG_HORIZON_SECS`]; and at most
    /// [`MAX_LOG_FETCHES_PER_PEER`] to one peer per
    /// [`LOG_FETCH_PEER_WINDOW_SECS`]. So a peer that floods `NeedLog`
    /// announcements gets at most [`MAX_LOG_FETCHES_PER_PEER`] requests a
    /// minute from this node, to itself, and every other refused announcement
    /// is counted in [`SuccessionStats::log_fetches_suppressed`] and costs
    /// nothing. An announcement is refused for `NeedLog` only after the
    /// record's size, lifetime and publication time were checked and only if
    /// this node is responsible for the name, and the fetch is made only to a
    /// peer whose envelope signature verified against a key this node holds
    /// for it.
    pub fn want_log(&mut self, name: &SpineUri, from: NameKey, now: u64) -> LogFetch {
        let Some(key) = name.public_key().copied() else {
            return LogFetch::Skipped;
        };
        self.expire_log_wants(now);

        let held = self.wants.names.get(&key).copied();
        let recent_for_name =
            held.is_some_and(|w| within(now, w.last_fetch, LOG_FETCH_INTERVAL_SECS));
        let table_full = held.is_none() && self.wants.names.len() >= MAX_WANTED_LOGS;
        let asked_of_peer = self.wants.peers.get(&from).map_or(0, Vec::len);
        if recent_for_name || table_full || asked_of_peer >= MAX_LOG_FETCHES_PER_PEER {
            self.succession.log_fetches_suppressed += 1;
            return LogFetch::Suppressed;
        }

        let request_id = self.next_request_id;
        self.next_request_id += 1;
        let mut lookup = Lookup::for_single_peer(
            ResolveQuery::Name(name.clone()),
            NodeInfo::new(from, Vec::new(), now),
        );
        lookup.set_clock(now);
        let wave = lookup.next_wave();
        self.lookups.insert(request_id, lookup);

        self.wants.names.insert(
            key,
            WantedLog {
                first_wanted: held.map_or(now, |w| w.first_wanted),
                last_fetch: now,
                request_id: Some(request_id),
            },
        );
        self.wants.peers.entry(from).or_default().push(now);
        self.succession.log_fetches_sent += 1;
        LogFetch::Send { request_id, wave }
    }

    /// Whether lookup `request_id` is a log fetch: one that asks a single peer
    /// and ignores the referrals in its answer.
    pub fn is_log_fetch(&self, request_id: u64) -> bool {
        self.lookups
            .get(&request_id)
            .is_some_and(|l| !l.follow_referrals)
    }

    /// Names a log is currently wanted for.
    pub fn wanted_logs(&self) -> usize {
        self.wants.names.len()
    }

    /// Drop what has aged out: entries past [`WANTED_LOG_HORIZON_SECS`], fetches
    /// unanswered for [`LOG_FETCH_TIMEOUT_SECS`] (their lookups are abandoned),
    /// and per-peer times past the window.
    fn expire_log_wants(&mut self, now: u64) {
        let mut abandoned = Vec::new();
        self.wants.names.retain(|_, want| {
            let alive = within(now, want.first_wanted, WANTED_LOG_HORIZON_SECS);
            if !alive || !within(now, want.last_fetch, LOG_FETCH_TIMEOUT_SECS) {
                abandoned.extend(want.request_id.take());
            }
            alive
        });
        for request_id in abandoned {
            self.lookups.remove(&request_id);
        }
        self.wants.peers.retain(|_, times| {
            times.retain(|t| within(now, *t, LOG_FETCH_PEER_WINDOW_SECS));
            !times.is_empty()
        });
    }

    /// Offer a succession log this node learned out of band (its operator's, or
    /// one it fetched). Bounded and verified like a log from a peer; see
    /// [`spine_name::RecordStore::offer_log`] for the rules.
    pub fn offer_log(&mut self, log: SuccessionLog) -> Result<LogChange, NameError> {
        let result = Self::take_log(
            &mut self.store,
            &mut self.succession,
            self.log_store.as_deref(),
            log,
            None,
        );
        self.forget_dropped();
        result
    }

    /// Back the log book with `store`: load what it holds, then write every log
    /// and proof it adopts from now on (spec 02, 10.10 decision 50).
    ///
    /// Call it once, on a service that has taken no log yet, before the node
    /// serves. Rows are restored as the local resolver restores its own: proofs
    /// first, then logs; every row is verified from its inception key, and one
    /// that does not verify, cannot be decoded, or does not fit the bounds
    /// ([`spine_name::MAX_SUCCESSION_LOGS`], [`spine_name::MAX_EQUIVOCATION_PROOFS`])
    /// is dropped and counted ([`SuccessionStats::log_rows_dropped`]), never an
    /// error, and deleted from the store (`remove_proof`, `remove_log`; the store
    /// deletes the rows it could not decode itself), so that the next start does
    /// not count it again. A delete that fails is logged and counted in
    /// [`SuccessionStats::log_store_failures`] and the row stays. A log row of a
    /// name that also has a proof is the remains of an interrupted write: it is
    /// ignored and deleted. Only a store that cannot be read at all is an error
    /// ([`NameError::Storage`]), and then nothing is attached.
    pub fn restore_log_book(
        &mut self,
        store: Arc<dyn LogBookStore>,
    ) -> Result<LogBookRestore, NameError> {
        let rows = store
            .load()
            .map_err(|e| NameError::Storage(e.to_string()))?;
        let mut report = LogBookRestore {
            dropped: rows.unreadable as u64,
            ..LogBookRestore::default()
        };
        let mut delete_failures = rows.delete_failures as u64;
        // A failed delete is never fatal: the row stays and is dropped again at
        // the next start.
        let mut deleted = |result: Result<(), LogStoreError>| {
            if let Err(error) = result {
                delete_failures += 1;
                tracing::warn!(%error, "succession log book: a bad row could not be deleted");
            }
        };
        for (key, proof) in rows.proofs {
            if self.store.restore_proof(key, proof) {
                report.proofs += 1;
            } else {
                report.dropped += 1;
                deleted(store.remove_proof(&key));
            }
        }
        for (key, log) in rows.logs {
            if self.store.logs().is_compromised(&key) {
                // The proof replaces the log (decision 29): finish the delete.
                deleted(store.remove_log(&key));
            } else if self.store.restore_log(key, log) {
                report.logs += 1;
            } else {
                report.dropped += 1;
                deleted(store.remove_log(&key));
            }
        }
        self.succession.log_store_failures += delete_failures;
        self.succession.log_rows_dropped += report.dropped;
        if report.dropped > 0 {
            tracing::warn!(
                dropped = report.dropped,
                "succession log book: rows dropped at load"
            );
        }
        self.log_store = Some(store);
        Ok(report)
    }

    /// The counters of succession logs received and records refused.
    pub fn succession_stats(&self) -> SuccessionStats {
        self.succession
    }

    /// The succession logs held, with the equivocation proofs.
    pub fn logs(&self) -> &LogBook {
        self.store.logs()
    }

    /// The error a resolution of `uri` must answer with instead of a record: the
    /// name is retired or compromised here. `None` for every other name.
    pub fn status_error(&self, uri: &SpineUri) -> Option<NameError> {
        self.store.logs().status_error(uri)
    }

    /// The best succession log held for the name of `record`, if non-empty: what
    /// goes out with the record. Nothing is looked up when no log is held at all.
    pub fn log_for_record(&self, record: &NameRecord) -> Option<SuccessionLog> {
        self.log_of(record.name.public_key()?)
    }

    fn log_of(&self, key: &[u8; 32]) -> Option<SuccessionLog> {
        let book = self.store.logs();
        if book.is_empty() {
            return None;
        }
        book.log(key).cloned()
    }

    /// The logs an answer about the name with inception key `key` carries: its
    /// log, or the two logs of its equivocation proof (at most two, well inside
    /// [`MAX_RESPONSE_LOGS`]). A receiver that is offered both derives the proof
    /// and fails the name closed, and one that is offered a log it cannot verify
    /// or that is for another name takes nothing (`take_log`). Empty, and no
    /// lookup, when this node holds no log at all.
    fn logs_to_answer(&self, key: &[u8; 32]) -> Vec<SuccessionLog> {
        self.store.logs().logs_to_send(key)
    }

    /// Bound, check against the names `wanted` (when given), and offer one log
    /// received from outside, counting the result.
    fn take_log(
        store: &mut spine_name::RecordStore,
        stats: &mut SuccessionStats,
        persist: Option<&dyn LogBookStore>,
        log: SuccessionLog,
        wanted: Option<&HashSet<[u8; 32]>>,
    ) -> Result<LogChange, NameError> {
        if !log_within_bounds(&log) {
            stats.logs_oversize += 1;
            return Err(NameError::InvalidSuccessionLog(
                "log is over the bounds".into(),
            ));
        }
        let Some(key) = log_inception_key(&log) else {
            return Ok(LogChange::Unchanged);
        };
        if wanted.is_some_and(|w| !w.contains(&key)) {
            stats.logs_rejected += 1;
            return Err(NameError::InvalidSuccessionLog(
                "log is for another name".into(),
            ));
        }
        let result = Self::offer_persisted(store, persist, log);
        match &result {
            Ok(LogChange::Adopted { .. }) => stats.logs_adopted += 1,
            Ok(LogChange::Compromised { .. }) => stats.equivocations_found += 1,
            Ok(LogChange::Unchanged) => {}
            Err(NameError::Storage(_)) => stats.log_store_failures += 1,
            Err(_) => stats.logs_rejected += 1,
        }
        result
    }

    /// [`spine_name::RecordStore::offer_log`] with the durable write in between:
    /// plan, write, then apply, as the local resolver does. A failed write
    /// returns [`NameError::Storage`] and the store is untouched.
    fn offer_persisted(
        store: &mut spine_name::RecordStore,
        persist: Option<&dyn LogBookStore>,
        log: SuccessionLog,
    ) -> Result<LogChange, NameError> {
        let Some(persist) = persist else {
            return store.offer_log(log);
        };
        let offer = store.plan_log(log)?;
        if matches!(offer, LogOffer::Full | LogOffer::ProofsFull) {
            return Err(NameError::SuccessionCapacity);
        }
        let storage = |e: LogStoreError| NameError::Storage(e.to_string());
        match &offer {
            LogOffer::Adopt {
                inception_key,
                log,
                evict,
                ..
            } => {
                persist.save_log(inception_key, log).map_err(storage)?;
                if let Some(old) = evict {
                    persist.remove_log(old).map_err(storage)?;
                }
            }
            LogOffer::Conflict(proof) => {
                let key = proof.first.inception_key;
                persist.save_proof(&key, proof).map_err(storage)?;
                persist.remove_log(&key).map_err(storage)?;
            }
            _ => {}
        }
        Ok(store.apply_log(offer).0)
    }

    fn count_refusal(
        stats: &mut SuccessionStats,
        outcome: &Result<spine_name::PutOutcome, NameError>,
    ) {
        match outcome {
            Err(NameError::NeedSuccessionLog { .. }) => stats.records_need_log += 1,
            Err(
                NameError::SupersededKey(_)
                | NameError::Retired(_)
                | NameError::Equivocated(_)
                | NameError::SuccessionRefused { .. },
            ) => stats.records_refused += 1,
            _ => {}
        }
    }

    /// The authority a name lookup is about, for matching the logs a response
    /// carries.
    fn name_target(query: &ResolveQuery) -> Option<[u8; 32]> {
        match query {
            ResolveQuery::Name(uri) => uri.public_key().copied(),
            _ => None,
        }
    }

    /// Take the succession logs a response carries, before its records are
    /// judged: at most [`MAX_RESPONSE_LOGS`], each bounded, each for a name the
    /// response is about (the queried name, its record, or a provider), then
    /// offered to the store. Only called for a response that will be counted.
    fn absorb_response_logs(
        store: &mut spine_name::RecordStore,
        stats: &mut SuccessionStats,
        persist: Option<&dyn LogBookStore>,
        target: Option<[u8; 32]>,
        response: &ResolveResponse,
    ) {
        if response.logs.is_empty() {
            return;
        }
        let mut wanted: HashSet<[u8; 32]> = target.into_iter().collect();
        wanted.extend(
            response
                .record
                .iter()
                .filter_map(|r| r.name.public_key().copied()),
        );
        wanted.extend(
            response
                .providers
                .iter()
                .take(K)
                .filter_map(|p| p.name.public_key().copied()),
        );
        if response.logs.len() > MAX_RESPONSE_LOGS {
            stats.logs_oversize += (response.logs.len() - MAX_RESPONSE_LOGS) as u64;
        }
        for log in response.logs.iter().take(MAX_RESPONSE_LOGS) {
            let _ = Self::take_log(store, stats, persist, log.clone(), Some(&wanted));
        }
    }

    fn count_lookup_refusals(stats: &mut SuccessionStats, before: (u64, u64), after: (u64, u64)) {
        stats.records_need_log += after.0 - before.0;
        stats.records_refused += after.1 - before.1;
    }

    /// Learn about a keyspace peer whose mesh identity is not known.
    ///
    /// Such a peer can be *referred to* but not dialed, so prefer
    /// [`NameService::add_peer`] wherever the agent id is available.
    pub fn add_node(&mut self, node: NodeInfo) -> bool {
        self.routing.insert(node)
    }

    /// Learn about a keyspace peer in both routing spaces at once.
    ///
    /// For a peer this node has itself heard from or authenticated, not one
    /// merely referred by someone else: `node.last_seen` must be the caller's
    /// local clock, and it refreshes any existing entry. The identity mapping is
    /// bounded by [`MAX_PEERS`]; see there for the eviction rule.
    ///
    /// The peer is *verified* (see [`NameService::is_verified`]): the caller has
    /// itself seen a message that proves the peer holds the key.
    pub fn add_peer(&mut self, node: NodeInfo, agent_id: AgentId) -> bool {
        let now = node.last_seen;
        self.remember_peer(node.id, agent_id, true);
        self.routing.insert_observed(node, now)
    }

    /// Learn about a keyspace peer from someone else's say-so, in both routing
    /// spaces at once, as an *unverified* peer.
    ///
    /// This is a referral's rule (see `learn_referrals`): the entry takes a free
    /// routing slot but never displaces or redirects a contact already known,
    /// and is remembered by identity only if the routing table kept it and the
    /// identity table has room for an unverified entry. It can be dialled, but it
    /// is not offered to other nodes until [`NameService::mark_verified`] is
    /// called for it. Returns whether the peer is now known.
    pub fn add_referred_peer(&mut self, node: NodeInfo, agent_id: AgentId) -> bool {
        let id = node.id;
        let was_routed = self.routing.contains(&id);
        if !self.routing.insert(node) {
            return false;
        }
        if self.peers.contains_key(&id) {
            return true;
        }
        if self.remember_peer(id, agent_id, false) {
            return true;
        }
        // No room for its identity: a routing entry that cannot be dialled is
        // worse than none, unless it was already there for another reason.
        if !was_routed {
            self.routing.remove(&id);
        }
        false
    }

    /// Whether this node has itself seen proof that the peer filed under `key`
    /// holds that key: a hello or ack verified against the key it carries, a
    /// response to a question this node asked verified against the key recorded
    /// for the sender ([`NameService::on_response_from_keys`]), or a registration
    /// ([`NameService::add_peer`]). A peer learned only from a referral is not
    /// verified, however many nodes referred it. Verification lasts as long as
    /// the identity mapping: a peer marked unreachable loses both.
    pub fn is_verified(&self, key: &NameKey) -> bool {
        self.peers.get(key).is_some_and(|slot| slot.verified)
    }

    /// Record that `key` has been proven by a verified message. Does nothing for
    /// a peer this node holds no identity mapping for.
    pub fn mark_verified(&mut self, key: &NameKey) -> bool {
        match self.peers.get_mut(key) {
            Some(slot) => {
                slot.verified = true;
                true
            }
            None => false,
        }
    }

    /// Peers with an identity mapping that are verified.
    pub fn verified_peers(&self) -> usize {
        self.peers.values().filter(|slot| slot.verified).count()
    }

    /// Drop a peer from both routing spaces: the entry is removed outright (not
    /// soft-marked as [`NameService::mark_unreachable`] does), so it is neither
    /// dialled nor offered again until something names it anew. For a peer that
    /// turned out to be someone else.
    pub fn forget_peer(&mut self, key: &NameKey) {
        self.peers.remove(key);
        self.routing.remove(key);
    }

    /// Record `key -> agent`, evicting a mapping first if a new key would exceed
    /// [`MAX_PEERS`]: the least recently touched unverified one if there is any,
    /// else, for a verified newcomer only, the least recently touched of all.
    /// Returns `false` (and remembers nothing) for an unverified newcomer when
    /// every slot is held by a verified peer.
    fn remember_peer(&mut self, key: NameKey, agent: AgentId, verified: bool) -> bool {
        self.peer_clock += 1;
        let touched = self.peer_clock;
        if !self.peers.contains_key(&key) && self.peers.len() >= MAX_PEERS {
            let oldest_unverified = self
                .peers
                .iter()
                .filter(|(_, slot)| !slot.verified)
                .min_by_key(|(_, slot)| slot.touched)
                .map(|(k, _)| *k);
            let victim = match oldest_unverified {
                Some(k) => Some(k),
                None if verified => self
                    .peers
                    .iter()
                    .min_by_key(|(_, slot)| slot.touched)
                    .map(|(k, _)| *k),
                None => None,
            };
            let Some(victim) = victim else {
                return false;
            };
            self.peers.remove(&victim);
            self.routing.remove(&victim);
        }
        self.peers.insert(
            key,
            PeerSlot {
                agent,
                touched,
                verified,
            },
        );
        true
    }

    /// The mesh identity of a keyspace peer, if this node knows it.
    pub fn agent_for(&self, key: &NameKey) -> Option<AgentId> {
        self.peers.get(key).map(|slot| slot.agent)
    }

    /// Keyspace peers that can actually be addressed.
    pub fn addressable_peers(&self) -> usize {
        self.peers.len()
    }

    /// Pair each node with its mesh identity, dropping any that has none.
    ///
    /// Referring a peer nobody can dial is worse than staying silent: it looks
    /// like progress, so the asker spends a round of its budget discovering that
    /// the contact is useless.
    fn as_keyspace_peers(&self, nodes: Vec<NodeInfo>) -> Vec<KeyspacePeer> {
        nodes
            .into_iter()
            .filter_map(|n| {
                self.peers
                    .get(&n.id)
                    .map(|slot| KeyspacePeer::new(n, slot.agent))
            })
            .collect()
    }

    /// Like [`NameService::as_keyspace_peers`], for a list this node sends to
    /// another node: only peers this node has verified, at most `limit`.
    ///
    /// A referral is an unsigned claim. Passing on one this node has not itself
    /// checked would let a single liar's claims travel through every node that
    /// heard them, so an unverified peer is simply not offered. Honest nodes
    /// lose nothing lasting by it: a peer becomes verified the first time it
    /// answers this node.
    fn as_verified_peers(&self, nodes: Vec<NodeInfo>, limit: usize) -> Vec<KeyspacePeer> {
        nodes
            .into_iter()
            .filter_map(|n| {
                self.peers
                    .get(&n.id)
                    .filter(|slot| slot.verified)
                    .map(|slot| KeyspacePeer::new(n, slot.agent))
            })
            .take(limit)
            .collect()
    }

    /// Records held locally.
    pub fn record_count(&self) -> usize {
        self.store.len()
    }

    /// Keyspace peers known.
    pub fn node_count(&self) -> usize {
        self.routing.len()
    }

    /// Answer a peer's resolution request from local knowledge.
    ///
    /// Always returns closer nodes alongside any answer: a peer that got a
    /// partial answer should still be able to make progress without a second
    /// round trip.
    pub fn handle_request(&self, request: &ResolveRequest, now: u64) -> ResolveResponse {
        let target = request.query.target_key();
        let mut response = ResolveResponse::empty(request.request_id);

        match &request.query {
            ResolveQuery::Name(uri) => {
                response.record = self.store.get_fresh(uri, now).cloned();
                // The log goes with the answer, and alone when the name has no
                // record (a retired name keeps none): none at all, and no
                // lookup, for a name without one. A name this node holds an
                // equivocation proof for has no record either, and is answered
                // with the proof's two logs.
                response.logs = uri
                    .public_key()
                    .map(|key| self.logs_to_answer(key))
                    .unwrap_or_default();
            }
            ResolveQuery::Capability(term) => {
                response.providers = self
                    .store
                    .providers_of(term, now)
                    .into_iter()
                    .take(K)
                    .cloned()
                    .collect();
                response.logs = self.logs_of_providers(&response.providers);
            }
            // Nothing to look up: the closer peers appended below are the whole
            // answer to a node query.
            ResolveQuery::Node(_) => {}
        }

        let closer: Vec<NodeInfo> = self
            .routing
            .closest_live(&target, PEER_LIST_SCAN)
            .into_iter()
            .filter(|n| n.id.distance(&target) < self.local_key.distance(&target))
            .collect();
        // Only peers this node has verified go on to the asker.
        response.closer = self.as_verified_peers(closer, K);

        response
    }

    /// The succession logs of the providers in an answer, one per name that has
    /// one, at most [`MAX_RESPONSE_LOGS`]. Empty without looking at a provider
    /// when this node holds no log at all.
    fn logs_of_providers(&self, providers: &[NameRecord]) -> Vec<SuccessionLog> {
        if self.store.logs().is_empty() {
            return Vec::new();
        }
        let mut seen: HashSet<[u8; 32]> = HashSet::new();
        let mut out = Vec::new();
        for provider in providers {
            let Some(key) = provider.name.public_key() else {
                continue;
            };
            if seen.insert(*key) {
                if let Some(log) = self.store.logs().log(key) {
                    out.push(log.clone());
                }
            }
            if out.len() >= MAX_RESPONSE_LOGS {
                break;
            }
        }
        out
    }

    /// Peers to offer a newcomer, nearest to its own keyspace position.
    ///
    /// Answering with the neighbours of *the newcomer's* key rather than a
    /// random sample is what makes a single hello worth a round of Kademlia: the
    /// contacts it gets back are the ones that belong in its own low buckets.
    ///
    /// Only peers this node has verified are offered (see
    /// [`NameService::is_verified`]); a newcomer is told what this node knows,
    /// not what it has merely heard.
    pub fn peers_for_newcomer(&self, newcomer: &NameKey) -> Vec<KeyspacePeer> {
        let closest = self
            .routing
            .closest_live(newcomer, PEER_LIST_SCAN)
            .into_iter()
            // Never refer a node to itself. The newcomer was just added to this
            // table, and it is by definition the closest entry to its own key,
            // so without this it would top every list it asked for — spending a
            // referral slot, and a dispatch, on a peer it already is. The scan
            // is wider than K, so dropping it still leaves enough.
            .filter(|n| &n.id != newcomer)
            .collect();
        self.as_verified_peers(closest, K)
    }

    /// The `n` addressable peers nearest `key`, nearest-first.
    ///
    /// This is where a record's replicas belong. Peers with no known mesh
    /// identity are dropped rather than counted: a replica sent nowhere is not a
    /// replica, and reporting one would overstate how many copies exist.
    pub fn closest_peers(&self, key: &NameKey, n: usize) -> Vec<KeyspacePeer> {
        let closest = self
            .routing
            .closest_live(key, n + 1)
            .into_iter()
            .filter(|node| node.id != self.local_key)
            .take(n)
            .collect();
        self.as_keyspace_peers(closest)
    }

    /// Records held locally, cheapest-first to iterate for maintenance.
    pub fn records(&self) -> Vec<NameRecord> {
        self.store.records().cloned().collect()
    }

    /// Records this node is one of the nodes responsible for, in a stable order.
    ///
    /// Maintenance walks the keyspace once per record it re-offers, so the set
    /// it iterates has to be the set that is actually this node's to keep alive.
    /// A record held here while K nearer nodes exist is a copy that lookups will
    /// never route to; re-offering it spends a walk to tell the rightful holders
    /// something they already know, and every node doing that multiplies the
    /// traffic by however many stale copies the mesh is carrying.
    ///
    /// Ordered by key so a bounded pass can resume where the last one stopped
    /// rather than starving the tail of the store.
    pub fn records_to_maintain(&self, now: u64) -> Vec<NameRecord> {
        let mut records: Vec<NameRecord> = self
            .store
            .records()
            .filter(|r| !r.is_expired(now))
            .filter(|r| self.is_responsible_for(&r.name.key()))
            .cloned()
            .collect();
        records.sort_by(|a, b| a.name.key().as_bytes().cmp(b.name.key().as_bytes()));
        records
    }

    /// Records within `window` seconds of lapsing.
    ///
    /// Only the holder of the signing key can extend a record's life, so this is
    /// a report rather than something the service can act on: re-announcing a
    /// record does not move its expiry, which is signed into it.
    pub fn lapsing(&self, now: u64, window: u64) -> Vec<SpineUri> {
        self.store
            .needing_republish(now, window)
            .into_iter()
            .map(|r| r.name.clone())
            .collect()
    }

    /// Answer a query from local knowledge alone, if it can be.
    ///
    /// Checked before any lookup starts: a node that already holds the answer
    /// has no business walking the keyspace for it.
    pub fn resolve_locally(&self, query: &ResolveQuery, now: u64) -> Option<LookupOutcome> {
        match query {
            ResolveQuery::Name(uri) => self
                .store
                .get_fresh(uri, now)
                .map(|r| LookupOutcome::Found(Box::new(r.clone()))),
            ResolveQuery::Capability(term) => {
                let providers: Vec<NameRecord> = self
                    .store
                    .providers_of(term, now)
                    .into_iter()
                    .take(K)
                    .cloned()
                    .collect();
                // An empty local index is not an answer — the mesh may know more.
                (!providers.is_empty()).then_some(LookupOutcome::Providers(providers))
            }
            // Never answerable locally. This node's own view of the
            // neighbourhood is precisely what a node query exists to correct:
            // the peers that joined nearest a key since the last walk are the
            // ones missing from the routing table, and they are the ones a
            // replica has to reach.
            ResolveQuery::Node(_) => None,
        }
    }

    /// Begin a lookup, returning its request id and the first wave to query.
    pub fn start_lookup(&mut self, query: ResolveQuery) -> (u64, Vec<NodeInfo>) {
        self.start_lookup_at(query, 0)
    }

    /// Begin a lookup with the caller's freshness clock.
    pub fn start_lookup_at(&mut self, query: ResolveQuery, now: u64) -> (u64, Vec<NodeInfo>) {
        let request_id = self.next_request_id;
        self.next_request_id += 1;

        let seeds = self.routing.closest_live(&query.target_key(), K);
        let mut lookup = Lookup::new(query.clone(), seeds);
        lookup.set_clock(now);
        if let ResolveQuery::Capability(term) = &query {
            let mut local = ResolveResponse::empty(request_id);
            local.providers = self
                .store
                .providers_of(term, now)
                .into_iter()
                .cloned()
                .collect();
            lookup.on_response(&local);
        }
        let wave = lookup.next_wave();
        self.lookups.insert(request_id, lookup);
        (request_id, wave)
    }

    /// Feed a response into a lookup and get the next wave (empty when done).
    ///
    /// Does not check who sent the response; anything reading responses off the
    /// wire should use [`NameService::on_response_from`].
    pub fn on_response(&mut self, response: &ResolveResponse) -> Vec<NodeInfo> {
        self.learn_referrals(&response.closer);
        let Some(lookup) = self.lookups.get_mut(&response.request_id) else {
            return Vec::new();
        };
        let target = Self::name_target(lookup.query());
        Self::absorb_response_logs(
            &mut self.store,
            &mut self.succession,
            self.log_store.as_deref(),
            target,
            response,
        );
        let before = lookup.succession_refusals();
        lookup.on_response_with(response, self.store.logs());
        Self::count_lookup_refusals(&mut self.succession, before, lookup.succession_refusals());
        lookup.next_wave()
    }

    /// Like [`NameService::on_response`], for a response whose sender is known.
    ///
    /// Returns `None` (and learns nothing) when the response is unsolicited: no
    /// such lookup, or the sender was not asked or has already answered. That is
    /// what keeps one peer from counting more than once toward a lookup's
    /// quorum. Otherwise returns the next wave, empty when the lookup is done.
    ///
    /// `from` is taken at its word: it is an unauthenticated agent id. Anything
    /// reading envelopes off the wire must verify the sender first and use
    /// [`NameService::on_response_from_keys`] (as the mesh resolver does).
    pub fn on_response_from(
        &mut self,
        from: AgentId,
        response: &ResolveResponse,
    ) -> Option<Vec<NodeInfo>> {
        let keys = self.keys_for_agent(from);
        // Nothing here proves the sender, so nobody becomes verified by it.
        self.absorb_from_keys(&keys, response, false)
    }

    /// Every keyspace position this node has recorded for a mesh identity.
    ///
    /// An agent id is only a label: nothing ties it to a key except whoever told
    /// us the pairing (a hello or ack, a registration, or an unsigned referral).
    /// A caller that needs to know the sender must verify the envelope signature
    /// against one of these keys, not trust the label.
    pub fn keys_for_agent(&self, agent: AgentId) -> Vec<NameKey> {
        self.peers
            .iter()
            .filter(|(_, slot)| slot.agent == agent)
            .map(|(key, _)| *key)
            .collect()
    }

    /// Like [`NameService::on_response_from`], for a response whose sender has
    /// been *proven* to hold each of `keys` (the envelope verified against them).
    /// Only those keys can satisfy a pending request. An accepted response also
    /// makes each of `keys` a verified peer ([`NameService::is_verified`]).
    pub fn on_response_from_keys(
        &mut self,
        keys: &[NameKey],
        response: &ResolveResponse,
    ) -> Option<Vec<NodeInfo>> {
        self.absorb_from_keys(keys, response, true)
    }

    /// The body of [`NameService::on_response_from_keys`]; `proven` says whether
    /// the caller verified the sender against `keys`.
    fn absorb_from_keys(
        &mut self,
        keys: &[NameKey],
        response: &ResolveResponse,
        proven: bool,
    ) -> Option<Vec<NodeInfo>> {
        let lookup = self.lookups.get_mut(&response.request_id)?;
        if !lookup.would_accept(keys) {
            return None;
        }
        let target = Self::name_target(lookup.query());
        let fetch = !lookup.follow_referrals;
        let adopted_before = self.succession.logs_adopted;
        Self::absorb_response_logs(
            &mut self.store,
            &mut self.succession,
            self.log_store.as_deref(),
            target,
            response,
        );
        if fetch {
            self.succession.logs_fetched += self.succession.logs_adopted - adopted_before;
        }
        let before = lookup.succession_refusals();
        if !lookup.on_response_from_with(keys, response, self.store.logs()) {
            return None;
        }
        Self::count_lookup_refusals(&mut self.succession, before, lookup.succession_refusals());
        // The caller verified the response against these keys, and a request
        // went to one of them: this node has now seen each hold its key, so a
        // peer that was only referred is verified.
        if proven {
            for key in keys {
                if let Some(slot) = self.peers.get_mut(key) {
                    slot.verified = true;
                }
            }
        }
        if fetch {
            // Answered: the entry stays (it paces the next fetch for the name)
            // but no longer owns a lookup to abandon.
            if let Some(want) = target.and_then(|k| self.wants.names.get_mut(&k)) {
                if want.request_id == Some(response.request_id) {
                    want.request_id = None;
                }
            }
        } else {
            self.learn_referrals(&response.closer);
        }
        Some(
            self.lookups
                .get_mut(&response.request_id)
                .map(|l| l.next_wave())
                .unwrap_or_default(),
        )
    }

    /// Learn the keyspace peers a response mentioned, whatever it answered.
    /// Both spaces at once: a referral that only reached the routing table
    /// would leave the peer un-dialable and the walk would stall on it.
    ///
    /// These are referrals, not first-hand contacts: they may fill free
    /// routing slots but never displace or redirect a contact already known,
    /// and only peers the routing table kept get an identity mapping. The list
    /// is bounded first (see [`bound_referrals`]). Every peer learned here is
    /// unverified (see [`NameService::add_referred_peer`]).
    fn learn_referrals(&mut self, closer: &[KeyspacePeer]) {
        for peer in bound_referrals(closer) {
            self.add_referred_peer(peer.info, peer.agent_id);
        }
    }

    /// Requests a lookup has sent that are neither answered nor timed out; zero
    /// for an unknown lookup.
    pub fn lookup_in_flight(&self, request_id: u64) -> usize {
        self.lookups
            .get(&request_id)
            .map_or(0, |lookup| lookup.in_flight())
    }

    /// The outcome of a lookup, once it has one.
    pub fn lookup_outcome(&self, request_id: u64) -> Option<LookupOutcome> {
        self.lookups.get(&request_id)?.outcome()
    }

    /// The query a lookup is resolving — needed to build the request envelopes
    /// for each wave after the first.
    pub fn lookup_query(&self, request_id: u64) -> Option<ResolveQuery> {
        Some(self.lookups.get(&request_id)?.query().clone())
    }

    /// Ask a lookup for its next wave directly, without a response to absorb.
    /// Used when a wave could not be delivered and the walk must continue.
    pub fn next_wave(&mut self, request_id: u64) -> Vec<NodeInfo> {
        self.lookups
            .get_mut(&request_id)
            .map(|l| l.next_wave())
            .unwrap_or_default()
    }

    /// Record that a peer could not be reached, so the lookup stops waiting on
    /// it. The routing entry is soft-marked, not removed: it keeps its slot
    /// until a newcomer needs it in a full bucket (see
    /// [`RoutingTable::mark_unreachable`]) or the node is heard from again
    /// ([`NameService::add_peer`] clears the mark). While marked it is not
    /// offered to lookups, replica placement or referrals, and its mesh identity
    /// mapping is dropped, so it cannot be dialled; `prune_stale` still removes
    /// it if it never returns.
    pub fn mark_unreachable(&mut self, request_id: u64, node: &NameKey) {
        if let Some(lookup) = self.lookups.get_mut(&request_id) {
            lookup.on_timeout(node);
        }
        self.routing.mark_unreachable(node);
        self.peers.remove(node);
    }

    /// Drop a lookup's state without taking an outcome.
    pub fn abandon_lookup(&mut self, request_id: u64) -> bool {
        self.lookups.remove(&request_id).is_some()
    }

    /// Drop a finished lookup and take its outcome.
    pub fn finish_lookup(&mut self, request_id: u64) -> Option<LookupOutcome> {
        self.finish_lookup_counted(request_id).map(|(o, _)| o)
    }

    /// Like [`NameService::finish_lookup`], also reporting whether any peer
    /// answered. A `NotFound` with no answers means nobody could be asked.
    pub fn finish_lookup_counted(&mut self, request_id: u64) -> Option<(LookupOutcome, bool)> {
        let lookup = self.lookups.get(&request_id)?;
        let outcome = lookup.outcome()?;
        let answered = lookup.answered() > 0;
        self.lookups.remove(&request_id);
        Some((outcome, answered))
    }

    /// Lookups still in flight.
    pub fn active_lookups(&self) -> usize {
        self.lookups.len()
    }

    /// Drop expired records.
    pub fn sweep(&mut self, now: u64) -> usize {
        self.expire_log_wants(now);
        let swept = self.store.sweep_expired(now);
        self.forget_dropped();
        swept
    }

    /// Whether this node is among the K closest to a key, i.e. whether it is
    /// one of the nodes responsible for storing that record.
    pub fn is_responsible_for(&self, key: &NameKey) -> bool {
        let closer = self
            .routing
            .closest(key, K)
            .into_iter()
            .filter(|n| n.id.distance(key) < self.local_key.distance(key))
            .count();
        closer < K
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use spine_name::Endpoint;

    fn record(seed: u8, seq: u64, now: u64, caps: &[&str]) -> NameRecord {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let name = SpineUri::did(key.verifying_key().to_bytes());
        let mut rec = NameRecord::new(name, seq, now)
            .unwrap()
            .with_ttl(3600)
            .with_endpoint(Endpoint::new("tcp", format!("10.0.0.{seed}:9440")));
        for c in caps {
            rec = rec.with_capability(*c);
        }
        rec.sign(&key).unwrap();
        rec
    }

    fn node(seed: u8) -> NodeInfo {
        NodeInfo::new(
            NameKey::of(&[seed]),
            vec![format!("10.0.0.{seed}:9440")],
            100,
        )
    }

    /// A stable mesh identity per seed, so a test peer is addressable.
    fn agent(seed: u8) -> AgentId {
        AgentId(uuid::Uuid::from_u128(seed as u128))
    }

    /// The same node, paired with the mesh identity a referral has to carry.
    fn peer(seed: u8) -> KeyspacePeer {
        KeyspacePeer::new(node(seed), agent(seed))
    }

    #[test]
    fn capability_queries_route_to_a_stable_point_in_the_keyspace() {
        let a = ResolveQuery::Capability("web.search".into());
        let b = ResolveQuery::Capability("WEB.SEARCH".into());
        assert_eq!(
            a.target_key(),
            b.target_key(),
            "case must not split the key"
        );
        assert_ne!(
            a.target_key(),
            ResolveQuery::Capability("web.crawl".into()).target_key()
        );
    }

    #[test]
    fn a_node_answers_from_its_own_store() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        let rec = record(1, 1, 1_000, &["web.search"]);
        svc.publish(rec.clone(), 1_000).unwrap();

        let req = ResolveRequest {
            request_id: 7,
            query: ResolveQuery::Name(rec.name.clone()),
        };
        let resp = svc.handle_request(&req, 1_000);
        assert_eq!(resp.request_id, 7);
        assert_eq!(resp.record, Some(rec));
        assert!(resp.is_answer());
    }

    #[test]
    fn a_node_answers_capability_queries_without_a_central_index() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.publish(record(1, 1, 1_000, &["web.search"]), 1_000)
            .unwrap();
        svc.publish(record(2, 1, 1_000, &["web.search"]), 1_000)
            .unwrap();
        svc.publish(record(3, 1, 1_000, &["data.analyze"]), 1_000)
            .unwrap();

        let resp = svc.handle_request(
            &ResolveRequest {
                request_id: 1,
                query: ResolveQuery::Capability("web.search".into()),
            },
            1_000,
        );
        assert_eq!(resp.providers.len(), 2);
        assert!(resp.is_answer());
    }

    #[test]
    fn a_node_that_lacks_the_answer_returns_only_strictly_closer_peers() {
        let local = NameKey::from_bytes([0xFFu8; 32]);
        let mut svc = NameService::new(local);
        for seed in 1..=30u8 {
            svc.add_peer(node(seed), agent(seed));
        }
        let wanted = SpineUri::did([1u8; 32]);
        let resp = svc.handle_request(
            &ResolveRequest {
                request_id: 1,
                query: ResolveQuery::Name(wanted.clone()),
            },
            1_000,
        );

        assert!(resp.record.is_none());
        assert!(!resp.closer.is_empty(), "a referral must be offered");
        let target = wanted.key();
        for n in &resp.closer {
            assert!(
                n.info.id.distance(&target) < local.distance(&target),
                "returning a non-closer node would stall the walk"
            );
        }
    }

    #[test]
    fn expired_records_are_not_served() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        let key = SigningKey::from_bytes(&[1u8; 32]);
        let mut rec = record(1, 1, 1_000, &[]).with_ttl(60);
        rec.sign(&key).unwrap();
        let name = rec.name.clone();
        svc.publish(rec, 1_000).unwrap();

        let req = ResolveRequest {
            request_id: 1,
            query: ResolveQuery::Name(name),
        };
        assert!(svc.handle_request(&req, 1_030).record.is_some());
        assert!(svc.handle_request(&req, 1_100).record.is_none());
    }

    #[test]
    fn a_lookup_with_no_peers_terminates_immediately_as_not_found() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        let (id, wave) = svc.start_lookup(ResolveQuery::Name(SpineUri::did([1u8; 32])));
        assert!(wave.is_empty());
        assert_eq!(svc.lookup_outcome(id), Some(LookupOutcome::NotFound));
    }

    #[test]
    fn a_lookup_queries_the_closest_peers_first_and_at_most_alpha() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        for seed in 1..=30u8 {
            svc.add_node(node(seed));
        }
        let target = SpineUri::did([1u8; 32]);
        let (_, wave) = svc.start_lookup(ResolveQuery::Name(target.clone()));
        assert_eq!(wave.len(), ALPHA);

        let key = target.key();
        for pair in wave.windows(2) {
            assert!(pair[0].id.distance(&key) <= pair[1].id.distance(&key));
        }
    }

    #[test]
    fn a_valid_record_completes_the_lookup_once_a_quorum_has_answered() {
        // Changed from "the first valid record ends it": a single answer can be
        // a stale record, so the lookup now waits for QUORUM peers.
        let mut svc = NameService::new(NameKey::of(b"local"));
        for seed in 1..=10u8 {
            svc.add_node(node(seed));
        }
        let rec = record(1, 1, 1_000, &[]);
        let (id, wave) = svc.start_lookup(ResolveQuery::Name(rec.name.clone()));
        assert!(!wave.is_empty());

        let answer = ResolveResponse {
            request_id: id,
            record: Some(rec.clone()),
            providers: vec![],
            closer: vec![],
            logs: vec![],
        };
        for _ in 0..(QUORUM - 1) {
            svc.on_response(&answer);
            assert!(
                svc.lookup_outcome(id).is_none(),
                "fewer than QUORUM answers must not end the lookup"
            );
        }
        let next = svc.on_response(&answer);
        assert!(next.is_empty(), "a settled lookup issues no more waves");
        assert_eq!(
            svc.finish_lookup(id),
            Some(LookupOutcome::Found(Box::new(rec)))
        );
        assert_eq!(svc.active_lookups(), 0);
    }

    #[test]
    fn a_forged_record_cannot_satisfy_a_lookup() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.add_node(node(1));
        let mut forged = record(1, 1, 1_000, &[]);
        forged.capabilities.push("admin".into()); // breaks the signature
        let name = forged.name.clone();

        let (id, _) = svc.start_lookup(ResolveQuery::Name(name));
        svc.on_response(&ResolveResponse {
            request_id: id,
            record: Some(forged),
            providers: vec![],
            closer: vec![],
            logs: vec![],
        });
        assert_ne!(
            svc.lookup_outcome(id),
            Some(LookupOutcome::Found(Box::new(record(1, 1, 1_000, &[]))))
        );
        // It either keeps walking or reports NotFound — never accepts the forgery.
        if let Some(outcome) = svc.lookup_outcome(id) {
            assert_eq!(outcome, LookupOutcome::NotFound);
        }
    }

    #[test]
    fn a_peer_cannot_redirect_a_lookup_with_a_valid_record_for_a_different_name() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.add_node(node(1));
        let wanted = record(1, 1, 1_000, &[]);
        let other = record(2, 1, 1_000, &[]); // correctly signed, wrong name

        let (id, _) = svc.start_lookup(ResolveQuery::Name(wanted.name.clone()));
        svc.on_response(&ResolveResponse {
            request_id: id,
            record: Some(other),
            providers: vec![],
            closer: vec![],
            logs: vec![],
        });
        if let Some(outcome) = svc.lookup_outcome(id) {
            assert_eq!(
                outcome,
                LookupOutcome::NotFound,
                "wrong-name record ignored"
            );
        }
    }

    #[test]
    fn a_later_version_of_a_record_wins_during_a_lookup() {
        let mut lookup = Lookup::new(
            ResolveQuery::Name(record(1, 1, 1_000, &[]).name.clone()),
            vec![node(1)],
        );
        lookup.next_wave();
        lookup.on_response(&ResolveResponse {
            request_id: 1,
            record: Some(record(1, 1, 1_000, &[])),
            providers: vec![],
            closer: vec![],
            logs: vec![],
        });
        lookup.on_response(&ResolveResponse {
            request_id: 1,
            record: Some(record(1, 5, 1_000, &[])),
            providers: vec![],
            closer: vec![],
            logs: vec![],
        });
        match lookup.outcome().unwrap() {
            LookupOutcome::Found(r) => assert_eq!(r.seq, 5),
            other => panic!("expected Found, got {other:?}"),
        }
    }

    #[test]
    fn capability_lookups_accumulate_providers_and_deduplicate() {
        let mut lookup = Lookup::new(
            ResolveQuery::Capability("web.search".into()),
            vec![node(1), node(2)],
        );
        lookup.next_wave();
        let a = record(1, 1, 1_000, &["web.search"]);
        let b = record(2, 1, 1_000, &["web.search"]);

        lookup.on_response(&ResolveResponse {
            request_id: 1,
            record: None,
            providers: vec![a.clone(), b.clone()],
            closer: vec![],
            logs: vec![],
        });
        // The same providers arriving from a second peer must not double-count.
        lookup.on_response(&ResolveResponse {
            request_id: 1,
            record: None,
            providers: vec![a, b],
            closer: vec![],
            logs: vec![],
        });
        assert_eq!(lookup.providers.len(), 2);
    }

    #[test]
    fn a_provider_lacking_the_capability_is_not_collected() {
        let mut lookup = Lookup::new(ResolveQuery::Capability("web.search".into()), vec![node(1)]);
        lookup.next_wave();
        lookup.on_response(&ResolveResponse {
            request_id: 1,
            record: None,
            providers: vec![record(1, 1, 1_000, &["data.analyze"])],
            closer: vec![],
            logs: vec![],
        });
        assert!(lookup.providers.is_empty());
    }

    #[test]
    fn a_node_is_never_queried_twice() {
        let mut lookup = Lookup::new(ResolveQuery::Name(SpineUri::did([1u8; 32])), vec![node(1)]);
        let first = lookup.next_wave();
        assert_eq!(first.len(), 1);

        // The peer answers by re-advertising itself — a classic way to loop.
        lookup.on_response(&ResolveResponse {
            request_id: 1,
            record: None,
            providers: vec![],
            closer: vec![peer(1)],
            logs: vec![],
        });
        assert!(
            lookup.next_wave().is_empty(),
            "re-offering a queried node must not produce a new wave"
        );
        assert_eq!(lookup.queried_count(), 1);
    }

    #[test]
    fn a_lookup_terminates_even_when_peers_never_get_closer() {
        // Adversarial: every peer answers with fresh, useless nodes, forever.
        let mut lookup = Lookup::new(ResolveQuery::Name(SpineUri::did([1u8; 32])), vec![node(1)]);
        let mut waves = 0;
        let mut seed = 100u8;

        while !lookup.is_done() {
            let wave = lookup.next_wave();
            if wave.is_empty() && lookup.in_flight() == 0 {
                break;
            }
            if !wave.is_empty() {
                waves += 1;
                assert!(waves <= MAX_ROUNDS, "lookup failed to terminate");
            }
            // Every node that was asked answers — so `in_flight` always drains
            // and the walk can only be ended by running out of candidates or by
            // the round cap, never by a lost response.
            for _ in 0..wave.len().max(1) {
                if lookup.in_flight() == 0 {
                    break;
                }
                let fresh: Vec<KeyspacePeer> = (0..3)
                    .map(|_| {
                        seed = seed.wrapping_add(1);
                        peer(seed)
                    })
                    .collect();
                lookup.on_response(&ResolveResponse {
                    request_id: 1,
                    record: None,
                    providers: vec![],
                    closer: fresh,
                    logs: vec![],
                });
            }
        }

        assert!(
            lookup.is_done(),
            "an adversarial peer must not stall a lookup"
        );
        assert_eq!(lookup.outcome(), Some(LookupOutcome::NotFound));
        assert_eq!(lookup.in_flight(), 0, "no request left dangling");
    }

    #[test]
    fn a_lookup_waits_for_peers_still_in_flight_before_declaring_itself_done() {
        // Regression: a capability query used to settle the instant its
        // shortlist ran dry, discarding answers from peers still outstanding —
        // silently truncating the result to whatever the fastest peer knew.
        let mut lookup = Lookup::new(
            ResolveQuery::Capability("web.search".into()),
            vec![node(1), node(2)],
        );
        let wave = lookup.next_wave();
        assert_eq!(wave.len(), 2);
        assert_eq!(lookup.in_flight(), 2);

        // First peer answers. The shortlist is now empty, but one peer is still
        // outstanding, so the lookup must NOT be finished.
        lookup.on_response(&ResolveResponse {
            request_id: 1,
            record: None,
            providers: vec![record(1, 1, 1_000, &["web.search"])],
            closer: vec![],
            logs: vec![],
        });
        assert!(lookup.next_wave().is_empty());
        assert_eq!(lookup.in_flight(), 1);
        assert!(
            !lookup.is_done(),
            "must not settle while a peer is outstanding"
        );

        // Second peer answers; now it is genuinely done, with both providers.
        lookup.on_response(&ResolveResponse {
            request_id: 1,
            record: None,
            providers: vec![record(2, 1, 1_000, &["web.search"])],
            closer: vec![],
            logs: vec![],
        });
        assert!(lookup.next_wave().is_empty());
        assert!(lookup.is_done());
        match lookup.outcome().unwrap() {
            LookupOutcome::Providers(p) => assert_eq!(p.len(), 2, "no answer was dropped"),
            other => panic!("expected Providers, got {other:?}"),
        }
    }

    #[test]
    fn a_lookup_reports_whether_any_peer_answered() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.add_node(node(1));
        let (id, wave) = svc.start_lookup(ResolveQuery::Name(SpineUri::did([1u8; 32])));
        assert_eq!(wave.len(), 1);
        svc.mark_unreachable(id, &wave[0].id);
        assert!(svc.next_wave(id).is_empty());
        assert_eq!(svc.node_count(), 1, "the entry stays, soft-marked");
        let (again, wave) = svc.start_lookup(ResolveQuery::Name(SpineUri::did([1u8; 32])));
        assert!(wave.is_empty(), "a marked node is not dialled first");
        svc.abandon_lookup(again);
        assert_eq!(
            svc.finish_lookup_counted(id),
            Some((LookupOutcome::NotFound, false)),
            "nobody answered: nothing was learned"
        );

        svc.add_node(node(2));
        let (id, wave) = svc.start_lookup(ResolveQuery::Name(SpineUri::did([1u8; 32])));
        assert_eq!(wave.len(), 1);
        svc.on_response(&ResolveResponse {
            request_id: id,
            record: None,
            providers: vec![],
            closer: vec![],
            logs: vec![],
        });
        assert_eq!(
            svc.finish_lookup_counted(id),
            Some((LookupOutcome::NotFound, true)),
            "a peer answered without the record: absence is confirmed"
        );
    }

    #[test]
    fn an_unreachable_peer_releases_its_in_flight_slot() {
        let mut lookup = Lookup::new(ResolveQuery::Name(SpineUri::did([1u8; 32])), vec![node(1)]);
        lookup.next_wave();
        assert_eq!(lookup.in_flight(), 1);

        lookup.on_timeout(&node(1).id);
        assert_eq!(lookup.in_flight(), 0);
        // With nothing outstanding and nothing left to try, it settles.
        assert!(lookup.next_wave().is_empty());
        assert!(lookup.is_done());
        assert_eq!(lookup.outcome(), Some(LookupOutcome::NotFound));
    }

    #[test]
    fn a_locally_held_record_answers_without_starting_a_lookup() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        let rec = record(1, 1, 1_000, &["web.search"]);
        svc.publish(rec.clone(), 1_000).unwrap();

        assert_eq!(
            svc.resolve_locally(&ResolveQuery::Name(rec.name.clone()), 1_000),
            Some(LookupOutcome::Found(Box::new(rec)))
        );
        // An empty local index is not an answer — the mesh may know more.
        assert_eq!(
            svc.resolve_locally(&ResolveQuery::Capability("nothing".into()), 1_000),
            None
        );
        // Nor is a stale one.
        assert_eq!(
            svc.resolve_locally(&ResolveQuery::Capability("web.search".into()), 999_999),
            None
        );
    }

    #[test]
    fn a_timeout_removes_a_peer_from_consideration() {
        let mut lookup = Lookup::new(
            ResolveQuery::Name(SpineUri::did([1u8; 32])),
            vec![node(1), node(2)],
        );
        lookup.next_wave();
        lookup.on_timeout(&node(1).id);
        assert!(!lookup.shortlist.iter().any(|n| n.id == node(1).id));
    }

    #[test]
    fn responses_teach_the_routing_table_even_when_they_do_not_answer() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.add_node(node(1));
        let (id, _) = svc.start_lookup(ResolveQuery::Name(SpineUri::did([1u8; 32])));
        assert_eq!(svc.node_count(), 1);

        svc.on_response(&ResolveResponse {
            request_id: id,
            record: None,
            providers: vec![],
            closer: vec![peer(2), peer(3)],
            logs: vec![],
        });
        assert_eq!(svc.node_count(), 3, "the mesh learns from every exchange");
        assert_eq!(
            svc.addressable_peers(),
            2,
            "a referral must arrive dialable, not merely positioned"
        );
    }

    #[test]
    fn a_response_to_an_unknown_request_is_ignored_safely() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        let next = svc.on_response(&ResolveResponse::empty(999));
        assert!(next.is_empty());
    }

    #[test]
    fn responsibility_narrows_as_the_neighbourhood_fills() {
        let mut svc = NameService::new(NameKey::from_bytes([0u8; 32]));
        let key = NameKey::from_bytes([0xFFu8; 32]);
        // With no peers, this node is trivially responsible.
        assert!(svc.is_responsible_for(&key));

        // Surround the key with K closer nodes; responsibility passes to them.
        for i in 0..(K as u16 + 5) {
            let mut bytes = [0xFFu8; 32];
            bytes[31] = i as u8;
            svc.add_node(NodeInfo::new(NameKey::from_bytes(bytes), vec![], 100));
        }
        assert!(!svc.is_responsible_for(&key));
    }

    #[test]
    fn a_mesh_node_places_itself_in_the_keyspace_by_its_signing_key() {
        use crate::identity::SigningIdentity;
        use crate::mesh::{MeshConfig, MeshNode};

        let identity = SigningIdentity::from_seed("resolver", [3u8; 32]);
        let expected = *identity.public_key();
        let node = MeshNode::new(identity, MeshConfig::default());

        assert_eq!(node.name_key(), NameKey::from_bytes(expected));
        let info = node.as_name_node(vec!["10.0.0.9:9440".into()], 500);
        assert_eq!(info.id, node.name_key());
        assert_eq!(info.last_seen, 500);
    }

    #[test]
    fn name_traffic_travels_as_signed_mesh_envelopes() {
        use crate::identity::SigningIdentity;
        use crate::mesh::{MeshConfig, MeshNode, MeshPayload, MeshTarget};

        let node = MeshNode::new(
            SigningIdentity::from_seed("publisher", [4u8; 32]),
            MeshConfig::default(),
        );
        let rec = record(1, 1, 1_000, &["web.search"]);

        let envelope = node.announce_name(rec.clone()).unwrap();
        assert_eq!(envelope.to, MeshTarget::Broadcast);
        match &envelope.payload {
            MeshPayload::NameAnnounce(a) => assert_eq!(a.record, rec),
            other => panic!("expected NameAnnounce, got {other:?}"),
        }

        // A request and its answer are ordinary addressed envelopes.
        let peer = *node.agent_id();
        let req = node
            .name_resolve_request(peer, 42, ResolveQuery::Capability("web.search".into()))
            .unwrap();
        assert_eq!(req.to, MeshTarget::Agent(peer));
        match &req.payload {
            MeshPayload::NameResolveRequest(r) => assert_eq!(r.request_id, 42),
            other => panic!("expected NameResolveRequest, got {other:?}"),
        }

        let resp = node
            .name_resolve_response(peer, ResolveResponse::empty(42))
            .unwrap();
        assert!(matches!(resp.payload, MeshPayload::NameResolveResponse(_)));
    }

    #[test]
    fn an_unverifiable_record_cannot_be_announced_to_the_mesh() {
        use crate::identity::SigningIdentity;
        use crate::mesh::{MeshConfig, MeshNode};

        let node = MeshNode::new(
            SigningIdentity::from_seed("publisher", [5u8; 32]),
            MeshConfig::default(),
        );
        let mut forged = record(1, 1, 1_000, &[]);
        forged.capabilities.push("admin".into());

        assert!(
            node.announce_name(forged).is_err(),
            "the mesh must not carry a record that does not verify"
        );
    }

    /// The end-to-end proof: three nodes, none of which knows where a record
    /// lives, converge on it by walking the keyspace.
    #[test]
    fn a_lookup_converges_across_a_simulated_mesh() {
        let holder_key = NameKey::of(b"holder");
        let middle_key = NameKey::of(b"middle");
        let seeker_key = NameKey::of(b"seeker");

        let rec = record(1, 1, 1_000, &["web.search"]);

        // The holder stores the record.
        let mut holder = NameService::new(holder_key);
        holder.publish(rec.clone(), 1_000).unwrap();

        // The middle node knows the holder but not the record.
        let mut middle = NameService::new(middle_key);
        middle.add_node(NodeInfo::new(holder_key, vec!["holder:1".into()], 100));

        // The seeker knows only the middle node.
        let mut seeker = NameService::new(seeker_key);
        seeker.add_node(NodeInfo::new(middle_key, vec!["middle:1".into()], 100));

        let (id, wave) = seeker.start_lookup(ResolveQuery::Name(rec.name.clone()));
        assert_eq!(wave.len(), 1);
        assert_eq!(wave[0].id, middle_key);

        // Hop 1: ask the middle node, which points at the holder.
        let mut resp = middle.handle_request(
            &ResolveRequest {
                request_id: id,
                query: ResolveQuery::Name(rec.name.clone()),
            },
            1_000,
        );
        assert!(resp.record.is_none());
        // Force the referral even if the holder is not numerically closer: the
        // point under test is that the seeker follows referrals it is given.
        resp.closer = vec![KeyspacePeer::new(
            NodeInfo::new(holder_key, vec!["holder:1".into()], 100),
            agent(9),
        )];

        let wave = seeker.on_response(&resp);
        assert_eq!(wave.len(), 1, "the seeker follows the referral");
        assert_eq!(wave[0].id, holder_key);

        // Hop 2: the holder answers.
        let resp = holder.handle_request(
            &ResolveRequest {
                request_id: id,
                query: ResolveQuery::Name(rec.name.clone()),
            },
            1_000,
        );
        assert_eq!(resp.record.as_ref(), Some(&rec));
        seeker.on_response(&resp);

        assert_eq!(
            seeker.finish_lookup(id),
            Some(LookupOutcome::Found(Box::new(rec))),
            "the seeker resolved a name it had never seen, from a node it had never met"
        );
    }

    /// A node query has no answer to stop on, so a peer volunteering a record
    /// must not be able to end the walk early. Storing a record depends on this:
    /// a walk cut short reports a neighbourhood it never reached.
    #[test]
    fn a_node_query_is_not_satisfied_by_a_record() {
        let target = NameKey::of(b"somewhere");
        let mut lookup = Lookup::new(ResolveQuery::Node(target), vec![node(1), node(2)]);
        let wave = lookup.next_wave();
        assert!(!wave.is_empty());

        let mut response = ResolveResponse::empty(1);
        response.record = Some(record(9, 1, 100, &[]));
        lookup.on_response(&response);

        assert!(
            !lookup.is_done(),
            "a record is not an answer to a node query"
        );
        assert!(lookup.outcome().is_none());
    }

    /// The result of a node query is the converged shortlist, nearest-first.
    #[test]
    fn a_node_query_returns_the_closest_peers_it_found() {
        let target = NameKey::of(b"somewhere");
        let mut lookup = Lookup::new(ResolveQuery::Node(target), vec![node(1), node(2)]);

        // Query and time out both seeds, so the walk runs itself out.
        while !lookup.next_wave().is_empty() {}
        lookup.on_timeout(&node(1).id);
        lookup.on_timeout(&node(2).id);
        while !lookup.next_wave().is_empty() {}

        match lookup.outcome() {
            Some(LookupOutcome::Closest(_)) => {}
            other => panic!("expected a closest-peers outcome, got {other:?}"),
        }
    }

    /// Replicas go to peers that can be reached. A peer with no mesh identity
    /// cannot be sent to, and one of them is this node itself.
    #[test]
    fn closest_peers_skips_this_node_and_anything_unaddressable() {
        let mut service = NameService::new(NameKey::of(&[1]));
        service.add_peer(node(2), agent(2));
        // Known in the keyspace, but nothing can address it.
        service.add_node(node(3));

        let peers = service.closest_peers(&NameKey::of(b"target"), K);
        assert_eq!(peers.len(), 1, "only the addressable peer: {peers:?}");
        assert_eq!(peers[0].key(), node(2).id);
    }

    /// Maintenance walks the keyspace once per record it re-offers, so it must
    /// only iterate records this node is actually one of the holders for. A copy
    /// held while K nearer nodes exist is one no lookup will route to; re-offering
    /// it spends a walk telling the rightful holders what they already have.
    #[test]
    fn maintenance_skips_records_this_node_is_not_responsible_for() {
        // A node at one end of the keyspace, with K peers that all sit nearer
        // the record's key than it does.
        let rec = record(4, 1, 1_000, &[]);
        let target = rec.name.key();

        let mut service = NameService::new(NameKey::of(b"far away"));
        service.publish(rec.clone(), 1_000).unwrap();
        assert_eq!(
            service.records_to_maintain(1_000).len(),
            1,
            "with no peers, this node is trivially among the closest"
        );

        for i in 0..K as u8 {
            // Keys derived from the target itself, so each is nearer to it than
            // an unrelated local key is.
            let mut bytes = *target.as_bytes();
            bytes[31] ^= i;
            let nearer = NodeInfo::new(NameKey::from_bytes(bytes), vec![], 100);
            service.add_peer(nearer, agent(i));
        }

        assert!(
            service.records_to_maintain(1_000).is_empty(),
            "K nearer nodes exist, so this copy is not this node's to keep alive"
        );
    }

    /// A node's own publication is unconditional — it must be able to serve the
    /// names it publishes whether or not it happens to sit near their keys — but
    /// an announcement from the network is not. Minting a `did:` name costs one
    /// keygen, so "the signature verified" is no reason to spend memory.
    #[test]
    fn an_announcement_for_a_distant_key_is_declined_but_our_own_publication_is_not() {
        let rec = record(4, 1, 1_000, &[]);
        let target = rec.name.key();

        let mut service = NameService::new(NameKey::of(b"far from that key"));

        // Fill the neighbourhood around the record's key with nearer nodes, so
        // this node is demonstrably not one of the K closest to it.
        for i in 0..K as u8 {
            let mut bytes = *target.as_bytes();
            bytes[31] ^= i;
            service.add_peer(
                NodeInfo::new(NameKey::from_bytes(bytes), vec![], 100),
                agent(i),
            );
        }

        assert_eq!(
            service.accept_announcement(rec.clone(), 1_000).unwrap(),
            spine_name::PutOutcome::Rejected,
            "a record belonging elsewhere in the keyspace is not this node's to hold"
        );
        assert_eq!(service.record_count(), 0);

        // The same record, published by this node rather than announced to it.
        assert_eq!(
            service.publish(rec, 1_000).unwrap(),
            spine_name::PutOutcome::Inserted,
            "a node must be able to serve what it publishes, wherever it sits"
        );
        assert_eq!(service.record_count(), 1);
    }

    /// The admission cost at the service: a capability record without a valid
    /// stamp is neither stored nor re-announced whether it is announced to the
    /// node or published by it; a record with no capability is never asked for
    /// one; with no requirement set a stamp is not looked at.
    #[test]
    fn the_admission_cost_gates_what_the_service_stores() {
        use spine_name::{AdmissionError, AdmissionPolicy, AdmissionStamp, NameError};
        let policy = Arc::new(AdmissionPolicy::new(1).unwrap());
        let mut service = NameService::new(NameKey::of(b"admitting"));
        service.set_admission(policy.clone());

        let bare = record(1, 1, 1_000, &["web.search"]);
        assert_eq!(
            service.accept_announcement(bare.clone(), 1_000),
            Err(NameError::Admission(AdmissionError::Missing))
        );
        assert_eq!(
            service.publish(bare.clone(), 1_000),
            Err(NameError::Admission(AdmissionError::Missing))
        );
        assert_eq!(service.record_count(), 0);

        // A malformed stamp is refused before any evaluation.
        let key = SigningKey::from_bytes(&[1; 32]);
        let mut junk = record(1, 1, 1_000, &["web.search"]).with_meta("spine.pow", "v1:0:ZZ");
        junk.sign(&key).unwrap();
        assert!(matches!(
            service.accept_announcement(junk, 1_000),
            Err(NameError::Admission(AdmissionError::Malformed(_)))
        ));
        assert_eq!(policy.counts().evaluations, 0);

        // No capability, no stamp asked for.
        service
            .accept_announcement(record(2, 1, 1_000, &[]), 1_000)
            .unwrap();
        assert_eq!(service.record_count(), 1);

        // Mined for this key and epoch 0 (the epoch of `now` = 1_000): stored.
        let own = key.verifying_key().to_bytes();
        let mine = AdmissionStamp::mine(&own, 0, 1, 1 << 8).unwrap();
        let mut stamped = mine.attach(record(1, 2, 1_000, &["web.search"]));
        stamped.sign(&key).unwrap();
        assert!(service.accept_announcement(stamped.clone(), 1_000).is_ok());
        assert_eq!(service.held(&stamped.name), Some(&stamped));

        // A service with no requirement looks at no stamp.
        let mut open = NameService::new(NameKey::of(b"open"));
        assert_eq!(
            open.accept_announcement(bare, 1_000).unwrap(),
            spine_name::PutOutcome::Inserted
        );
    }

    /// A node's own publication is refused, with the capacity error, when its
    /// own store is full and the record is the furthest from home: it would
    /// otherwise be reported published and not held. A record that updates or
    /// is superseded is answered as before.
    #[test]
    fn publishing_a_record_the_own_store_refuses_is_a_capacity_error() {
        let home = NameKey::of(b"capacity home");
        let mut seeds: Vec<u8> = (1..=6).collect();
        seeds.sort_by_key(|s| home.distance(&record(*s, 1, 1_000, &[]).name.key()));
        let near = record(seeds[0], 1, 1_000, &[]);
        let far = record(seeds[5], 1, 1_000, &[]);

        let mut service = NameService::with_store_capacity(home, 1);
        assert_eq!(
            service.publish(near.clone(), 1_000).unwrap(),
            spine_name::PutOutcome::Inserted
        );
        assert_eq!(
            service.publish(far, 1_000),
            Err(spine_name::NameError::Capacity)
        );
        assert_eq!(service.record_count(), 1);

        // Update and supersession are not capacity questions.
        let newer = record(seeds[0], 2, 1_000, &[]);
        assert_eq!(
            service.publish(newer, 1_000).unwrap(),
            spine_name::PutOutcome::Updated
        );
        assert_eq!(
            service.publish(near, 1_000).unwrap(),
            spine_name::PutOutcome::Superseded
        );
    }

    /// A record is also placed near the keys of the capabilities it advertises,
    /// so a node near a capability key must accept it even when it is far from
    /// the record's name key, and must index it for capability queries.
    #[test]
    fn an_announcement_is_accepted_near_a_capability_key() {
        let rec = record(4, 1, 1_000, &["web.search"]);
        let target = rec.name.key();

        // The local node sits right next to the capability key, and K peers sit
        // right next to the name key: it is responsible for the former only.
        let mut local = *capability_key("web.search").as_bytes();
        local[31] ^= 1;
        let mut service = NameService::new(NameKey::from_bytes(local));
        for i in 0..K as u8 {
            let mut bytes = *target.as_bytes();
            bytes[31] ^= i;
            service.add_peer(
                NodeInfo::new(NameKey::from_bytes(bytes), vec![], 100),
                agent(i),
            );
        }
        assert!(!service.is_responsible_for(&target));

        assert_eq!(
            service.accept_announcement(rec.clone(), 1_000).unwrap(),
            spine_name::PutOutcome::Inserted,
        );
        assert_eq!(
            service.resolve_locally(&ResolveQuery::Capability("web.search".into()), 1_000),
            Some(LookupOutcome::Providers(vec![rec])),
            "the capability index must answer for the placed record"
        );
    }

    #[test]
    fn capability_placement_is_sorted_deduplicated_and_capped() {
        let caps: Vec<String> = (0..20).map(|i| format!("cap{i:02}")).collect();
        let refs: Vec<&str> = caps.iter().map(|s| s.as_str()).collect();
        let mut rec = record(5, 1, 1_000, &refs);
        rec.capabilities.push("CAP00".into());

        let keys = capability_placement_keys(&rec);
        assert_eq!(keys.len(), MAX_CAPABILITY_KEYS);
        assert_eq!(keys[0], capability_key("cap00"));
        assert_eq!(keys[MAX_CAPABILITY_KEYS - 1], capability_key("cap07"));
    }

    #[test]
    fn the_peer_registry_stays_within_its_bound_and_evicts_the_least_recently_seen() {
        let mut service = NameService::new(NameKey::of(b"registry"));
        let key = |i: usize| NameKey::of(&(i as u64).to_le_bytes());
        for i in 0..MAX_PEERS + 50 {
            service.add_peer(NodeInfo::new(key(i), vec![], 100), AgentId::new());
            assert!(service.addressable_peers() <= MAX_PEERS);
        }
        assert_eq!(service.addressable_peers(), MAX_PEERS);
        // The oldest were evicted, the newest kept.
        assert!(service.agent_for(&key(0)).is_none());
        assert!(service.agent_for(&key(49)).is_none());
        assert!(service.agent_for(&key(MAX_PEERS + 49)).is_some());
        // Evicted peers are gone from the routing table too.
        assert!(service.node_count() <= MAX_PEERS);
    }

    #[test]
    fn refreshing_a_peer_protects_it_from_eviction() {
        let mut service = NameService::new(NameKey::of(b"registry"));
        let key = |i: usize| NameKey::of(&(i as u64).to_le_bytes());
        let first = AgentId::new();
        service.add_peer(NodeInfo::new(key(0), vec![], 100), first);
        for i in 1..MAX_PEERS {
            service.add_peer(NodeInfo::new(key(i), vec![], 100), AgentId::new());
        }
        // Touch the oldest, then overflow by one: the next-oldest goes instead.
        service.add_peer(NodeInfo::new(key(0), vec![], 200), first);
        service.add_peer(NodeInfo::new(key(MAX_PEERS), vec![], 100), AgentId::new());
        assert_eq!(service.agent_for(&key(0)), Some(first));
        assert!(service.agent_for(&key(1)).is_none());
        assert_eq!(service.addressable_peers(), MAX_PEERS);
    }

    #[test]
    fn a_referred_peer_is_dialable_but_unverified_and_is_not_offered_on() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.add_peer(node(1), agent(1));
        assert!(svc.add_referred_peer(node(2), agent(2)));
        assert!(svc.is_verified(&node(1).id));
        assert!(!svc.is_verified(&node(2).id));
        assert_eq!(svc.agent_for(&node(2).id), Some(agent(2)), "dialable");
        assert_eq!(svc.verified_peers(), 1);

        // Neither a hello's answer nor a resolve answer carries it.
        let offered: Vec<NameKey> = svc
            .peers_for_newcomer(&NameKey::of(b"newcomer"))
            .iter()
            .map(|p| p.key())
            .collect();
        assert_eq!(offered, vec![node(1).id]);
        let ask = ResolveRequest {
            request_id: 1,
            query: ResolveQuery::Node(node(2).id),
        };
        let answer = svc.handle_request(&ask, 1_000);
        assert!(
            answer.closer.iter().all(|p| p.key() != node(2).id),
            "an unverified peer was passed on: {:?}",
            answer.closer
        );

        // Once verified it is offered, nearest first.
        assert!(svc.mark_verified(&node(2).id));
        let answer = svc.handle_request(&ask, 1_000);
        assert_eq!(answer.closer.first().map(|p| p.key()), Some(node(2).id));
        assert!(!svc.mark_verified(&node(9).id), "an unknown peer");
    }

    #[test]
    fn only_a_proven_answer_verifies_a_referred_peer() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.add_referred_peer(node(2), agent(2));
        let query = ResolveQuery::Node(NameKey::of(b"somewhere"));

        // An answer attributed by label alone proves nothing.
        let (id, wave) = svc.start_lookup(query.clone());
        assert_eq!(wave.len(), 1);
        assert!(svc
            .on_response_from(agent(2), &ResolveResponse::empty(id))
            .is_some());
        assert!(!svc.is_verified(&node(2).id), "a label is not proof");

        // One whose sender the caller verified against the key does.
        let (id, wave) = svc.start_lookup(query);
        assert_eq!(wave.len(), 1);
        assert!(svc
            .on_response_from_keys(&[node(2).id], &ResolveResponse::empty(id))
            .is_some());
        assert!(svc.is_verified(&node(2).id));

        // A peer that stops answering loses both its mapping and its standing.
        let (id, _) = svc.start_lookup(ResolveQuery::Node(NameKey::of(b"elsewhere")));
        svc.mark_unreachable(id, &node(2).id);
        assert!(!svc.is_verified(&node(2).id));
        assert!(svc.agent_for(&node(2).id).is_none());
    }

    #[test]
    fn a_forgotten_peer_leaves_both_routing_spaces() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.add_referred_peer(node(2), agent(2));
        assert_eq!(svc.node_count(), 1);
        svc.forget_peer(&node(2).id);
        assert_eq!(svc.node_count(), 0);
        assert!(svc.agent_for(&node(2).id).is_none());
        assert!(
            svc.closest_peers(&node(2).id, K).is_empty(),
            "not offered to lookups or replication either"
        );
    }

    #[test]
    fn referrals_never_displace_verified_peers_from_the_identity_table() {
        let mut service = NameService::new(NameKey::of(b"registry"));
        let key = |i: usize| NameKey::of(&(i as u64).to_le_bytes());
        for i in 0..MAX_PEERS {
            service.add_peer(NodeInfo::new(key(i), vec![], 100), AgentId::new());
        }
        let late = key(MAX_PEERS);
        assert!(
            !service
                .add_referred_peer(NodeInfo::new(late, vec!["x:1".into()], 100), AgentId::new()),
            "a referral is not remembered while every slot is a verified peer"
        );
        assert_eq!(service.addressable_peers(), MAX_PEERS);
        assert!(service.agent_for(&key(0)).is_some(), "nothing was evicted");
        assert!(service.agent_for(&late).is_none());
        assert!(
            !service.routing.contains(&late),
            "and not left in the routing table undialable"
        );
    }

    #[test]
    fn an_unverified_peer_makes_room_for_a_verified_one_before_the_oldest_verified_does() {
        let mut service = NameService::new(NameKey::of(b"registry"));
        let key = |i: usize| NameKey::of(&(i as u64).to_le_bytes());
        // One unverified entry, the most recent, in an otherwise full table.
        for i in 0..MAX_PEERS - 1 {
            service.add_peer(NodeInfo::new(key(i), vec![], 100), AgentId::new());
        }
        service.remember_peer(key(MAX_PEERS), AgentId::new(), false);
        assert_eq!(service.addressable_peers(), MAX_PEERS);

        service.add_peer(
            NodeInfo::new(key(MAX_PEERS + 1), vec![], 100),
            AgentId::new(),
        );
        assert_eq!(service.addressable_peers(), MAX_PEERS);
        assert!(
            service.agent_for(&key(MAX_PEERS)).is_none(),
            "the unverified entry went, though it was the newest"
        );
        assert!(service.agent_for(&key(0)).is_some());
    }

    #[test]
    fn an_oversized_announcement_is_rejected_even_if_it_verifies() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let name = SpineUri::did(key.verifying_key().to_bytes());
        let mut rec = NameRecord::new(name, 1, 1_000).unwrap();
        for i in 0..200 {
            rec = rec.with_capability(format!("cap{i}"));
        }
        rec.sign(&key).unwrap();
        assert!(rec.verify().is_ok());

        let mut service = NameService::new(NameKey::of(b"receiver"));
        assert!(matches!(
            service.accept_announcement(rec, 1_000),
            Err(spine_name::NameError::RecordTooLarge(_))
        ));
        assert_eq!(service.record_count(), 0);
    }

    /// An expired record is not something to re-offer; it is something to drop.
    #[test]
    fn maintenance_ignores_records_that_have_already_expired() {
        let mut service = NameService::new(NameKey::of(&[1]));
        service.publish(record(4, 1, 1_000, &[]), 1_000).unwrap(); // ttl 3600
        assert_eq!(service.records_to_maintain(2_000).len(), 1);
        assert!(service.records_to_maintain(9_000).is_empty());
    }

    /// Re-offering a record cannot extend its life, so a record near expiry is
    /// something to report upward rather than something to fix here.
    #[test]
    fn a_record_close_to_expiry_is_reported_as_lapsing() {
        let mut service = NameService::new(NameKey::of(&[1]));
        let rec = record(4, 1, 1_000, &[]); // ttl 3600
        let name = rec.name.clone();
        service.publish(rec, 1_000).unwrap();

        assert!(service.lapsing(1_000, 900).is_empty(), "not yet");
        assert_eq!(service.lapsing(4_000, 900), vec![name], "600s left");
        assert!(
            service.lapsing(9_000, 900).is_empty(),
            "already expired, so past reporting"
        );
    }

    fn name_response(rec: Option<NameRecord>) -> ResolveResponse {
        ResolveResponse {
            request_id: 1,
            record: rec,
            providers: vec![],
            closer: vec![],
            logs: vec![],
        }
    }

    #[test]
    fn an_old_record_answering_first_cannot_win_the_lookup() {
        let name = record(1, 1, 1_000, &[]).name.clone();
        let mut lookup = Lookup::new(ResolveQuery::Name(name), vec![node(1), node(2), node(3)]);
        assert_eq!(lookup.next_wave().len(), 3);

        // The first peer holds an old, validly signed record.
        assert!(lookup.on_response_from(
            &[node(1).id],
            &name_response(Some(record(1, 1, 1_000, &[])))
        ));
        assert!(!lookup.is_done(), "one answer must not end a name lookup");
        assert!(lookup.outcome().is_none());

        // The second holds the newer one, the third nothing.
        assert!(lookup.on_response_from(
            &[node(2).id],
            &name_response(Some(record(1, 5, 1_000, &[])))
        ));
        assert!(!lookup.is_done(), "two of three is below the quorum");
        assert!(lookup.on_response_from(&[node(3).id], &name_response(None)));
        assert!(lookup.is_done());
        match lookup.outcome().unwrap() {
            LookupOutcome::Found(r) => assert_eq!(r.seq, 5, "the superseding record wins"),
            other => panic!("expected Found, got {other:?}"),
        }
    }

    #[test]
    fn a_small_mesh_settles_once_everyone_reachable_has_answered() {
        let name = record(1, 1, 1_000, &[]).name.clone();
        // Two candidates, fewer than QUORUM: both must answer, then it settles.
        let mut lookup = Lookup::new(ResolveQuery::Name(name.clone()), vec![node(1), node(2)]);
        lookup.next_wave();
        lookup.on_response(&name_response(Some(record(1, 1, 1_000, &[]))));
        assert!(!lookup.is_done(), "a peer is still outstanding");
        lookup.on_response(&name_response(Some(record(1, 2, 1_000, &[]))));
        assert!(lookup.is_done());
        match lookup.outcome().unwrap() {
            LookupOutcome::Found(r) => assert_eq!(r.seq, 2),
            other => panic!("expected Found, got {other:?}"),
        }

        // A single candidate: availability over strictness.
        let mut lone = Lookup::new(ResolveQuery::Name(name), vec![node(1)]);
        lone.next_wave();
        lone.on_response(&name_response(Some(record(1, 1, 1_000, &[]))));
        assert!(lone.is_done());
        assert!(matches!(lone.outcome(), Some(LookupOutcome::Found(_))));
    }

    #[test]
    fn one_peer_answering_repeatedly_does_not_meet_the_quorum() {
        let name = record(1, 1, 1_000, &[]).name.clone();
        let mut lookup = Lookup::new(ResolveQuery::Name(name), vec![node(1), node(2), node(3)]);
        lookup.next_wave();
        let old = name_response(Some(record(1, 1, 1_000, &[])));
        assert!(lookup.on_response_from(&[node(1).id], &old));
        assert!(
            !lookup.on_response_from(&[node(1).id], &old),
            "already answered"
        );
        assert!(!lookup.on_response_from(&[node(1).id], &old));
        assert!(!lookup.on_response_from(&[node(9).id], &old), "never asked");
        assert_eq!(lookup.answered(), 1);
        assert!(!lookup.is_done());
    }

    #[test]
    fn the_service_ignores_responses_from_peers_it_did_not_ask() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        for seed in 1..=3u8 {
            svc.add_peer(node(seed), agent(seed));
        }
        let rec = record(1, 1, 1_000, &[]);
        let (id, wave) = svc.start_lookup(ResolveQuery::Name(rec.name.clone()));
        assert_eq!(wave.len(), 3);

        let answer = ResolveResponse {
            request_id: id,
            record: Some(rec),
            providers: vec![],
            closer: vec![],
            logs: vec![],
        };
        assert!(svc.on_response_from(agent(9), &answer).is_none());
        assert!(svc.on_response_from(agent(1), &answer).is_some());
        assert!(
            svc.on_response_from(agent(1), &answer).is_none(),
            "a second answer from the same peer does not count"
        );
        assert_eq!(svc.lookup_in_flight(id), 2);
        assert!(svc.lookup_outcome(id).is_none());
    }

    #[test]
    fn an_expired_record_is_not_returned_but_its_peer_still_answered() {
        // Published at 1_000 with a 3600s ttl: expires at 4_600.
        let rec = record(1, 1, 1_000, &[]);
        let mut lookup = Lookup::new(ResolveQuery::Name(rec.name.clone()), vec![node(1)]);
        lookup.set_clock(5_000);
        lookup.next_wave();
        lookup.on_response(&name_response(Some(rec.clone())));
        assert_eq!(lookup.answered(), 1, "the peer answered");
        assert!(lookup.next_wave().is_empty());
        assert_eq!(
            lookup.outcome(),
            Some(LookupOutcome::NotFound),
            "an expired record is not an answer"
        );

        // The same record is accepted while it is still fresh.
        let mut fresh = Lookup::new(ResolveQuery::Name(rec.name.clone()), vec![node(1)]);
        fresh.set_clock(4_000);
        fresh.next_wave();
        fresh.on_response(&name_response(Some(rec)));
        assert!(matches!(fresh.outcome(), Some(LookupOutcome::Found(_))));
    }

    #[test]
    fn an_expired_record_does_not_hide_a_fresh_one_from_another_peer() {
        let key = SigningKey::from_bytes(&[1u8; 32]);
        let mut stale = record(1, 1, 1_000, &[]).with_ttl(60);
        stale.sign(&key).unwrap(); // expires at 1_060
        let live = record(1, 2, 5_000, &[]);
        let mut lookup = Lookup::new(
            ResolveQuery::Name(live.name.clone()),
            vec![node(1), node(2)],
        );
        lookup.set_clock(5_000);
        lookup.next_wave();
        lookup.on_response(&name_response(Some(stale)));
        assert!(!lookup.is_done());
        lookup.on_response(&name_response(Some(live.clone())));
        assert_eq!(lookup.outcome(), Some(LookupOutcome::Found(Box::new(live))));
    }

    #[test]
    fn the_service_clock_reaches_the_lookup() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.add_node(node(1));
        let rec = record(1, 1, 1_000, &[]);
        let (id, wave) = svc.start_lookup_at(ResolveQuery::Name(rec.name.clone()), 9_000);
        assert_eq!(wave.len(), 1);
        svc.on_response(&ResolveResponse {
            request_id: id,
            record: Some(rec),
            providers: vec![],
            closer: vec![],
            logs: vec![],
        });
        assert_eq!(
            svc.finish_lookup_counted(id),
            Some((LookupOutcome::NotFound, true))
        );
    }

    #[test]
    fn publishing_an_oversized_record_is_refused() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let name = SpineUri::did(key.verifying_key().to_bytes());
        let mut rec = NameRecord::new(name, 1, 1_000).unwrap();
        for i in 0..200 {
            rec = rec.with_capability(format!("cap{i}"));
        }
        rec.sign(&key).unwrap();
        assert!(rec.verify().is_ok());

        let mut service = NameService::new(NameKey::of(b"publisher"));
        assert!(matches!(
            service.publish(rec, 1_000),
            Err(spine_name::NameError::RecordTooLarge(_))
        ));
        assert_eq!(service.record_count(), 0);
    }

    #[test]
    fn a_response_carrying_an_oversized_record_is_refused() {
        let key = SigningKey::from_bytes(&[9; 32]);
        let name = SpineUri::did(key.verifying_key().to_bytes());
        let mut rec = NameRecord::new(name.clone(), 1, 1_000).unwrap();
        for i in 0..200 {
            rec = rec.with_capability(format!("cap{i}"));
        }
        rec.sign(&key).unwrap();

        let mut lookup = Lookup::new(ResolveQuery::Name(name), vec![node(1)]);
        lookup.next_wave();
        lookup.on_response(&name_response(Some(rec)));
        assert_eq!(lookup.answered(), 1);
        assert!(lookup.next_wave().is_empty());
        assert_eq!(lookup.outcome(), Some(LookupOutcome::NotFound));
    }

    #[test]
    fn excess_endpoints_are_dropped_rather_than_failing_the_message() {
        let mut endpoints: Vec<String> = (0..20).map(|i| format!("10.0.0.{i}:9440")).collect();
        endpoints.insert(0, "x".repeat(MAX_ENDPOINT_BYTES + 1));
        let bounded = bound_endpoints(&endpoints);
        assert_eq!(bounded.len(), MAX_NODE_ENDPOINTS);
        assert!(bounded.iter().all(|e| e.len() <= MAX_ENDPOINT_BYTES));
        assert_eq!(
            bounded[0], "10.0.0.0:9440",
            "the oversized entry was dropped"
        );

        let exact = "y".repeat(MAX_ENDPOINT_BYTES);
        assert_eq!(bound_endpoints(std::slice::from_ref(&exact)), vec![exact]);
    }

    #[test]
    fn excess_referred_nodes_and_their_endpoints_are_dropped() {
        let fat = |seed: u8| {
            KeyspacePeer::new(
                NodeInfo::new(
                    NameKey::of(&[seed]),
                    (0..30).map(|i| format!("h{seed}-{i}:1")).collect(),
                    100,
                ),
                agent(seed),
            )
        };
        let referred: Vec<KeyspacePeer> = (1..=40u8).map(fat).collect();
        let bounded = bound_referrals(&referred);
        assert_eq!(bounded.len(), K);
        assert!(bounded
            .iter()
            .all(|p| p.info.endpoints.len() == MAX_NODE_ENDPOINTS));

        // And the service stores only the bounded form.
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.add_node(node(100));
        let (id, _) = svc.start_lookup(ResolveQuery::Name(SpineUri::did([1u8; 32])));
        svc.on_response(&ResolveResponse {
            request_id: id,
            record: None,
            providers: vec![],
            closer: referred,
            logs: vec![],
        });
        assert!(svc.node_count() <= K + 1, "at most K referrals are kept");
        assert!(svc.addressable_peers() <= K);
        for stored in svc.routing.all() {
            assert!(stored.endpoints.len() <= MAX_NODE_ENDPOINTS);
        }
    }

    /// A record already held at an equal or newer version must not be treated as
    /// news, or two nodes holding different versions announce at each other
    /// without end.
    #[test]
    fn re_offering_the_same_record_is_reported_as_superseded() {
        let mut service = NameService::new(NameKey::of(&[1]));
        let rec = record(4, 1, 1_000, &[]);
        assert_eq!(
            service.publish(rec.clone(), 1_000).unwrap(),
            spine_name::PutOutcome::Inserted
        );
        assert_eq!(
            service.publish(rec, 1_000).unwrap(),
            spine_name::PutOutcome::Superseded
        );
    }

    // ---- key succession (spec 02, section 10) ------------------------------

    fn pk_of(seed: u8) -> [u8; 32] {
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    }

    /// Entry 1 of the log of the name `[seed; 32]`: reveals `[seed + 100; 32]`.
    fn rotation(seed: u8) -> SuccessionLog {
        SuccessionLog::default()
            .rotated(
                &pk_of(seed),
                &SigningKey::from_bytes(&[seed; 32]),
                &pk_of(seed + 100),
                &pk_of(seed + 101),
                1_000,
            )
            .unwrap()
    }

    /// A record of `[seed; 32]` signed by its current key under `log`.
    fn rotated_record(seed: u8, log: &SuccessionLog, caps: &[&str]) -> NameRecord {
        let state = log.verify(&pk_of(seed)).unwrap();
        let mut rec = NameRecord::new(SpineUri::did(pk_of(seed)), 2, 1_000)
            .unwrap()
            .with_ttl(3600)
            .with_endpoint(Endpoint::new("tcp", "10.0.0.1:9440"));
        for c in caps {
            rec = rec.with_capability(*c);
        }
        rec.sign_current(&SigningKey::from_bytes(&[seed + 100; 32]), &state)
            .unwrap();
        rec
    }

    #[test]
    fn a_name_without_a_log_answers_without_one() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        let rec = record(1, 1, 1_000, &["web.search"]);
        svc.publish(rec.clone(), 1_000).unwrap();

        let by_name = ResolveRequest {
            request_id: 1,
            query: ResolveQuery::Name(rec.name.clone()),
        };
        let answer = svc.handle_request(&by_name, 1_000);
        assert_eq!(answer.record, Some(rec));
        assert!(answer.logs.is_empty());
        let by_capability = ResolveRequest {
            request_id: 2,
            query: ResolveQuery::Capability("web.search".into()),
        };
        let answer = svc.handle_request(&by_capability, 1_000);
        assert_eq!(answer.providers.len(), 1);
        assert!(answer.logs.is_empty());

        // No log was held, looked up or counted anywhere.
        assert!(svc.logs().is_empty());
        assert_eq!(svc.succession_stats(), SuccessionStats::default());
        assert!(svc.log_for_record(&answer.providers[0]).is_none());
    }

    #[test]
    fn a_response_carries_the_log_with_the_record_and_alone_for_a_retired_name() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        let log = rotation(1);
        svc.offer_log(log.clone()).unwrap();
        let fresh = rotated_record(1, &log, &["web.search"]);
        svc.publish(fresh.clone(), 1_000).unwrap();

        let by_name = ResolveRequest {
            request_id: 1,
            query: ResolveQuery::Name(fresh.name.clone()),
        };
        let answer = svc.handle_request(&by_name, 1_000);
        assert_eq!(answer.record, Some(fresh.clone()));
        assert_eq!(answer.logs, vec![log.clone()]);
        let by_capability = ResolveRequest {
            request_id: 2,
            query: ResolveQuery::Capability("web.search".into()),
        };
        assert_eq!(
            svc.handle_request(&by_capability, 1_000).logs,
            vec![log.clone()]
        );

        // Retired: no record is held, and the log still goes out.
        let retired = log
            .retired(
                &pk_of(1),
                &SigningKey::from_bytes(&[101; 32]),
                &pk_of(102),
                1_000,
            )
            .unwrap();
        svc.offer_log(retired.clone()).unwrap();
        let answer = svc.handle_request(&by_name, 1_000);
        assert!(answer.record.is_none());
        assert_eq!(answer.logs, vec![retired]);
        assert!(!answer.is_answer(), "a log alone is not an answer");
        assert!(matches!(
            svc.status_error(&fresh.name),
            Some(NameError::Retired(_))
        ));
    }

    #[test]
    fn a_response_that_carries_the_log_lets_a_rotated_record_count() {
        let log = rotation(1);
        let fresh = rotated_record(1, &log, &[]);
        let mut with = NameService::new(NameKey::of(b"local"));
        let mut without = NameService::new(NameKey::of(b"local"));
        for svc in [&mut with, &mut without] {
            for seed in 1..=10u8 {
                svc.add_node(node(seed));
            }
        }
        let (id_with, _) = with.start_lookup_at(ResolveQuery::Name(fresh.name.clone()), 1_000);
        let (id_without, _) =
            without.start_lookup_at(ResolveQuery::Name(fresh.name.clone()), 1_000);
        let mut answer = ResolveResponse::empty(id_with);
        answer.record = Some(fresh.clone());
        answer.logs = vec![log.clone()];
        for _ in 0..QUORUM {
            with.on_response(&answer);
        }
        assert_eq!(
            with.finish_lookup(id_with),
            Some(LookupOutcome::Found(Box::new(fresh.clone())))
        );
        assert_eq!(with.succession_stats().logs_adopted, 1);

        // The same answer without the log: the claim is beyond what is held, so
        // the record does not count, and the refusal is counted.
        answer.request_id = id_without;
        answer.logs = Vec::new();
        without.on_response(&answer);
        assert!(without.logs().is_empty());
        assert_eq!(without.succession_stats().records_need_log, 1);
        assert_ne!(
            without.lookup_outcome(id_without),
            Some(LookupOutcome::Found(Box::new(fresh)))
        );
    }

    /// One peer still serves the record the old key signed (at a higher `seq`,
    /// which would otherwise win); another reports the rotation. The log learned
    /// in the same lookup removes the old key's record from the answer.
    #[test]
    fn a_superseded_key_record_does_not_survive_a_log_learned_later_in_the_lookup() {
        let log = rotation(1);
        let fresh = rotated_record(1, &log, &[]);
        let by_old_key = record(1, 9, 1_000, &[]);
        assert_eq!(by_old_key.name, fresh.name);
        let mut svc = NameService::new(NameKey::of(b"local"));
        for seed in 1..=10u8 {
            svc.add_node(node(seed));
        }
        let (id, _) = svc.start_lookup_at(ResolveQuery::Name(fresh.name.clone()), 1_000);

        let mut stale = ResolveResponse::empty(id);
        stale.record = Some(by_old_key);
        svc.on_response(&stale);
        assert_eq!(svc.succession_stats().records_refused, 0);

        let mut answer = ResolveResponse::empty(id);
        answer.record = Some(fresh.clone());
        answer.logs = vec![log];
        for _ in 0..QUORUM {
            svc.on_response(&answer);
        }
        assert_eq!(svc.succession_stats().records_refused, 1);
        assert_eq!(
            svc.finish_lookup(id),
            Some(LookupOutcome::Found(Box::new(fresh)))
        );
    }

    #[test]
    fn a_response_with_too_many_or_foreign_logs_has_them_dropped_and_counted() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        for seed in 1..=10u8 {
            svc.add_node(node(seed));
        }
        let log = rotation(1);
        let name = SpineUri::did(pk_of(1));
        let (id, _) = svc.start_lookup_at(ResolveQuery::Name(name), 1_000);

        let mut answer = ResolveResponse::empty(id);
        answer.logs = vec![log.clone(); MAX_RESPONSE_LOGS + 3];
        svc.on_response(&answer);
        let stats = svc.succession_stats();
        assert_eq!(stats.logs_oversize, 3);
        assert_eq!(stats.logs_adopted, 1);

        // A log of a name the response is not about is not taken.
        answer.logs = vec![rotation(2)];
        svc.on_response(&answer);
        let stats = svc.succession_stats();
        assert_eq!(stats.logs_rejected, 1);
        assert!(svc.logs().state(&pk_of(2)).is_none());
    }

    // ---- fetching a missing log (spec 02, 10.11) ----------------------------

    fn sent(decision: LogFetch) -> (u64, Vec<NodeInfo>) {
        match decision {
            LogFetch::Send { request_id, wave } => (request_id, wave),
            other => panic!("expected a fetch, got {other:?}"),
        }
    }

    #[test]
    fn a_wanted_log_is_fetched_from_the_announcer_once_per_interval() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        let name = SpineUri::did(pk_of(1));
        let peer = NameKey::of(b"peer");

        let (id, wave) = sent(svc.want_log(&name, peer, 1_000));
        assert_eq!(wave.iter().map(|n| n.id).collect::<Vec<_>>(), vec![peer]);
        assert!(svc.is_log_fetch(id));
        assert_eq!(svc.wanted_logs(), 1);

        // Inside the window nothing is sent, however often it is asked.
        for now in [1_000, 1_001, 1_059] {
            assert_eq!(svc.want_log(&name, peer, now), LogFetch::Suppressed);
        }
        let stats = svc.succession_stats();
        assert_eq!(
            (stats.log_fetches_sent, stats.log_fetches_suppressed),
            (1, 3)
        );

        // After it, one more; the first fetch went unanswered and its lookup
        // state is gone.
        let (next, _) = sent(svc.want_log(&name, peer, 1_060));
        assert_ne!(next, id);
        assert_eq!(svc.active_lookups(), 1);
        assert_eq!(svc.succession_stats().log_fetches_sent, 2);
    }

    #[test]
    fn the_wanted_table_and_the_per_peer_rate_are_bounded() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        // Distinct names from distinct announcers fill the table, and no more.
        for seed in 1..=MAX_WANTED_LOGS as u8 {
            let from = NameKey::of(&[seed, 1]);
            sent(svc.want_log(&SpineUri::did(pk_of(seed)), from, 1_000));
        }
        assert_eq!(svc.wanted_logs(), MAX_WANTED_LOGS);
        let over = SpineUri::did(pk_of(MAX_WANTED_LOGS as u8 + 1));
        assert_eq!(
            svc.want_log(&over, NameKey::of(b"another"), 1_000),
            LogFetch::Suppressed
        );
        assert_eq!(svc.wanted_logs(), MAX_WANTED_LOGS);
        assert_eq!(svc.active_lookups(), MAX_WANTED_LOGS);
        assert_eq!(svc.succession_stats().log_fetches_suppressed, 1);

        // Past the horizon the table is empty again, and so is the lookup state.
        svc.sweep(1_000 + WANTED_LOG_HORIZON_SECS);
        assert_eq!(svc.wanted_logs(), 0);
        assert_eq!(svc.active_lookups(), 0);
        sent(svc.want_log(
            &over,
            NameKey::of(b"another"),
            1_000 + WANTED_LOG_HORIZON_SECS,
        ));

        // One announcer of many names is asked at most MAX_LOG_FETCHES_PER_PEER
        // times in a window, and again once the window has passed.
        let mut svc = NameService::new(NameKey::of(b"local"));
        let noisy = NameKey::of(b"noisy");
        for seed in 1..=MAX_LOG_FETCHES_PER_PEER as u8 {
            sent(svc.want_log(&SpineUri::did(pk_of(seed)), noisy, 2_000));
        }
        let ninth = SpineUri::did(pk_of(MAX_LOG_FETCHES_PER_PEER as u8 + 1));
        assert_eq!(svc.want_log(&ninth, noisy, 2_059), LogFetch::Suppressed);
        sent(svc.want_log(&ninth, noisy, 2_000 + LOG_FETCH_PEER_WINDOW_SECS));
    }

    #[test]
    fn a_fetch_answer_is_taken_only_from_the_peer_asked_and_only_for_its_name() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        let name = SpineUri::did(pk_of(1));
        let peer = NameKey::of(b"peer");
        let (id, _) = sent(svc.want_log(&name, peer, 1_000));

        // Not the peer asked: nothing is taken.
        let mut answer = ResolveResponse::empty(id);
        answer.logs = vec![rotation(1)];
        assert!(svc
            .on_response_from_keys(&[NameKey::of(b"other")], &answer)
            .is_none());
        assert!(svc.logs().is_empty());

        // The peer asked, with a log of another name: not adopted.
        let mut foreign = ResolveResponse::empty(id);
        foreign.logs = vec![rotation(2)];
        assert_eq!(
            svc.on_response_from_keys(&[peer], &foreign),
            Some(Vec::new())
        );
        assert!(svc.logs().is_empty());
        let stats = svc.succession_stats();
        assert_eq!((stats.logs_rejected, stats.logs_fetched), (1, 0));

        // It answered once; a second answer, with the right log, is dropped.
        assert!(svc.on_response_from_keys(&[peer], &answer).is_none());
        assert!(svc.logs().is_empty());
        assert_eq!(svc.finish_lookup(id), Some(LookupOutcome::NotFound));

        // The right log from the peer asked is adopted and attributed.
        let (id, _) = sent(svc.want_log(&name, peer, 1_060));
        let mut answer = ResolveResponse::empty(id);
        answer.logs = vec![rotation(1)];
        assert_eq!(
            svc.on_response_from_keys(&[peer], &answer),
            Some(Vec::new())
        );
        assert!(svc.logs().state(&pk_of(1)).is_some());
        let stats = svc.succession_stats();
        assert_eq!((stats.logs_adopted, stats.logs_fetched), (1, 1));
    }

    // ---- an equivocation proof travels as two logs (decision 51) -------------

    #[test]
    fn a_node_holding_a_proof_answers_with_both_logs_and_a_peer_that_takes_them_fails_closed() {
        let mut holder = NameService::new(NameKey::of(b"local"));
        holder.offer_log(rotation(1)).unwrap();
        holder.offer_log(fork_of_one()).unwrap();
        assert!(holder.logs().is_compromised(&pk_of(1)));

        let name = SpineUri::did(pk_of(1));
        let ask = ResolveRequest {
            request_id: 1,
            query: ResolveQuery::Name(name.clone()),
        };
        let answer = holder.handle_request(&ask, 1_000);
        assert!(answer.record.is_none());
        assert!(!answer.is_answer(), "logs alone are not an answer");
        assert_eq!(answer.logs, vec![rotation(1), fork_of_one()]);
        assert!(answer.logs.len() <= MAX_RESPONSE_LOGS);
        for log in &answer.logs {
            assert!(log_within_bounds(log));
            log.verify(&pk_of(1)).unwrap();
        }

        // A node that saw only one branch takes both and derives the proof.
        let mut peer = NameService::new(NameKey::of(b"peer"));
        for seed in 1..=10u8 {
            peer.add_node(node(seed));
        }
        peer.offer_log(rotation(1)).unwrap();
        assert!(peer.status_error(&name).is_none());
        let (id, _) = peer.start_lookup_at(ResolveQuery::Name(name.clone()), 1_000);
        let mut wire = answer.clone();
        wire.request_id = id;
        peer.on_response(&wire);
        assert!(peer.logs().is_compromised(&pk_of(1)));
        assert_eq!(peer.succession_stats().equivocations_found, 1);
        assert!(matches!(
            peer.status_error(&name),
            Some(NameError::Equivocated(_))
        ));

        // A node that saw neither branch gets the same proof, and keeps it.
        let mut fresh = NameService::new(NameKey::of(b"fresh"));
        for seed in 1..=10u8 {
            fresh.add_node(node(seed));
        }
        let (id, _) = fresh.start_lookup_at(ResolveQuery::Name(name.clone()), 1_000);
        wire.request_id = id;
        fresh.on_response(&wire);
        assert_eq!(peer.logs().proof(&pk_of(1)), fresh.logs().proof(&pk_of(1)));
        assert!(fresh.logs().log(&pk_of(1)).is_none());
        // The answer it now gives is the same two logs, not a loop of new ones.
        let again = fresh.handle_request(&ask, 1_000);
        assert_eq!(again.logs.len(), 2);
    }

    #[test]
    fn logs_that_do_not_make_a_proof_from_the_names_own_keys_fail_nothing_closed() {
        let name = SpineUri::did(pk_of(1));
        let mut peer = NameService::new(NameKey::of(b"peer"));
        for seed in 1..=10u8 {
            peer.add_node(node(seed));
        }
        peer.offer_log(rotation(1)).unwrap();
        let (id, _) = peer.start_lookup_at(ResolveQuery::Name(name.clone()), 1_000);

        // A fork whose entry was altered after signing, and a valid log of
        // another name: neither is half of a proof of this name.
        let mut tampered = fork_of_one();
        tampered.entries[0].effective_at += 1;
        let mut answer = ResolveResponse::empty(id);
        answer.logs = vec![tampered, rotation(2)];
        peer.on_response(&answer);
        assert!(!peer.logs().is_compromised(&pk_of(1)));
        assert!(peer.status_error(&name).is_none());
        let stats = peer.succession_stats();
        assert_eq!((stats.equivocations_found, stats.logs_rejected), (0, 2));
        assert_eq!(peer.logs().log(&pk_of(1)), Some(&rotation(1)));
        assert!(peer.logs().log(&pk_of(2)).is_none());
    }

    // ---- a durable log book -------------------------------------------------

    fn backed() -> (NameService, Arc<crate::logbook_store::MemoryLogBookStore>) {
        let store = Arc::new(crate::logbook_store::MemoryLogBookStore::default());
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.restore_log_book(store.clone()).unwrap();
        (svc, store)
    }

    #[test]
    fn an_adopted_log_is_written_and_a_longer_one_replaces_the_row() {
        let (mut svc, store) = backed();
        let one = rotation(1);
        svc.offer_log(one.clone()).unwrap();
        assert_eq!(store.logs.lock().unwrap().get(&pk_of(1)), Some(&one));

        let retired = one
            .retired(
                &pk_of(1),
                &SigningKey::from_bytes(&[101; 32]),
                &pk_of(102),
                1_000,
            )
            .unwrap();
        svc.offer_log(retired.clone()).unwrap();
        assert_eq!(store.logs.lock().unwrap().len(), 1);
        assert_eq!(store.logs.lock().unwrap().get(&pk_of(1)), Some(&retired));

        // A log already held writes nothing, even to a store that now fails.
        store.fail_writes(true);
        svc.offer_log(one).unwrap();
        assert_eq!(svc.succession_stats().log_store_failures, 0);
    }

    #[test]
    fn a_proof_is_written_and_the_log_row_deleted() {
        let (mut svc, store) = backed();
        svc.offer_log(rotation(1)).unwrap();
        let fork = SuccessionLog::default()
            .rotated(
                &pk_of(1),
                &SigningKey::from_bytes(&[1; 32]),
                &pk_of(51),
                &pk_of(52),
                1_000,
            )
            .unwrap();
        svc.offer_log(fork).unwrap();
        assert!(store.logs.lock().unwrap().is_empty());
        assert_eq!(store.proofs.lock().unwrap().len(), 1);
        assert_eq!(svc.succession_stats().equivocations_found, 1);

        let mut again = NameService::new(NameKey::of(b"local"));
        let report = again.restore_log_book(store.clone()).unwrap();
        assert_eq!((report.proofs, report.logs, report.dropped), (1, 0, 0));
        assert!(again.logs().is_compromised(&pk_of(1)));
        assert!(matches!(
            again.status_error(&SpineUri::did(pk_of(1))),
            Some(NameError::Equivocated(_))
        ));
    }

    #[test]
    fn a_log_row_left_beside_a_proof_is_ignored_and_deleted() {
        let (mut svc, store) = backed();
        svc.offer_log(rotation(1)).unwrap();
        let stale = rotation(1);
        let fork = SuccessionLog::default()
            .rotated(
                &pk_of(1),
                &SigningKey::from_bytes(&[1; 32]),
                &pk_of(51),
                &pk_of(52),
                1_000,
            )
            .unwrap();
        svc.offer_log(fork).unwrap();
        // An interrupted write: the proof is there and the log row was not deleted.
        store.logs.lock().unwrap().insert(pk_of(1), stale);

        let mut again = NameService::new(NameKey::of(b"local"));
        let report = again.restore_log_book(store.clone()).unwrap();
        assert_eq!((report.proofs, report.logs, report.dropped), (1, 0, 0));
        assert!(store.logs.lock().unwrap().is_empty());
    }

    fn fork_of_one() -> SuccessionLog {
        SuccessionLog::default()
            .rotated(
                &pk_of(1),
                &SigningKey::from_bytes(&[1; 32]),
                &pk_of(51),
                &pk_of(52),
                1_000,
            )
            .unwrap()
    }

    #[test]
    fn rows_that_do_not_verify_are_deleted_so_the_next_start_does_not_count_them() {
        let (mut svc, store) = backed();
        svc.offer_log(rotation(1)).unwrap();
        svc.offer_log(fork_of_one()).unwrap();
        svc.offer_log(rotation(2)).unwrap();
        // The proof of name 1 and the log of name 2 are good. Copies of them
        // under keys that are not their inception keys do not verify.
        let proof = store.proofs.lock().unwrap().get(&pk_of(1)).unwrap().clone();
        store.proofs.lock().unwrap().insert(pk_of(9), proof);
        store.logs.lock().unwrap().insert(pk_of(8), rotation(2));

        let mut again = NameService::new(NameKey::of(b"local"));
        let report = again.restore_log_book(store.clone()).unwrap();
        assert_eq!((report.proofs, report.logs, report.dropped), (1, 1, 2));
        assert_eq!(again.succession_stats().log_rows_dropped, 2);
        assert_eq!(again.succession_stats().log_store_failures, 0);
        assert_eq!(store.proofs.lock().unwrap().len(), 1);
        assert!(store.proofs.lock().unwrap().contains_key(&pk_of(1)));
        assert_eq!(store.logs.lock().unwrap().len(), 1);
        assert!(store.logs.lock().unwrap().contains_key(&pk_of(2)));

        // The second start finds nothing to drop.
        let mut third = NameService::new(NameKey::of(b"local"));
        let report = third.restore_log_book(store.clone()).unwrap();
        assert_eq!((report.proofs, report.logs, report.dropped), (1, 1, 0));
        assert_eq!(third.succession_stats().log_rows_dropped, 0);
    }

    #[test]
    fn a_bad_row_that_cannot_be_deleted_is_counted_and_does_not_stop_the_node() {
        let (_svc, store) = backed();
        store.logs.lock().unwrap().insert(pk_of(8), rotation(2));
        store
            .unreadable
            .store(1, std::sync::atomic::Ordering::SeqCst);
        store.fail_writes(true);

        let mut again = NameService::new(NameKey::of(b"local"));
        let report = again.restore_log_book(store.clone()).unwrap();
        assert_eq!((report.logs, report.dropped), (0, 2));
        // One failed delete for the row that did not verify, one the store
        // reported for the row it could not decode.
        assert_eq!(again.succession_stats().log_store_failures, 2);
        assert!(store.logs.lock().unwrap().contains_key(&pk_of(8)));

        // Once writes work again the rows go.
        store.fail_writes(false);
        let mut third = NameService::new(NameKey::of(b"local"));
        assert_eq!(third.restore_log_book(store.clone()).unwrap().dropped, 2);
        let mut fourth = NameService::new(NameKey::of(b"local"));
        assert_eq!(fourth.restore_log_book(store.clone()).unwrap().dropped, 0);
    }

    #[test]
    fn a_failed_write_changes_nothing_and_is_counted_apart() {
        let (mut svc, store) = backed();
        store.fail_writes(true);
        assert!(matches!(
            svc.offer_log(rotation(1)),
            Err(NameError::Storage(_))
        ));
        assert!(svc.logs().is_empty());
        let stats = svc.succession_stats();
        assert_eq!((stats.log_store_failures, stats.logs_rejected), (1, 0));
        assert_eq!(stats.logs_adopted, 0);
    }

    #[test]
    fn a_service_with_no_store_behaves_as_before() {
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.offer_log(rotation(1)).unwrap();
        assert!(svc.logs().state(&pk_of(1)).is_some());
        assert_eq!(svc.succession_stats().log_store_failures, 0);
    }

    // ---- durable replica records and tombstones (decision 54) -----------------

    use crate::replica_store::MemoryReplicaStore;

    /// A tombstone of the name `[seed; 32]`, signed by it.
    fn tomb(seed: u8, seq: u64, at: u64) -> NameRecord {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let name = SpineUri::did(key.verifying_key().to_bytes());
        let mut t = NameRecord::tombstone(name, seq, at).unwrap();
        t.sign(&key).unwrap();
        t
    }

    /// A service backed by a fresh replica store, started at `now`.
    fn replicated(now: u64) -> (NameService, Arc<MemoryReplicaStore>) {
        let store = Arc::new(MemoryReplicaStore::default());
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.restore_replicas(store.clone(), now).unwrap();
        (svc, store)
    }

    /// The restart: a new service over the same rows.
    fn restarted(store: &Arc<MemoryReplicaStore>, now: u64) -> (NameService, ReplicaRestore) {
        let mut svc = NameService::new(NameKey::of(b"local"));
        let report = svc.restore_replicas(store.clone(), now).unwrap();
        (svc, report)
    }

    fn ask(svc: &NameService, name: &SpineUri, now: u64) -> Option<NameRecord> {
        let request = ResolveRequest {
            request_id: 1,
            query: ResolveQuery::Name(name.clone()),
        };
        svc.handle_request(&request, now).record
    }

    #[test]
    fn announced_records_are_written_and_served_after_a_restart() {
        let (mut svc, store) = replicated(1_000);
        let (a, b) = (record(1, 1, 1_000, &[]), record(2, 1, 1_000, &[]));
        svc.accept_announcement(a.clone(), 1_000).unwrap();
        svc.accept_announcement(b.clone(), 1_000).unwrap();
        assert_eq!(store.len(), 2);

        let (again, report) = restarted(&store, 1_500);
        assert_eq!(
            (report.loaded, report.tombstones, report.dropped),
            (2, 0, 0)
        );
        assert_eq!(ask(&again, &a.name, 1_500), Some(a));
        assert_eq!(ask(&again, &b.name, 1_500), Some(b));
        assert_eq!(again.replica_stats().rows_loaded, 2);
    }

    #[test]
    fn a_tombstone_survives_a_restart_and_the_older_record_is_still_refused() {
        let (mut svc, store) = replicated(1_000);
        let old = record(1, 1, 1_000, &[]);
        let t = tomb(1, 2, 1_001);
        svc.accept_announcement(old.clone(), 1_000).unwrap();
        svc.accept_announcement(t.clone(), 1_001).unwrap();
        assert_eq!(store.len(), 1, "the tombstone replaced the record's row");

        let (mut again, report) = restarted(&store, 1_500);
        assert_eq!((report.loaded, report.tombstones), (1, 1));
        assert_eq!(again.held(&old.name), Some(&t));
        assert_eq!(
            again.accept_announcement(old.clone(), 1_500).unwrap(),
            spine_name::PutOutcome::Superseded
        );
        assert_eq!(again.held(&old.name), Some(&t));

        // What a memory-only replica did: it forgot the tombstone and took the
        // older record back.
        let mut forgetful = NameService::new(NameKey::of(b"local"));
        assert_eq!(
            forgetful.accept_announcement(old, 1_500).unwrap(),
            spine_name::PutOutcome::Inserted
        );
    }

    #[test]
    fn a_lapsed_tombstone_is_dropped_at_load_and_the_old_record_is_expired_by_then() {
        let (mut svc, store) = replicated(1_000);
        let old = record(1, 1, 1_000, &[]);
        let t = tomb(1, 2, 1_001);
        svc.accept_announcement(t.clone(), 1_001).unwrap();
        assert_eq!(store.len(), 1);

        let later = t.expires_at();
        let (mut again, report) = restarted(&store, later);
        assert_eq!((report.loaded, report.dropped), (0, 1));
        assert_eq!(store.len(), 0, "the lapsed row was deleted");
        // The record it revoked had lapsed before it: replayed, it is not served.
        assert!(old.is_expired(later));
        again.accept_announcement(old.clone(), later).unwrap();
        assert_eq!(ask(&again, &old.name, later), None);
    }

    #[test]
    fn rows_that_are_unreadable_expired_or_forged_are_dropped_and_counted() {
        let now = 10_000;
        let (mut svc, store) = replicated(now);
        let good = record(1, 1, now - 100, &[]);
        svc.accept_announcement(good.clone(), now).unwrap();
        {
            let mut rows = store.rows.lock().unwrap();
            let stale = record(2, 1, 1_000, &[]);
            rows.insert(*stale.name.key().as_bytes(), stale);
            let mut forged = record(3, 1, now - 100, &[]);
            forged.endpoints.push(Endpoint::new("tcp", "10.9.9.9:9440"));
            rows.insert(*forged.name.key().as_bytes(), forged);
        }
        store
            .unreadable
            .store(2, std::sync::atomic::Ordering::SeqCst);

        let (again, report) = restarted(&store, now);
        assert_eq!((report.loaded, report.dropped), (1, 4));
        assert_eq!(ask(&again, &good.name, now), Some(good));
        assert_eq!(again.replica_stats().rows_dropped, 4);
        assert_eq!(store.len(), 1, "the bad rows were deleted");

        let (_, report) = restarted(&store, now);
        assert_eq!((report.loaded, report.dropped), (1, 0));
    }

    #[test]
    fn a_failed_write_keeps_the_record_in_memory_and_is_counted() {
        let (mut svc, store) = replicated(1_000);
        store.fail_writes(true);
        let rec = record(1, 1, 1_000, &[]);
        assert_eq!(
            svc.accept_announcement(rec.clone(), 1_000).unwrap(),
            spine_name::PutOutcome::Inserted
        );
        assert_eq!(svc.held(&rec.name), Some(&rec));
        assert_eq!(store.len(), 0);
        assert_eq!(svc.replica_stats().store_failures, 1);
    }

    #[test]
    fn rows_follow_the_records_that_leave_the_store() {
        let store = Arc::new(MemoryReplicaStore::default());
        let mut svc = NameService::with_store_capacity(NameKey::of(b"local"), 2);
        svc.restore_replicas(store.clone(), 1_000).unwrap();
        for seed in 1..=5u8 {
            svc.accept_announcement(record(seed, 1, 1_000, &[]), 1_000)
                .unwrap();
        }
        assert_eq!(svc.record_count(), 2);
        assert_eq!(store.len(), 2, "evicted records took their rows with them");
        for held in svc.records() {
            assert!(store
                .rows
                .lock()
                .unwrap()
                .contains_key(held.name.key().as_bytes()));
        }

        assert_eq!(svc.sweep(1_000 + 3_600), 2);
        assert_eq!(store.len(), 0, "swept records took their rows with them");
    }

    #[test]
    fn a_tombstone_flood_beyond_the_share_is_refused_counted_and_not_stored() {
        let store = Arc::new(MemoryReplicaStore::default());
        let mut svc = NameService::with_store_capacity(NameKey::of(b"local"), 4);
        svc.restore_replicas(store.clone(), 1_000).unwrap();
        assert_eq!(
            svc.accept_announcement(tomb(1, 2, 1_000), 1_000).unwrap(),
            spine_name::PutOutcome::Inserted
        );
        assert_eq!(
            svc.accept_announcement(tomb(2, 2, 1_001), 1_001).unwrap(),
            spine_name::PutOutcome::Inserted
        );
        assert_eq!(
            svc.accept_announcement(tomb(3, 2, 1_002), 1_002).unwrap(),
            spine_name::PutOutcome::Rejected
        );
        assert_eq!(svc.replica_stats().tombstones_refused, 1);
        assert_eq!(store.len(), 2);
        // A live record is still admitted beside them.
        svc.accept_announcement(record(4, 1, 1_000, &[]), 1_003)
            .unwrap();
        assert_eq!(store.len(), 3);
        assert!(svc
            .held(&tomb(1, 2, 1_000).name)
            .is_some_and(|r| r.is_tombstone()));
    }

    #[test]
    fn a_row_of_a_rotated_name_is_judged_against_the_log_held() {
        let log = rotation(1);
        let rec = rotated_record(1, &log, &[]);
        let log_store = Arc::new(crate::logbook_store::MemoryLogBookStore::default());
        let store = Arc::new(MemoryReplicaStore::default());
        let mut svc = NameService::new(NameKey::of(b"local"));
        svc.restore_log_book(log_store.clone()).unwrap();
        svc.restore_replicas(store.clone(), 1_000).unwrap();
        svc.accept_announcement_with_log(rec.clone(), Some(log), 1_000)
            .unwrap();
        assert_eq!(store.len(), 1);

        // Log book first: the row is authorised and served.
        let mut with_log = NameService::new(NameKey::of(b"local"));
        with_log.restore_log_book(log_store).unwrap();
        let report = with_log.restore_replicas(store.clone(), 1_000).unwrap();
        assert_eq!((report.loaded, report.dropped), (1, 0));
        assert_eq!(with_log.held(&rec.name), Some(&rec));

        // Without the log the record is not admitted, as it would not be as an
        // announcement; the row goes.
        let (without, report) = restarted(&store, 1_000);
        assert_eq!((report.loaded, report.dropped), (0, 1));
        assert!(without.held(&rec.name).is_none());
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn an_own_record_published_here_replaces_a_replica_row() {
        let (mut svc, store) = replicated(1_000);
        svc.accept_announcement(record(1, 1, 1_000, &[]), 1_000)
            .unwrap();
        assert_eq!(store.len(), 1);
        svc.publish(record(1, 2, 1_001, &[]), 1_001).unwrap();
        assert_eq!(store.len(), 0, "the local resolver keeps the node's own");
    }
}
