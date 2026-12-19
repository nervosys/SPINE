# Discovery design study: Kademlia against a federated signed registry

Date: 2026-12-07. Status: study, not a decision. Every recommendation in this document is "Provisional: the owner's to overturn."

This document answers the first item of `COMPLETION_PLAN.md` Stage 10: "Design study: Kademlia against a federated signed registry, judged on Sybil exposure, unprovable absence and operating cost." It describes the code at the commit this file was written on, cites it by file and symbol, and says "not established" where the code or a measurement does not settle a point. Nothing here was run: no code was built, no test executed, no network simulated.

## 1. Question and criteria

The question is which way layer 6 (discovery) should be built so that an agent looking for a name or a capability gets an answer it can rely on. The layer must not rest on the install base of anything; it is judged only on what it does for an agent that starts with no registry, no operator and no prior contact.

**Sybil exposure.** A Sybil identity is a key that costs its holder nothing to mint beyond a key generation. The criterion asks how much of the discovery system an attacker controls per unit of attacker cost, and what that control lets the attacker do: occupy the nodes that answer for a key (eclipse), exhaust the storage of those nodes, crowd honest providers out of a ranked answer, or make honest operation more expensive. Cost is counted in key generations, proof-of-work attempts, money or operator time, and it is stated per identity and per neighbourhood.

**Unprovable absence.** Two different facts reach a resolver as the same message "no record":

- the name or capability does not exist, and
- it exists and the nodes asked did not return it (they withheld it, were unreachable, or never received it).

A system has *provable absence* when a resolver can be handed evidence that convinces it of the first fact and that a withholding party cannot produce for a name that exists. A proof of absence needs four things together: (a) a statement, signed by a party the resolver trusts, committing to the complete set of entries at some point; (b) a data structure in which "no entry for key X" is checkable against that commitment (a sparse Merkle tree or other verifiable map, or a sorted log with a neighbour proof; a plain list of entries cannot show a missing key without disclosing all of them); (c) a time or sequence in the statement, so the resolver knows how stale the claim is; and (d) a way for resolvers to detect that the signer showed different commitments to different parties (a split view). Without (d) the signer can prove absence to one resolver and presence to another. Even with all four, absence is relative: "absent from the log with head H at time T", not "absent from the world".

**Operating cost.** What it costs, in machines, bytes, bandwidth and people, to run the system at a stated size, who pays it, and what the cost of publishing and of looking up is for an honest agent. Where a figure is an estimate the arithmetic is shown; where no figure can be derived from the code it says "not established".

Two further properties are used throughout and are kept apart because the study turns on them:

- **Integrity**: an attacker cannot make a resolver accept a record the name's key holder did not sign.
- **Availability and freshness**: an attacker can still prevent a resolver from seeing a record that exists, or show it an older record that was validly signed.

Terms used, in the sense given here:

| Term | Meaning |
| --- | --- |
| Tree head | A signed statement of a log's size and root hash at a time |
| Inclusion proof | A Merkle path showing an entry is under a given root |
| Absence proof | A path in a sparse Merkle tree (or other verifiable map) ending at an empty leaf for the queried key |
| Split view | A log signing two different roots for the same size, or different histories for different parties |
| Eclipse | An attacker controlling the nodes a victim asks about a key |
| Disjoint-path lookup | Several lookups that share no intermediate node, with agreement required |
| Head (Option C) | A short signed statement of a name key, `seq` and record hash, stored in a log in place of the record |

## 2. What is built today

### 2.1 Identifier space and routing

- Keys are 256 bits (`spine_name::NameKey`). Distance is XOR compared as an unsigned big-endian number; the bucket index is 255 minus the leading zero bits (`NameKey::distance`, `NameKey::bucket_index`).
- A name's key is a SHA-256 of its canonical routing form (`SpineUri::key`). A capability's key is SHA-256 of `"cap:"` plus the lower-cased term (`spine_mesh::naming::capability_key`). A node's key is its Ed25519 public key used as is, not hashed (`MeshNode::name_key` in `spine-mesh/src/mesh.rs`, via `NameKey::from_bytes`). The consequence for Sybil cost is in section 2.6.
- The routing table (`spine_name::RoutingTable`) holds at most `DEFAULT_K` = 20 nodes per bucket. A node learned by referral is added only to a free slot; in a full bucket it replaces an entry only if this node has itself marked that entry unreachable (`RoutingTable::insert`, `mark_unreachable`). A node this node has itself heard from is refreshed with the local clock, never with the peer's claim (`RoutingTable::insert_observed`). Long-lived contacts are preferred. There is no rule about the diversity of addresses, networks or key prefixes within a bucket.
- The map from keyspace position to mesh identity is capped at `MAX_PEERS` = 1,024 entries, evicting the least recently established (`NameService::remember_peer`). A referral whose agent id is not derived from its key is dropped and counted (`AgentId::from_public_key`, `agent_id_mismatches`).

### 2.2 What a record is and what is signed

A `NameRecord` (`spine-name/src/record.rs`) holds the name, `seq`, `ttl_secs`, `published_at`, endpoints, capability terms, a content hash, links and a `meta` map, and a 64-byte Ed25519 signature over `signing_bytes` under the domain `SIGNING_DOMAIN` (`spine-name-record-v2\0`). Every field is covered. The name is `did:<key>`, so the signer must be the key in the name (`NameRecord::verify`); a record cannot be signed for another key's name. Limits: `MAX_RECORD_TTL_SECS` = 7 days, `MAX_CLOCK_SKEW_SECS` = 300 on `published_at`, at most 16 endpoints, 64 links, 64 capability terms, 64 meta entries, 1,024 bytes per string (`NameRecord::validate`, `validate_size`).

Ordering is `NameRecord::supersedes`: higher `seq`, then tombstone over ordinary record at equal `seq`, then later `published_at`, then greater signature. A tombstone (meta key `spine.revoked`) revokes a name for its own lifetime, at most 7 days. Optional key succession (a signed log of at most 64 entries, `spine-name/src/succession.rs`, `logbook.rs`) lets a name change key and be permanently retired; records are checked against the log held (`LogBook::authorise`), and a record whose head claim is ahead of the held log is refused as `NeedSuccessionLog`.

Capabilities are not separate objects. A capability is a term in the signed `capabilities` list of a provider's `NameRecord`; a provider record is the same object as a name record. There is no separate provider-record type, endorsement or attestation.

### 2.3 Replication and publication

- `MeshNameResolver::publish` stores the record in the local store, then `replicate` walks the keyspace toward the record's name key (`find_node`) and sends a directed `NameAnnounce` to up to K = 20 peers. It then does the same for each of up to `MAX_CAPABILITY_KEYS` = 8 capability keys (the first 8 terms in sorted order, `capability_placement_keys`), skipping peers already offered the record. One publication is therefore at most 9 walks and 180 sends. If no peer is addressable it sends one broadcast and reports `broadcast`.
- The earlier spec statement that no code path stores a record under the capability key (`docs/spec/02-names.md` 8.4) no longer holds: `replicate` and `NameService::accept_announcement_with_log` both use `capability_placement_keys`. The spec text is stale on this point and on the `last_seen` eviction rule (`RoutingTable` now ignores a referral's `last_seen`); it was not edited by this study.
- A receiver stores an announcement only if it is "responsible": fewer than K known nodes are closer to the record's name key or to one of its capability keys (`NameService::is_responsible_for`). With an empty routing table every key counts as near.
- There is no acknowledgement. `ReplicationReport::is_durable()` is false by construction; replicas are held in memory only and are lost on restart (`docs/SEED_RUNBOOK.md`, "Availability requirements").
- `MeshNameResolver::maintain` re-offers up to `maintain_batch` = 64 held records every `maintain_secs` = 3,600 to the nodes now closest. Re-announcing does not extend a record's life, because expiry is signed in. Owner renewal (re-signing before expiry) exists but is off unless `renew_owned_records` is set.

### 2.4 How a lookup ends

`Lookup` (`spine-mesh/src/naming.rs`) seeds its shortlist from `RoutingTable::closest_live` (nodes marked unreachable are skipped), queries `ALPHA` = 3 at a time, keeps the K nearest, and stops after `MAX_ROUNDS` = 16 waves or the 10 s `DEFAULT_LOOKUP_TIMEOUT`.

- A returned record counts only if it passes size, lifetime and post-dating checks, is not expired at the lookup's clock, passes the succession check, verifies, and its name key equals the queried key (`Lookup::absorb`).
- A **name** lookup is settled only when a record has been accepted and at least `min(QUORUM, answered + in flight + unqueried)` distinct peers have answered, with `QUORUM` = 3 (`Lookup::name_settled`). It then returns the best record by `supersedes`. One peer holding an old valid record cannot win by being first, but three answering peers that all hold only the old one can.
- A **capability** lookup collects providers until 20 are held or the shortlist is exhausted. A provider name already collected is not replaced by a later, higher-`seq` record of the same name (`Lookup::absorb`, the `!self.providers.iter().any(...)` test); the origin merges mesh results with local ones preferring the higher `(seq, published_at)` (`docs/spec/02-names.md` 4.8). Providers returned by one node are ranked by endpoint count, then recency, then name (`RecordStore::providers_of`); endpoint count is self-declared.
- A name that the node already holds fresh is answered locally with no walk (`NameService::resolve_locally`, called from `MeshNameResolver::run_lookup`). A locally held, unexpired, superseded record is therefore final until it expires or something supersedes it locally.
- Absence: a name lookup that ends with no record is `NotFound` only if at least one peer answered; if no peer answered it is an error and the origin reports the name as unavailable and does not cache an absence (`MeshNameResolver::settled`). The earlier statement in `docs/spec/02-names.md` 4.7 that "absent" is reported when every peer was unreachable is stale against this code. What is unchanged: a lookup in which the peers that did answer returned no record is `NotFound`, whether or not the record exists elsewhere, and the origin negatively caches it for 30 s.

### 2.5 What it costs to publish and to join

- **To publish a name:** one key generation and one signature. The code says so in its own comments (`spine_name::store`, doc of `DEFAULT_CAPACITY`; `NameService::accept_announcement`). No proof of work, vouch, stake or registration exists in the stack crates (`THREAT_MODEL.md`, Tier 3: "no Sybil resistance exists in the stack crates").
- **To publish a capability:** the same. Any key may list up to 64 terms, and the first 8 in sorted order are also placed at their capability keys. There is no cost per term and no check that the publisher can provide anything. The plan confirms this: "Today it costs one key generation."
- **To join as a node:** generate a key, run `spine-core` with `[namespace] enabled`, give a reachable address, and dial a seed (`MeshNameResolver::bootstrap`, `NamespaceConfig.seeds`, `dns_seeds`, `seed_keys`; `docs/SEED_RUNBOOK.md`). The seed's key is checked against `seed_keys` if configured; otherwise it is trusted on first contact, in memory only. The node then walks toward its own key to fill its buckets. No proof of work or invitation is required. A node's position in the keyspace is its own key, so it chooses its position by choosing which key to keep.

### 2.6 Limits per publisher and per node

| Bound | Value | Per what | Source |
| --- | --- | --- | --- |
| Records in a node's name store | 10,000 | node | `spine_name::DEFAULT_CAPACITY` |
| Tombstones in a store | half of capacity | node | `TOMBSTONE_SHARE_DIVISOR`, `RecordStore::put` |
| Records held per name key | 1 (the one that supersedes) | name key | `RecordStore::put` |
| Record lifetime | 7 days | record | `MAX_RECORD_TTL_SECS` |
| Terms, endpoints, links, meta per record | 64, 16, 64, 64 | record | `validate_size` |
| Capability keys a record is placed at | 8 | record | `MAX_CAPABILITY_KEYS` |
| Providers returned per query | 20 | query | `K` |
| Keyspace peers remembered | 1,024 | node | `MAX_PEERS` |
| Succession-log fetches | 8 per peer per 60 s; 64 wanted names | node | `MAX_LOG_FETCHES_PER_PEER`, `MAX_WANTED_LOGS` |
| Resource blob quota | per publisher key | node | `spine-core/src/resources.rs` (not discovery) |

There is no quota on how many records a publisher may have in the discovery store: one key holds one name, so the cap on records per party is the number of keys the party can mint, which is not limited. `HANDOFF.md` says the same: "Publisher keys are free to mint, so quotas bound a key, not a party."

When a store is full, the record whose *name key* is furthest from the node's own position is evicted, and an incoming record that would be furthest is refused (`RecordStore::eviction_rank`, `PutOutcome::Rejected`). Lapsed records are dropped first. The rank uses the name key even for a record the node holds because of a capability key, so a capability-placed record is ranked by a distance that has nothing to do with why it was sent there. Whether this makes capability records the first to be lost on a full store at network scale is not established.

### 2.7 What an attacker with N cheap identities can do today

Each row says what the attacker can do, what bounds it in the code, and whether the harm is to integrity or to availability and freshness.

| Attack | What the code does | Class | Bounded by |
| --- | --- | --- | --- |
| Forge a record for a name the attacker does not hold | Refused: `NameRecord::verify` checks the signature against the key in the name; `Lookup::absorb` checks the name key matches the query | Integrity | Ed25519 |
| Eclipse a key: place nodes nearer the key than the honest nodes | Possible. Node position is the node's own public key, so an attacker generates keys until one falls near the target. Estimate: if honest node keys are uniform and there are N honest nodes, a fresh key lands among the 9 nearest to a given target with probability about 9/N; filling 11 of the 20 nearest places needs about 11 x N / 9, roughly 1.2 N key generations. For N = 1,000 about 1,200; for N = 1,000,000 about 1.2 million. Each attacker node must also answer the handshake. No bucket or address diversity rule opposes this | Availability and freshness | key generation cost only; `RoutingTable` prefers long-lived contacts, so an attacker has to be present when a bucket has room, or after honest contacts fail |
| Withhold: eclipsing nodes return no record | A lookup in which the answering peers return nothing ends `NotFound`; the origin reports "not found" | Availability | none against withholding; the quorum rule needs only that one of the first answerers holds the record |
| Serve an older validly signed record | A node can hold or replay any record it once received until that record expires (at most 7 days from `published_at`; 3,600 s by default). The name quorum picks the highest `seq` among at least three answerers; if the attacker controls all answerers the old one wins. The owner's newer record, or a tombstone, is invisible to that resolver | Freshness | `MAX_RECORD_TTL_SECS`; `QUORUM` = 3; an owner who re-signs more often shortens the window |
| Hide a revocation | A tombstone expires like any record and can be evicted before it expires under store pressure (`docs/spec/02-names.md` section 9, items 10 and 11); the revoked record may then be served for the rest of its lifetime. A retire entry in a succession log is permanent only for verifiers that hold it | Freshness | 7 days; the log, when held |
| Fill stores | Each identity may publish one record per name key. Records are not charged to anyone. A node near the target keeps the 10,000 nearest-by-name-key records it is offered and refuses further distant ones, but records near it are accepted and displace distant ones. Worst-case record size is at least 224 strings of up to 1,024 bytes (endpoints 32, terms 64, meta 128), about 224 KiB before links, so a full store of worst-case records exceeds 2 GB; typical size and whether this is reachable in practice were not measured | Availability | `DEFAULT_CAPACITY`; 4 MiB frame; the cost of minting keys whose hash lands near a chosen node (a hash preimage search, not the key grinding above, because a name key is a hash) |
| Crowd out honest providers of a capability | Any key may list the term. A `FindProviders` answer returns 20 per node, ranked by endpoint count, which the provider chooses. An attacker lists 16 endpoints on every record and outranks honest providers | Availability and ranking | none beyond the 20-record cut |
| Make a name the attacker does not own unusable | A holder of an old key can sign fresh records for a verifier that lacks the succession log's newer entries (`docs/spec/02-names.md` 10.8) | Freshness | the verifier learning the log: `NeedLog` claims, logs carried with records |
| Flood referrals | Referrals are bounded in count and endpoint size (`bound_referrals`, `bound_endpoints`); a referral cannot overwrite an existing contact or choose its own `last_seen`. It can fill free slots | Availability | `MAX_PEERS`, bucket width |

### 2.8 The heart of the matter

Everything a resolver accepts is checked, so integrity is not what the attacker attacks. What an attacker with enough keys can do is decide which valid records a resolver sees and whether it sees one at all. The rows above that matter, withholding, serving an older record and hiding revocation, are exactly the cases where the resolver receives either nothing or a record that verifies. Neither case is distinguishable, from the resolver's side, from an honest network in which the name does not exist or has not changed. The signed 7-day lifetime bounds staleness for records already issued, and the quorum bounds it against a single peer. Neither can prove that nothing newer exists.

### 2.9 The three criteria against today's code

- **Sybil exposure:** unbounded. A key costs one key generation; a node's position is its own key; no admission cost, vouch, stake or diversity rule exists in the stack crates. `research/spine-cluster/src/sybil.rs` holds the only admission-cost code in the repository and it lives in the separate `research/` workspace, so nothing in the stack uses it (`COMPLETION_PLAN.md`, Stage 10 update of 2026-12-07).
- **Unprovable absence:** total. `LookupOutcome::NotFound` and the wire outcome `NotFound{name}` carry no evidence, and no path produces any. The only protection against a false "absent" is that a lookup in which no peer answered is an error and is not cached as an absence.
- **Operating cost:** borne by every node and nobody in particular. A node holds up to 10,000 records, 1,024 peers, and sends up to 180 messages per publication it makes. Replicas are not durable, so the cost of keeping a record alive is the owner's republication, which is off by default. Figures for memory, bandwidth and CPU under load were not measured; the runbook states that no sustained-load test exists.

## 3. Option A: keep the open DHT and harden it

All measures here keep lookups routed by key through peers that anyone can run.

| Measure | What it is | Sybil exposure | Unprovable absence | Cost |
| --- | --- | --- | --- | --- |
| Admission cost by proof of work | Require a proof, bound to the identity key and to an epoch, to be accepted into routing tables and to have records stored. `research/spine-cluster/src/sybil.rs` has `ProofOfWork`: Argon2id with 4096 KiB memory, 3 passes, 1 lane; difficulty counts leading zero bytes of the 32-byte hash, so each step multiplies expected attempts by 256 | Multiplies the key-generation cost by 256^d expected attempts per identity (d = 1: 256; d = 2: 65,536). The eclipse estimate above becomes about 1.2 N x 256^d Argon2id evaluations. Time per evaluation was not measured here: not established | None | Honest nodes pay once per identity. The proof in `sybil.rs` is bound to a `Uuid` node id, not to a key, name or time, and is checked only at registration with a minimum difficulty; it would need rebinding to an Ed25519 key and an epoch. Its "stake" is a number the caller passes; nothing verifies it |
| Vouching | An existing key signs a statement that another key may publish or join, with limits and an expiry. Records and routing entries from keys without a chain to an accepted root are refused or ranked last | Moves exposure from "keys" to "who will vouch". An attacker needs vouches; a compromised voucher is revoked by the authority layer (grants already exist: `spine-authority`) | None | Needs roots (see section 7, owner decision 2), and a vouching chain per publication; the grant machinery (`docs/spec/03-authority.md`) is a candidate carrier, not yet wired to naming |
| Stake | A deposit lost on proven misbehaviour | Prices the attack in money | None | The repository has no ledger or settlement; not established that one is in scope |
| Identifier constraints | Derive the node's keyspace position from something the node cannot grind: for example the hash of its key combined with a value that carries a proof of work, so that choosing a position costs the proof for each try (the S/Kademlia static-puzzle shape) | Removes free choice of position. The eclipse estimate becomes 1.2 N x (cost of the puzzle) instead of 1.2 N x (cost of a keygen) | None | Changes `NameKey` use for nodes: node ids stop being the raw public key (`MeshNode::name_key`), affects hello, ack, referrals and pins |
| Diversity rules in buckets | Limit entries per network prefix or per operator label in a bucket | Raises the cost of filling a bucket from one site | None | Needs data the stack does not carry: endpoints are free text (`NodeInfo.endpoints`); network-prefix limits assume the stack knows the network |
| Disjoint-path lookups | Run d lookups that share no intermediate node and require agreement (the S/Kademlia shape) | An attacker must hold a node on every path, not just the nearest few | None | d times the messages per lookup (currently up to 48 peers per lookup: 16 waves x 3) |
| Owner republish | Turn `renew_owned_records` on by default and shorten the TTL | Does not affect Sybil cost | Shortens how long an old record can be replayed: window is the TTL actually used | One signature and one `replicate` per record per interval; with the default 3,600 s TTL and the default 900 s lapse window, owner renewal fires when at most 900 s remain (`min(lapse_window_secs, ttl_secs / 2)`), so about one publication per 2,700 s per name |
| Caller-side cross-checking | Ask several nodes in different parts of the keyspace or through different seeds and compare | Forces the attacker to eclipse several views | None: all views may be eclipsed or may honestly lack the record | Extra lookups; the caller needs a choice policy |

**Honest limit.** None of these gives a proof of absence. Every measure raises the price of eclipsing a neighbourhood, or shortens how long an old record stays valid, but the resolver's evidence for "not found" remains "the nodes I asked returned nothing". A node that answers `no record` for a name that exists is indistinguishable from an honest node that does not have it. There is also no proof of freshness short of the TTL: a resolver holding a record with 6 days left cannot learn that a tombstone was published yesterday unless it hears from a node that holds it.

## 4. Option B: federated signed registry

**Shape.** A small named set of operators each run an append-only log of name and capability entries. The log is a Merkle tree over its entries. Each operator periodically signs a *tree head*: tree size, root hash, time, and a log identifier. Publishing a record means sending it to one or more operators, which append it and return an *inclusion proof* (a Merkle path from the entry to a signed head). To prove absence, each operator also maintains a verifiable map from name key (and capability key) to the latest entry, for example a sparse Merkle tree whose root is included in the signed head; an absence proof is the sibling path that ends at an empty leaf for the queried key. Clients keep a list of operator keys in their configuration, ask a quorum of operators, and compare heads. Clients and operators *gossip* the latest heads they have seen so that an operator that shows two different roots for the same size, or a smaller size later, is detected (split-view and rollback detection) and the pair of signed heads is a transferable proof of misbehaviour.

**What it buys.**

- *Provable absence relative to a log.* A client can verify "name K has no entry in log L at head H, signed at T" without trusting any single peer's silence. A withholding party cannot produce that proof for a name that is in the map, because the proof must hash to the signed root.
- *Freshness bound by tree-head age.* The client rejects a head older than a stated limit. A record's staleness is then bounded by the head age plus the time to publish, rather than by the record's 7-day lifetime. This is the form of staleness bound `docs/FIRST_PRINCIPLES.md` asks for in layer 3: "Revocation is checkable offline within a stated staleness bound."
- *Sybil exposure moved.* Identities no longer decide who answers; the operator set does. Minting keys no longer places anything near a target. A new key may still publish, so spam entries remain a problem for the log (see "What it costs" below), but they cannot displace honest entries from the answer to an exact-name lookup.
- *Records stay self-certifying.* The operator cannot forge a record, only omit one, because the `NameRecord` signature is unchanged. Operators add ordering and completeness, not authenticity.

**What it costs.**

- *Operators must exist, be named in client configuration, be paid for and be governed.* The set is a root of trust for completeness, not for integrity. Choosing it, rotating a compromised operator key, admitting or removing an operator and settling disputes are governance work that no code in this repository does today. This is owner decision 1 in section 7.
- *Censorship.* An operator can refuse to include a record. The answer is structural: clients check several logs and accept a record present in any one they accept; publishers submit to several; and a name can always be reached by direct addressing that needs no registry: `host:` names resolve to an unsigned `Address` record with no lookup (`NameRecord::for_host`, `LocalResolver::resolve`), and a `did:` name whose endpoint the caller already knows can be dialled directly and proved by the handshake. The honest cost of this answer is that a name reachable only through a registry that excludes it is, to that registry's clients, absent.
- *Absence is relative.* "Absent from log L" does not mean absent. A capability absence proof is weaker than a name absence proof, because a capability is a term over many providers: the map must be keyed by capability key and hold a commitment to the whole provider set for that term, or "no provider in log L" is not provable.
- *Growth.* Illustrative arithmetic (all inputs are assumptions, none measured): an entry of 200 bytes (name key, `seq`, record hash, `published_at`, TTL, signature) for a registry of 10^6 names, each updated once a week, gives 10^6 x 52 x 200 B = 10.4 GB per year per operator, kept for ever because the log is append-only. At 10^5 names the figure is 1.04 GB per year. If TTL-renewal re-signs are *not* logged (expiry stays inside the record, freshness comes from the head) the update rate falls to real changes only. An inclusion or absence proof in a tree of 10^6 entries is about log2(10^6), roughly 20 hashes of 32 bytes, 640 bytes, plus a bitmap in a compressed sparse tree. A naive depth-256 sparse path would be 256 x 32 = 8,192 bytes.
- *Machines and people.* Each operator needs durable storage for the log, a signing key kept offline or in hardware, a clock, and uptime. Query load is mostly signed heads and proofs, which can be cached and served by anyone. The people cost (key ceremony, on-call, abuse handling, legal) is not derivable from the code: not established. `docs/SEED_RUNBOOK.md` already states that "operating a public seed service (addresses, DNS, capacity, abuse handling, on-call) is outside the repository's completion criteria"; a registry is more demanding than a seed.
- *Bootstrap.* The client's first contact is a configured operator list, where today it is a configured seed list. The dependency is the same kind and larger in effect: the seeds cannot cause a wrong answer to be accepted; a registry that omits a name is believed unless another log has it.
- *Wire and record changes.* A resolve answer today is a closed wire type `NameResolution` (`docs/spec/00-wire.md` 12.5) whose `NotFound` carries nothing. A proof needs a new outcome carrying head, proof and operator signature, and a new publication command or mesh message. Log entries, heads and proofs are new serialised objects needing vectors.

**What a registry does not remove.** It does not stop spam in the registry (any key may still ask to be included; an operator needs its own admission rule). It does not make ranking honest: ranking by self-declared endpoint count (`RecordStore::providers_of`) is a separate problem that Stage 10's attestation item addresses.

## 5. Option C: hybrid

Use the registry only for what a DHT cannot give, statements about existence, absence and freshness, and keep bytes and provider location where they are.

**Smallest version.** A *head* is a signed, timestamped statement `(name key, seq, record hash, published_at, ttl)` signed by the name's own key (this can be a field set already inside `NameRecord`, or a record's hash) and submitted by the publisher to one or more logs. A log operator appends heads, signs tree heads, and serves inclusion proofs (and, if the owner wants absence proofs, a map root). The record itself, its endpoints, content and any succession log are not stored in the registry; they are fetched from anywhere: the DHT as built, the publisher directly, a mirror. A resolver that gets a record from any source checks that (1) the record verifies and (2) its hash matches a head with an inclusion proof against a tree head no older than the resolver's limit. A resolver that wants to know whether a newer record exists asks for the head for that name key. A resolver that gets no record from the DHT but a head from the registry knows the record exists and was withheld, and goes elsewhere (direct address, other mirrors, other logs).

What this does:

- A withholding DHT node can no longer make an existing name look absent to a resolver that consults the registry; it can only make it slow to fetch.
- An old record can no longer be passed off as current beyond the tree-head age limit, because the head for a higher `seq` is in the log.
- Registry operators see hashes and sequence numbers, not endpoints, so they are not a place where the content of the namespace is concentrated or can be rewritten.
- Operators need not store records, so growth is the head log only (the arithmetic in section 4, with an assumed 200-byte entry, and nothing for record bodies).
- The DHT stays: it is the way to locate bytes and providers, and a node with no registry configuration still resolves as it does today, with today's limits. This is the fallback behaviour owner decision 3 turns on.

What it does not do: it does not prove absence of a *capability*, which is a term over many records; it does not stop spam heads; it adds the operator set as a root of trust for completeness; and a resolver that cannot reach any log is back to today's assurance.

**Capability discovery under C.** The least-new-mechanism route is to keep provider discovery on the DHT, protected by Option A's admission cost, and to use logs only for statements about named providers (whether a provider the caller already knows of still exists and is current). Whether a log should also commit to the provider set per term is left open: a map keyed by capability key makes absence provable but gives the operator control of who is listed, which is the ranking problem again.

## 6. Comparison

"Today" is the code described in section 2. Cells for A, B and C are design claims, not measurements.

| | Today | A: hardened DHT | B: federated registry | C: hybrid |
| --- | --- | --- | --- | --- |
| Sybil exposure | Free: one keygen buys a position near any key; eclipse costs about 1.2 N keygens (estimate, section 2.7) | Priced per identity by proof of work, vouch or stake; still decided by identities | Moved to the operator set; spam entries need an operator admission rule | DHT exposure as A for bytes and providers; existence and freshness statements moved to operators |
| Unprovable absence | Yes, every "not found" | Yes; not reduced | No for names, relative to a log and head; capability absence weaker | No for names present in a consulted log; yes for capabilities and when no log is consulted |
| Stale-record exposure | Up to the record's remaining life, at most 7 days, plus a hidden revocation until its tombstone is seen | Shortened only by owner republish and shorter TTL | Bounded by tree-head age plus publication delay | Bounded by tree-head age for names with a head; as today otherwise |
| Censorship exposure | Eclipsing nodes can withhold | Same, at higher price | An operator can omit; answered by several logs and direct addressing | Withholding by the DHT is detectable; omission by every consulted log is not |
| Cost to publish | One keygen and one signature; up to 9 walks and 180 sends | Plus the admission cost | Plus a submission to one or more operators, with their admission rule | One DHT publication and one head submission |
| Cost to operate, and who pays | Every node pays for its own store and bandwidth; nobody is paid | The same, plus proof checking | Operators pay storage and signing (illustratively 10 GB per year per operator at 10^6 names, section 4); who pays is undecided | Operators pay head storage only; DHT nodes as today |
| Bootstrap dependency | Seed list, trust on first use for unpinned seeds | Same, plus roots if vouching | Operator list with keys, configured | Operator list for registry statements; seed list for the DHT |
| What must be trusted | Nothing for integrity; the answering peers for completeness and freshness | Same, plus the admission mechanism | The operator set for completeness; split-view detection depends on gossip | Operator set for completeness of heads; DHT for nothing |
| Wire and record changes | None | Admission proofs on hello, announce and routing entries; node id change if identifier constraints | New outcome with proof in `NameResolution`; log entry, head and proof formats; submit command | A head object and proof format; a resolve outcome that reports "exists, record withheld"; submit command |
| New code, rough (estimate by analogy, not a count) | None | Hundreds to low thousands of lines in `spine-name` and `spine-mesh` (the PoW check and its binding); more with disjoint paths | A log and verifiable map library of the order of `spine-name/src/succession.rs` (1,582 lines) and `logbook.rs` (472 lines), an operator daemon, client verification in `spine-core` and `spine-sdk`, and new wire work in `spine-protocol` | A head library (smaller than B's, no record storage), client verification, a submit path; A's admission cost for the DHT |

## 7. Recommendation

Provisional: the owner's to overturn.

Adopt Option C in two steps, with the first step useful whatever is decided about the second.

**Step 1: admission cost for publishing and joining on the DHT, plus caller-side cross-checking.** This is Option A's measures with the best return and no new trust root: bind a proof (or a vouch) to the Ed25519 key and an epoch for a capability publication, which is the next unticked item in Stage 10, and make a name lookup consult more than one path. It does not give proof of absence and is not offered as doing so. It makes the Sybil criterion's cost nonzero, which `docs/FIRST_PRINCIPLES.md` asks for in layer 6: "Publishing costs something: a vouch, a stake or proof of work." and in premise 6: "Discovery is by capability, and resists spam and Sybil identities by construction."

**Step 2: a signed head log, for the statements the DHT cannot make.** Heads of name records go to a small number of named logs; resolvers that configure logs check inclusion and a head age limit; absence of a name is provable relative to a log's map; records stay self-certifying and travel as today. This answers the unprovable-absence criterion for names and gives the "stated staleness bound" the project asks of revocation in layer 3. It is justified by the principle that "everything fetched is untrusted input to a system that can act": an agent acting on "the name does not exist" or "this is the latest record" is acting on a claim that today only an unaccountable peer's silence supports.

Why not A alone: it leaves every "not found" unprovable by construction. Why not B in full: it concentrates record content and capability listing in the operators, which turns the registry into the place where the namespace is edited, adds a large operating cost before any evidence it is needed, and conflicts with the project's reliance on self-certifying names ("Human-meaningful labels are attestations layered on top, never part of the trust path", layer 2). Why C and not B: the registry holds only hashes and sequence numbers, so it can omit but not rewrite, and the DHT remains the way to find content and providers.

**How the steps would be verified before anyone relies on them.**

- Step 1 is judged by the simulation measurements 1 to 4 in section 8: the cost ratio between attacker and honest publisher, and the fraction of lookups that return nothing or something old.
- Step 2 is judged by measurements 5 and 6: head and proof size, log growth, and the time to detect a split view.
- Neither step is accepted on the arithmetic in this document. The arithmetic only shows that the cost is of an order worth testing.

**What this recommendation does not say.** It does not say a registry must exist at launch, that the head log must be run by the project, or that the DHT should be removed. It also does not claim that Step 1 makes the DHT safe against a well-funded attacker: proof of work prices an attack and does not prevent it.

**Evidence that would change this recommendation.**

- If no party will operate more than one log, Step 2 gives one trust root and little detection; stay at Step 1 and state that absence is unprovable.
- If a simulation (section 8) shows the eclipse cost under Step 1's admission cost, at the sizes the project expects, is high enough that withholding is not a realistic attack, Step 2 loses much of its reason for names.
- If agents in practice only ever resolve names whose endpoints they already hold (direct addressing), existence and absence statements are rarely used and Step 1 alone is enough.
- If measured log growth or proof size exceeds the arithmetic here by an order of magnitude, the head format must be reduced before anything is built.
- If the capability case matters more than the name case, a per-term provider commitment is needed and the recommendation has to be revisited; this study did not design it.

**Decisions that belong to the owner.**

1. **Who operates logs**: how many, what operators, how they are chosen and replaced, who pays, and how a misbehaving one is removed and clients told. Option B and C cannot start without this. The study does not recommend specific operators.
2. **The admission-cost mechanism**: proof of work, vouching by existing keys under the authority layer, stake, or a combination; who the roots of a vouching chain are; the difficulty and its adjustment. Proof of work needs a time-per-attempt measurement that does not exist (not established).
3. **Whether names without a registry entry resolve at all**: if a registry is configured and a name has no head, a resolver may refuse, accept a DHT-only record with a lower assurance level, or require direct addressing. Each choice changes what absence means to an agent.
4. **Whether a record-level or head-level log entry is the unit**, and whether TTL renewals are logged (the growth arithmetic in section 4 depends on this).
5. **Whether capability absence needs to be provable.** If yes, the registry must commit to provider sets and takes on the ranking problem.

## 8. What this study did not do

- No code was built or run, and no test was executed. Statements about behaviour are readings of the source at this commit; "not established" marks where a reading was not enough.
- No measurement of Argon2id time per attempt, Ed25519 key generation rate, store memory per record, lookup success under churn, proof sizes or log growth. All figures above are shown with their arithmetic and assumptions, and are estimates.
- No adversarial simulation. The eclipse estimate in section 2.7 assumes uniformly distributed honest node keys, a single target, and that every attacker node is reachable and answers; it ignores routing-table state, referral paths and timing.
- No design of the log wire format, tree layout, head cadence, gossip protocol or operator governance beyond the shapes named above.
- Not checked: whether `SpineUri::capability(term).key()` is still used anywhere as a second capability key (`docs/spec/02-names.md` section 9, item 4 reports it); how the daemon at `spine-core` merges mesh results beyond what the spec says; behaviour at scale of capability records on a full store.

**What a simulation would need to measure.**

1. For N honest nodes and a given admission cost, the number of attacker identities needed to take a majority of the K nearest nodes for a target key, and the fraction of lookups for that key that return no record, an older record, or a tombstone-free answer.
2. The rate at which a name lookup with `QUORUM` = 3 is answered wholly by attacker nodes as a function of the attacker's share of the keyspace.
3. How long a superseded record remains served as a function of the TTL, the owner republish interval and the attacker's share.
4. Store occupancy and eviction under a flood of records from many keys, with and without capability placement, including whether capability-placed records are evicted first (section 2.6).
5. For a registry: head size, proof size, log growth per update rate, and the time to detect a split view as a function of gossip interval and the number of resolvers.
6. Time per Argon2id attempt on the weakest device the project intends to support and on an attacker's hardware, to turn a difficulty into a cost ratio.
