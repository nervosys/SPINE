# Layer 3: Authority

Status: **implemented and CI-verified across Stages 6–13 (`3.0.0` release candidate, updated 2026-12-18). `src/spine-authority` implements grants, delegation chains, attenuation, eleven-step verification, signed revocation records and feed heads, signed receipts, and an atomic usage ledger (`docs/spec/03-authority.vectors.json` checked by `scripts/authority_v1.py`). `spine_core::authority` classifies all 21 native commands, enforces server-measured `cost`/`bytes` floors, durable replay-protected ledger, per-effect-class revocation staleness bounds, Layer 2 `RevocationFeedBundle` sync, bounded durable `ReceiptStore`, `TaskAuth` with `root_principal` tenancy, and opt-in `self_root_path` in `authority.mode = "required"` (and logs in `"audit"`). By owner decision, default `[authority] mode = "off"` and unsigned `HELLO_ACK` remain in place until independent external cryptographic review completes.** The choices the code had to make remain recorded under "Provisional decisions" and are reversible; the open questions at the end await external review.

Layers 1, 2, 4 and 5 are described as built in the neighbouring files. This layer exists as a library and a node-side gate, as the status line above says; the sections headed "draft" or superseded below are still the original proposal.

## Purpose

Every action on SPINE must answer three questions from the request alone:

1. Who is asking?
2. On whose behalf, through which chain of delegation?
3. Is this exact action within what was delegated?

There is no ambient authority. Being connected, being on an allowlist, or holding a session grants nothing. A request with no valid grant chain is refused.

## Terms

| Term | Meaning |
| --- | --- |
| Party | Anything with a layer-2 identity name: a person's key, an organisation, an operator, an agent instance, a node. |
| Owner | The party whose identity is the authority of a resource name. Only an owner can issue a root grant for that resource. |
| Grant | A signed statement by an issuer that an audience may perform stated actions on stated resources within stated limits. |
| Chain | An ordered list of grants, root first, in which each grant's issuer is the previous grant's audience. |
| Invocation | A request signed by the last audience in a chain, citing that chain. |
| Receipt | A statement signed by the party that performed an invocation, recording what was done. |

Roles such as principal, operator and agent are labels on links in a chain, recorded for audit. They carry no power of their own.

## Grant

A grant is a map with deterministic encoding, signed by the issuer: `{body, sig}`, with `sig` over the domain `spine-authority-grant-v1` (with its NUL) and the CBOR of `body`. The identifier of a grant is SHA-256 over `spine-authority-grant-id-v2` (with its NUL) and the CBOR of `body`; the signature is not covered (P55). Maximum encoded size 4096 bytes, at most 8 grants in a chain.

| Field | Type | Rule |
| --- | --- | --- |
| `v` | integer | Format version. Unknown versions are refused. |
| `iss` | identity name | Signer. |
| `aud` | identity name | The only party that may use or further delegate this grant. |
| `parent` | grant id or null | Null only in a root grant. |
| `role` | text | Audit label for `aud`: `principal`, `operator`, `agent`, `service`. |
| `res` | list of resource patterns | Exact names or a name plus path prefix. No other wildcards. |
| `act` | set | Subset of `read`, `invoke`, `publish`, `admin`. |
| `effect` | one of `read`, `reversible`, `irreversible` | Ceiling on the effect class (layer 5) of any operation invoked. |
| `delegable` | integer | How many further links may follow. Zero forbids delegation. |
| `nbf`, `exp` | time | Validity window. `exp` is mandatory. |
| `limits` | map | Optional ceilings: `calls`, `cost`, `bytes`, `rate`. |
| `caveats` | list | Optional further restrictions from a registered set. An unrecognised caveat causes refusal, never silent acceptance. |
| `nonce` | bytes | Makes otherwise identical grants distinct. |

### Attenuation

A grant with a parent is valid only if it is no broader than the parent in every field:

- every pattern in `res` is covered by a pattern in the parent;
- `act` is a subset;
- `effect` is no higher;
- `delegable` is strictly lower;
- the validity window lies inside the parent's;
- every limit is present and no higher wherever the parent sets one;
- every parent caveat is repeated.

Authority can therefore only shrink along a chain. A holder cannot grant what it does not hold.

## Invocation

An invocation carries:

- the chain, or grant ids for grants the recipient has already confirmed it holds;
- the operation and its arguments, or their hash;
- the recipient's identity, so it cannot be replayed to another party;
- a time and a nonce, so it cannot be replayed to the same party;
- a binding to the layer-1 session it was sent on;
- a signature by the audience of the last grant.

### Invocation body

An invocation is `{body, sig}`; `sig` is Ed25519 (strict) over the domain `spine-authority-invocation-v1` (with its NUL) and the deterministic CBOR of `body`. Its id is SHA-256 over `spine-authority-invocation-id-v2` (with its NUL) and the CBOR of `body` (P55). Maximum encoded size 4096 bytes, at most 16 resources.

| Key | CBOR type | Rule |
| --- | --- | --- |
| `v` | unsigned integer | Format version, 1. |
| `invoker` | byte string, 32 | The acting key; must be the last grant's audience. |
| `recipient` | byte string, 32 | The party that will perform the operation. |
| `session` | byte string, 32 | Binding to the layer-1 session it is sent on. |
| `nonce` | byte string, 16 | Single use per invoker. |
| `time` | unsigned integer | When it was made, Unix seconds, on the invoker's own clock. |
| `exp` | unsigned integer | Its own deadline, Unix seconds, chosen by the invoker: `time < exp`, `exp - time` at most the verifier's maximum invocation age (P57). |
| `res` | array of maps | The resources touched, each `{owner, path}`. |
| `act` | text | The action. |
| `effect` | text | The declared effect class. |
| `op` | byte string, 32 | Hash of the operation and its arguments. |
| `leaf` | byte string, 32 | Id of the last grant of the chain. |
| `cost`, `bytes` | unsigned integers | Declared amounts to charge against `cost` and `bytes` limits. |

### Verification

The recipient refuses unless all of these hold, checked in this order so that cheap checks come first:

1. The chain is within length and size limits.
2. Every grant parses, has a known version, has only recognised caveats, and names its issuer and audience by canonical keys (P62).
3. The root grant's issuer is a root the verifier trusts and the owner of every resource the operation touches.
4. Each grant's issuer equals the previous grant's audience, and its `parent` equals the previous grant's id.
5. Every signature verifies (strict Ed25519) against the issuer's key. Layer 2 has no key succession yet, so the issuer's current key is `iss`.
6. Every grant satisfies attenuation against its parent.
7. The current time is inside every validity window, allowing a stated clock skew.
8. No grant in the chain is revoked, to the recipient's stated staleness bound.
9. The invocation is signed by the last audience, names this recipient, is bound to this session, is not older than the maximum age, not dated in the future beyond the skew, not past its own `exp` (nor asking for a lifetime beyond the maximum age), not dated before the ledger's low-water mark, and its nonce is unseen.
10. The operation's resource, action and declared effect class fall within the last grant.
11. Stateful limits are not exhausted.

The step numbers name the rule that was broken. The order in which the rules are evaluated differs from the numbering in one place (P63): the part of step 9 that needs no signature (the invocation is well formed, cites the chain's last grant, is by its audience, names this recipient and session, is inside its own lifetime and above the low-water mark, and its nonce is unseen) is evaluated after step 4 and before step 5, and the invocation's own signature is verified after step 8. A request that breaks two rules is refused for the one evaluated first, which is not always the lower number: a stale invocation over a chain with a bad signature is refused at step 9, not step 5. Every refusal keeps its step number.

A refusal names the failed step and nothing else about the chain.

## Limits that need state

`calls`, `cost`, `bytes` and `rate` cannot be checked from the chain alone. The party that performs the operation keeps a counter for every grant id in the chain and charges an invocation against all of them. A delegate therefore cannot exceed its delegator's limit by splitting it among sub-delegates.

Limits are enforced per performing party. A grant covering resources served by several independent parties is limited separately at each one unless they share state. Grants intended to cap total spending should name one performing party.

## Revocation

An issuer revokes a grant by publishing a signed revocation record under its own name through layer 2, listing grant ids. Revoking a grant revokes everything below it. The record format, who may revoke and the feed head are specified under "Revocation records, feed heads, receipts and the ledger (part two)"; the draft text here is superseded where they differ (P19 to P23).

Verifiers cannot always reach the network, so revocation is bounded, not instant:

- every grant has a mandatory expiry;
- a verifier declares the maximum age of revocation data it will accept for each effect class;
- the default for `irreversible` is that current revocation data is required and the operation is refused without it;
- short lifetimes with renewal are preferred to long lifetimes with revocation.

## Receipts

The performing party returns a signed receipt for every invocation that had an effect:

| Field | Content |
| --- | --- |
| `inv` | Hash of the invocation |
| `chain` | Grant ids used |
| `op`, `effect` | Operation and the effect class it had |
| `result` | Hash of the result, or the error |
| `cost` | What was charged against limits |
| `time` | When it was performed |

A receipt is the audit record. With the chain, it shows who delegated, who acted, what was done and what it cost, verifiable by a third party without trusting either side. The implemented receipt differs from this table (P24, P25); see part two.

## Revocation records, feed heads, receipts and the ledger (part two)

This section is normative for the library. It defines the objects and how each is checked; it does not define how they are distributed. Encodings follow the grant conventions: deterministic CBOR (`spine-cbor`), text keys, byte strings for keys, ids, digests and signatures, closed maps (an unknown or missing key is refused), each object a map `{body, sig}` whose signature is Ed25519 (strict verification) over a domain string followed by the CBOR of `body`. Every domain string ends with one NUL byte (`\x00`).

### Revocation record

Domain `spine-authority-revocation-v1`. Maximum encoded size 512 bytes.

| Key | CBOR type | Rule |
| --- | --- | --- |
| `v` | unsigned integer | Format version, 1. Unknown versions are refused. |
| `revoker` | byte string, 32 | The signer. |
| `grant` | byte string, 32 | Id of the one grant being revoked. |
| `revoked_at` | unsigned integer | When the statement was made, Unix seconds. |
| `nonce` | byte string, 16 | Makes otherwise identical records distinct. |

The id of a record is SHA-256 over `spine-authority-revocation-id-v2` (with its NUL) and the canonical encoding of `body`; the signature is not covered (P55).

**Who may revoke, and how a verifier checks it.** The issuer of the revoked grant, or the issuer of any grant above it in the chain (the root's issuer may revoke any grant below the root). The record carries no chain, so the right is checked at step 8 against the chain being verified: a record counts for that chain only if the revoked grant is in the chain and the revoker is the `iss` of that grant or of a grant earlier in the chain. A record whose revoker issued nothing at or above the revoked grant in the presented chain is ignored for that chain. Because step 8 asks about every grant of the chain, revoking a grant revokes everything delegated from it. A revocation is permanent; there is no record that undoes one.

### Feed head and feed

A feed is a set of revocation records with a head signed by its publisher. Domain of the head `spine-authority-feed-head-v1`; maximum encoded size 512 bytes.

| Key | CBOR type | Rule |
| --- | --- | --- |
| `v` | unsigned integer | Format version, 1. |
| `publisher` | byte string, 32 | The signer. A verifier accepts heads from one key it trusts. |
| `seq` | unsigned integer | Increases with every head the publisher issues, including heads that add no record. |
| `as_of` | unsigned integer | The set is complete as of this Unix time (seconds). |
| `count` | unsigned integer | Number of records. |
| `digest` | byte string, 32 | SHA-256 over `spine-authority-feed-digest-v1` (with its NUL) and the ids of all records, sorted ascending as byte strings, concatenated. |

A verifier loads a feed from the records, the head, the trusted publisher key, the highest `seq` it has already accepted (or none) and its clock. The load is refused, with the first of these that applies:

1. the head or a record does not decode as the canonical encoding;
2. the head's version is unknown, its publisher is not the trusted key, or its signature does not verify;
3. `seq` is not above the last accepted `seq` (rollback);
4. `as_of` is after the verifier's clock;
5. there are more than 16384 records, a record appears twice, the count differs from the head's, or the digest differs from the head's;
6. a record has an unknown version or a bad signature, or a `revoked_at` after the head's `as_of`.

A loaded feed is immutable. A feed that has not loaded is the same as no data: step 8 refuses with `RevocationDataStale` under any bound, because the default bounds are zero and no data has no age.

**Step 8 with a feed.** The feed answers `Revoked` for a chain if some record in it names a grant of the chain and its revoker satisfies the rule above. Its freshness is `now - as_of`; the existing per-effect-class bounds (P8) are compared with it.

**What the head does and does not do.** It lets a verifier tell that a set has not been truncated, padded or paired with a head from another time, and that the data is as fresh as the publisher says. It does not stop a publisher from leaving a record out of every head it signs, from showing different verifiers different feeds, or from signing a fresh head while cut off from the revokers; it does not help a verifier that has lost its last accepted `seq` (it can then still be shown an old head, limited only by the staleness bounds); and it says nothing about records the publisher has not yet received, which is what the staleness bound is for.

### Receipt

Domain `spine-authority-receipt-v1`. Maximum encoded size 512 bytes. Signed by the invocation's `recipient`.

| Key | CBOR type | Rule |
| --- | --- | --- |
| `v` | unsigned integer | Format version, 1. |
| `recipient` | byte string, 32 | The signer, the party that performed the invocation. |
| `invocation` | byte string, 32 | SHA-256 over `spine-authority-invocation-id-v2` (with its NUL) and the canonical encoding of the invocation's `body`; the signature is not covered (P55). |
| `leaf` | byte string, 32 | Id of the last grant, as the invocation cites it. |
| `allowed` | boolean | Whether the invocation was allowed and performed. |
| `effect` | text or null | The effect class performed; null when denied. |
| `step` | unsigned integer or null | The verification step that refused, 1 to 11; null when allowed. |
| `calls`, `cost`, `bytes` | unsigned integers | Amounts charged. When allowed, `calls` is 1. When denied, all three are 0. |
| `result` | byte string, 32 | Digest of the result, opaque to this layer. All zero when denied. |
| `transcript` | byte string, 32 | Digest of the handshake of the connection the invocation arrived on, opaque to this layer (P60). All zero when the receipt is not tied to a connection. |
| `time` | unsigned integer | When it was performed or refused, Unix seconds. |

A denial receipt carries the step number and nothing else about why: no denial variant, no amounts, no result. Two denials at the same step give the same receipt body. A receipt is refused as malformed if `allowed` is inconsistent with the other fields, as above.

To check a receipt a party needs the expected recipient key. `verify` checks the form, the recipient and the signature. `matches` checks that the receipt is for a given invocation (its id), names the invocation's last grant and recipient, and records exactly the outcome and amounts of a given verification result; it does not compare the result digest. With the chain, the invocation and the receipt, a third party can check who delegated, who acted, what was done and what it was charged.

### Usage ledger

Charging is one operation on the performing party's ledger. The `Decision` that verification returns carries, for each grant of the chain in order, its id, limits and expiry, the accepted invocation's `time`, and a `floor`: the oldest `time` an invocation could have and still pass step 9's freshness check at `now`, which is `now - maximum invocation age` (not below 0). A charge:

1. is refused if the decision is malformed (lists of different lengths, or a grant twice);
2. raises the ledger's low-water mark `W` to at least `floor` and forgets the nonces whose invocation `time` is below `W`;
3. is refused if the invocation's `time` is below `W`, or if the invoker's nonce is recorded (both are reported as a replayed nonce, step 9: a nonce that may have been forgotten cannot be told from one that was used);
4. is refused if, for any grant of the chain that has a limit, one more call and the declared cost and bytes would pass `calls`, `cost`, `bytes`, or `rate` (calls in the 60 seconds before `now`, counted per second);
5. is refused if the first grant of the chain (the first of the decision's grants, the one the trusted root issued) already has as many remembered nonces as the per-grant quota allows (default 1024), or if the ledger is at a bound and holds nothing that may be forgotten (P64);
6. otherwise records the nonce and charges every limited grant of the chain.

Steps 1 to 5 change nothing visible, so a refused charge changes nothing: either every grant is charged and the nonce is recorded, or none. A nonce is forgotten only when its invocation's `time` is below `W` (see "The low-water mark"); when the table is full of nonces not below `W` the ledger refuses (fail closed) rather than evict one. A grant's usage record may be dropped once the grant has expired, since step 7 refuses it from then on. The in-memory ledger bounds nonces (default 65536), nonces per first grant of a chain (default 1024; everything delegated under one root-issued grant shares it, so a holder can only fill the table for its own subtree), grants with records (default 16384) and, per grant, one counter per second of the rate window. The ledger's nonces do not depend on the clock running forwards (see below); usage records and the rate window still follow the time passed in.

#### The low-water mark

The ledger keeps `W`, a time that only increases: `W = max(W, floor)` at every charge, with `floor = now - maximum invocation age`. Step 9 refuses an invocation whose `time` is below `W` (`InvocationBelowFloor`, step 9), after the freshness check and before the signature and nonce checks. A nonce is stored with the invocation's `time` `T` and is forgotten only when `T < W`.

The argument. Let an invocation with nonce `n` and time `T` be accepted at some moment. Then `T >= W` at that moment. `W` never decreases, whatever the clock does. The nonce `n` is forgotten only once `T < W`, and from then on the same bytes are refused by the check `T < W`, not by the nonce table. So no invocation is ever accepted twice: while `T >= W` its nonce is in the table, and after that `T < W` refuses it. A clock that steps backwards cannot make `T` fall back inside the window, because the window is bounded by `W`, not by the clock. The cost is availability: after a backward step of `d` seconds, invocations dated less than `W` are refused (fail closed) until the clock has caught up with `W + maximum invocation age`; a clock that steps forward by `d` seconds raises `W` by `d` and refuses invocations dated in between. Skew does not enter: `floor` uses only the age bound, and an invocation dated in the future is bounded by step 9's own `time <= now + skew` check.

`W` is durable in a store-backed ledger: it is written before any nonce row it made stale is deleted and before the charge that raised it continues, loaded at start, and a failed write refuses the charge (P56).

A mark ahead of the clock. `W` follows the clock forward and never falls, so a clock that is stepped far ahead and then corrected leaves `W` in the future, and every invocation is refused until real time reaches it. At start, once the stored mark is restored, a node that finds `W` ahead of `now` by more than the maximum invocation age logs a warning that says by how many seconds, that every invocation is refused until then, and names `spine authority reset-floor`; the gauge `spine_authority_floor_ahead_seconds` reports `W - now` (0 when `W` is not ahead) at start and at every scrape (P65).

The reset is offline. `spine authority reset-floor --config <spine.toml> --yes-the-node-is-stopped` opens the ledger store named by `namespace.records_path`, and if `W` is above `now + S` it writes `now + S` as the new mark and then deletes the nonce rows dated below it. `S` is the bound by which the node accepts an invocation dated in the future: `authority.skew_secs`, at most 300 (0 when the node accepts none). It prints the old and the new mark, and refuses, changing nothing, when `W` is not above `now + S`. Why a replay is not reopened: an invocation accepted with a correct clock was dated at or before the true time plus `S`, and the true time at the reset is not earlier, so it is dated at or before the new mark; if below it, the mark refuses it, and if at it, its nonce row is kept, because only rows below the mark are deleted. An invocation that was accepted while the clock ran ahead and is dated at or after the new mark keeps its row. The cost is that invocations dated in the next `S` seconds are refused. What this does not cover: an invocation dated in the future, between the new mark and the old one, that was accepted while the clock ran ahead and whose row was deleted after the old mark passed it; once the true time comes within `S` of its date, and while its own `exp` allows, it could be accepted again. Only a signer whose clock was ahead, or one that dated an invocation in the future on purpose, produces one. Charged limits are not touched. The command cannot detect a running node: the store has no lock it can test, so it is only the flag that says the node is stopped.

#### Durable ledger (node side)

`MemoryLedger` stays pure. It exposes the same charge in two halves: `plan_charge` runs every check and returns the records the charge would leave (the nonce with its invocation time, and for each limited grant the totals, the expiry and the whole rate window), and `commit` applies them and cannot fail. `restore_nonce`, `restore_usage` and `restore_floor` put records back exactly, `expire(now, floor)` raises `W` and drops and reports what has expired, and `charge` is `plan_charge` then `commit`. A caller with a store writes the plan first and commits only if the write succeeded.

`spine-core` does this in `DurableLedger` (`authority_ledger`), over a `spine_storage::StorageBackend` (the backend type the resource store and the name resolver use). Three namespaces, versioned in the name and in every row, integers big-endian:

| Namespace | Key | Value |
| --- | --- | --- |
| `spine-authority-nonces-v1` | invoker (32 bytes), nonce (16 bytes) | `01`, the invocation's `time` (u64), the id of the first grant of the chain (32 bytes): 41 bytes |
| `spine-authority-floor-v1` | the bytes `floor` | `01`, the low-water mark `W` (u64): 9 bytes |
| `spine-authority-usage-v1` | grant id (32 bytes) | `01`, calls, cost, bytes, expires (4 x u64), `n` (u16, at most 1024), then `n` pairs (second u64, calls u64): `35 + 16 n` bytes |

A charge writes the floor row when `W` has risen, then the nonce row, then the usage rows in chain order, and only then changes memory. A failed write refuses the charge (step 11) and memory is unchanged. A crash after the write and before the reply leaves the call charged although it did not run, which is the safe side for a limit and for a nonce. A failure between two rows leaves the backend ahead of memory (a nonce burned, or some grants charged for a refused call), never behind it.

On open the floor row is read, nonce rows dated below it and usage rows past their expiry (the latter relative to the node's clock) are not restored and are queued for deletion, and the rest are restored exactly: nothing is approximated. A nonce is never dropped on the strength of the clock at open. A row that cannot be read is never turned into "unspent": a key of the wrong length refuses the open; a floor row with an unreadable value sets `W` to `u64::MAX`, so every invocation is refused until an operator deletes it; a nonce row with an unreadable value (a row of the former 9-byte layout included) is kept with a time that is never below `W`, counted under the all-zero first grant, which no chain has; a usage row with an unreadable value is kept as exhausted (every total and the expiry at `u64::MAX`, a window that never ages). The only limit it does not refuse is a `cost` or `bytes` ceiling of exactly `u64::MAX` met by an invocation declaring none. Open reports the counts. The bounds are the same `LedgerConfig`; rows over a bound on open are all restored and charges are refused until they expire. Deleting rows of expired nonces and grants is done at most 64 per charge (and by `prune`); a failed delete is retried and never refuses a charge.

Not done: the backend has no multi-row transaction in this interface, so a charge is not atomic across rows; one node must be the only writer of a backend; the durability of a write is whatever the backend gives.

## Node enforcement

This section describes `spine_core::authority` (`src/spine-core/src/authority.rs`), what a node runs on a command that carries a grant chain. Since the fourth step of `00-wire.md` 1.5 a request can carry one: an `AUTH_REQUEST` holds the chain, a signed invocation and the command (`00-wire.md` 8.5), the invocation's `session` is the connection's `HELLO_ACK.binding`, and a node in `[authority] mode = "audit"` runs the gate for every one (`spine_core::authority_audit`). In `audit` the daemon **enforces nothing**: the command runs whatever the gate says, the verdict is logged and counted, and a signed receipt is returned only for an invocation the gate authorised and the command executed (`00-wire.md` 8.6). A plain `REQUEST` is not checked. Every connected client still has full control of the node.

In `required` (stage 5) the daemon **enforces**: a plain `REQUEST` is answered `authority_required` before its body is read, so it has no effect at all; an `AUTH_REQUEST` runs only if the gate authorised exactly that command, and is otherwise answered `authority_step_N` and does not run. `required` is not the default: the default mode is `off`, in which every client that can connect has operator-level access. `required` enforces but should not yet be relied on: `HELLO_ACK` is unsigned, there is no channel binding between a grant and the transport, and an invocation's `cost` and `bytes` are declared by the invoker, not measured. `required` is refused at start-up when the node cannot honour it (see "Configuration").

> Note 2026-12-18: two clauses of the paragraph above are out of date.
>
> - **Cost and bytes are no longer only declared.** `measured_command_cost` in `src/spine-core/src/authority.rs` gives a floor, taken before the command runs. `cost` is a fixed amount per command: `execute_binary` 5 plus one per 64 instructions of the program, `navigate` and `tool_call` 5, `store_knowledge`, `delete_knowledge`, `publish_name`, `publish_resource`, `delete_resource` and `mesh_call` 2, every other command 1. `bytes` is the length in bytes of the command body as received. The gate charges the larger of the declared and the measured amount against every limited grant and records that amount in the receipt (P70). Response bytes are not charged.
> - **Channel binding.** `IDENTIFY` can carry an RFC 5705 exporter on TLS, WSS and QUIC accepts (`00-wire.md` 6.6). That binds the proven key to the transport. An invocation's `session` is still the `HELLO_ACK` `binding`, not an exporter, and `HELLO_ACK` is still unsigned, so a grant or an invocation is not itself channel-bound. (Note of 2026-12-20: no longer so for invocations on the client to daemon path. `session` is now `SHA-256("spine-wire-session-v2" 00 || T || u8(len(channel)) || channel)`, which covers the exporter; see "Session binding" below. `HELLO_ACK` is still unsigned.)

### What is mediated

Every path by which a client action reaches an effect, in the build as implemented. "Gate" means: in `required` the command runs only after `AuthorityNode::admit_auth` returned an authorisation for exactly that command (the operation hash is taken from the same bytes that are decoded and run).

| Path | In `required` |
| --- | --- |
| Native TCP listener (plain, TLS, mutual TLS) | Gate. All three share `handle_session`, `answer_job`, `admit_auth_job`. |
| WebSocket listener | Gate. Same code path. |
| QUIC listener (`quic` feature) | Gate. Same code path. |
| Plain `REQUEST`, any of the 21 commands | Refused `authority_required` before decoding. No session is created, no charge is made to the rate limit beyond the frame itself, no log line (a counter, `spine_authority_required_refused_total`). |
| `execute_binary` sub-actions (navigation, knowledge storage, search broadcast made by a running program) | The invocation names one resource, `node/binaries`. A program that declares `network`, `storage` or `search` is refused `capability_denied` before it runs (`actions::capability_beyond_computation`), because its grant would not cover `node/outbound`, `node/knowledge` or the cluster. A program that declares only computation (and `memory`) runs. The daemon already refuses an action whose capability was not declared. |
| `mesh_call` command | Gate (`node/mesh`, `invoke`, `irreversible`). |
| Mesh application RPC (inbound call from a peer, `TaskService`) | Refused entirely: the node serves no application, the mesh answers `unsupported`. The mesh envelope carries no grant, so nothing could authorise it. `namespace.tasks_enabled = true` is refused at start-up with `required`. |
| Mesh name protocol (announcements, lookups, signed records) | Not mediated. Records are self-certifying and the cache is bounded; no command runs and nothing on the node changes except the bounded name cache. |
| `research` cluster paths (peer sessions, knowledge, proposals) | A build with the `research` feature cannot run `required`: it is refused at start-up, because peer data reaches state with no gate in front of it. |
| HTTP metrics and health listener | Not mediated. It is read-only, runs no command and exposes counters, the health and readiness documents and a dashboard page that lists the ids of the node's sessions, and binds the configured host. The ids are not usable on the native protocol, which names no session in a request. It is not a path to any of the 21 commands. |
| `spine-gateway` | A separate process and a separate client. By default it connects with `AgentClient::connect` and attaches no credentials, so against a node in `required` every request it forwards is refused `authority_required`. With `SPINE_GATEWAY_AUTH_*` set (P67, "The gateway and authority") it attaches credentials of its own and the gate treats it as any other holder of that chain; it holds that authority for all of its callers, and callers cannot present chains of their own through it. There is no bypass: the node refuses it like any other client. |

Residual: the gate decides per command, not per argument (see "What is not done"). The node's own background work (renewal of names it owns, persistence, the revocation reload) is not a client action and is not gated.

> Note 2026-12-18 on the row "Mesh application RPC". With `namespace.tasks_enabled = false`, the default, the node serves no application and the mesh answers `unsupported`. With `tasks_enabled = true` (which needs an enabled namespace and explicit `namespace.task_peers`) the node serves its durable task and knowledge RPC to those keys, and `required` accepts that configuration: `AuthorityConfig::validate_for_node` in `config.rs` permits it, because each inbound task request carries a `TaskAuth` and is verified through the same `AuthorityGate` (`namespace.rs` `task_application` passes the authority node to `TaskService::with_authority`, `src/spine-core/src/tasks.rs`). In `required` the start-up line says unauthenticated mesh task calls are refused. Ownership of tasks and knowledge follows the root grant principal. The earlier text, that the mesh application is refused entirely and `tasks_enabled = true` is refused at start-up, no longer holds.

### The gateway and authority

`spine-gateway` is a client of the node like any other, and by default it attaches no credentials. It can be given its own (P67), opt-in, with three environment variables that go together: `SPINE_GATEWAY_AUTH_CHAIN` (a chain file), `SPINE_GATEWAY_AUTH_KEY` (the key file of the chain's last audience; a path, never the key) and `SPINE_GATEWAY_AUTH_NODE_KEY` (the node's public key, 64 hex characters or a public key file). The formats are the ones "Bootstrapping" lists and the CLI's `--auth-chain`, `--auth-key` and `--auth-node-key` read (`spine_core::authority_files`). None set: nothing changes. Some set, one empty, a file unreadable or malformed, or a chain whose last grant is not for the key: the gateway refuses to start; it never falls back to plain requests.

With credentials, every command the gateway sends to the node (the session routes and the name and resource routes) is an `AUTH_REQUEST`, built with `Credentials::with_require_enforced(true)`: the client refuses a node in `audit` or `off` before it signs anything, because a node in `audit` runs a command its gate refused. A command the chain does not cover (wrong area, action or effect ceiling, an expired or revoked chain, a spent limit) is answered `authority_step_N`, which the gateway returns as 403 with its usual error body and does not retry. A receipt that does not verify is 502. While credentials are set, `POST /api/sessions` accepts only the configured backend address (403 otherwise), whatever `SPINE_GATEWAY_ALLOW_BACKEND_OVERRIDE` says, because the credentials name one node's key. The `ping` route sends a PING frame, not a command, and is not gated.

The limit that matters: the gateway's bearer token is still the only thing that authenticates an HTTP caller. With credentials configured, anyone who holds the token (or reaches the listener, with `SPINE_GATEWAY_ALLOW_UNAUTH=1`) can exercise everything the gateway's chain grants, and the node cannot tell them apart. The chain is the bound on what the gateway can do on the node, so it should be issued narrow (only the areas the deployment needs, the lowest effect ceiling, `delegable` 0), short-lived (an expired chain is refused on every call until the gateway is restarted with a new one) and is revocable at the node like any grant. Per-caller authority is not implemented: it needs a gateway protocol change.

### Bootstrapping

Run on the node's machine by the operator, with access to the node key file (`[namespace] key_path`):

- `spine authority keygen --out FILE [--public-out FILE]` makes a key (the node's, before the first start in `required`, or an agent's).
- `spine authority issue-root --node-key-file FILE --to PUBKEY --areas LIST --actions LIST --effect CLASS [--calls N --cost N --bytes N --rate N] [--ttl-secs N] --out CHAIN` writes a one-grant chain signed by the node key. The lifetime is mandatory and bounded: 24 hours by default, at most one year; there is no grant without an expiry.
- `spine authority pubkey --signing-key FILE` prints the public key of a key file (or of 64 hex characters of seed) again.
- `spine authority delegate --chain-file CHAIN --signing-key FILE --to PUBKEY ... --out CHAIN` extends a chain; the library refuses a grant broader than its parent.
- `spine authority inspect CHAIN` describes each grant, its window and limits and which of the 21 commands the last grant covers. It does not verify against a node's clock, revocations or ledger.
- `spine authority revoke --signing-key FILE --chain-file CHAIN [--grant-index N] --out FILE.rev` signs a revocation; it refuses to write one a node would ignore (the signer must be the issuer of that grant or of one above it).

**Whoever can read the node key file is the root of authority of that node**: it can issue a grant for any scope and any recipient. Guard it as the node's private key.

A client holds a chain file, its own key file and the node's public key, and passes them as `--auth-chain`, `--auth-key`, `--auth-node-key` (or `SPINE_CHAIN`, `SPINE_KEY`, `SPINE_NODE_KEY`) to any CLI subcommand, or builds `Credentials` and calls `AgentClient::with_credentials`.

### Revocation source

`[authority] revocations_path` names a file of revocations or a directory whose `*.rev` files each hold some (`spine authority revoke` writes one). Mode `required` needs it (an empty directory is fine) and refuses to start if it cannot be read once. The daemon re-reads it every `revocations_reload_secs` (default 30, 1 to 3600).

- A load is all or nothing: an unreadable file, a file over 8192 bytes, a line that is not a valid signed revocation, an entry of a directory with the extension `.rev` that is not a regular file, more than 16384 `.rev` files or more than 16384 distinct records in one load refuses the whole load (the same record in two files counts once). The gate also holds at most 65536 records over the life of the process; a reload that would take the union past that is refused the same way. The previous good data stays, the failure is logged (rate-limited) and counted (`spine_authority_revocation_reload_failures_total`).
- The set only grows while the process runs: a revocation whose file is deleted stays in force until restart.
- Whether the signer may revoke a given grant is decided per chain at step 8 (the signer must be the issuer of the grant or of one above it); a record by anyone else is held and has no effect.
- Staleness: the data is as old as the last load that succeeded. `revocations_max_age_secs` (default 120, at least the reload interval, at most 86400) is the bound for all three effect classes; past it every command is refused at step 8 until a load succeeds. A revocation file written at time T is therefore effective on the node at most `revocations_reload_secs` after it appears. The gauge `spine_authority_revocations_as_of_seconds` shows the time of the last good load.
- No network feed in this stage. A revocation by an intermediate issuer reaches a node only if its file is placed in the node's source. Distribution of those files is the operator's.

> Note 2026-12-18 on the last two bullets and the staleness bullet above. (1) `revocations_max_age_secs` is now the default bound, not the only one. Three optional keys set a bound per effect class: `revocations_read_max_age_secs`, `revocations_reversible_max_age_secs` and `revocations_irreversible_max_age_secs`. Each falls back to `revocations_max_age_secs` when unset, and each, when set, must be at least `revocations_reload_secs` and at most 86400 (`AuthorityConfig::revocation_bounds` and `validate`, `config.rs`). Step 8 uses the bound of the invocation's declared effect class. (2) A network source now exists as an option. `revocations_feed_name` names a self-certifying `did:` name whose signed resource holds a CBOR revocation feed bundle (a feed head and signed revocations). The daemon resolves and fetches it at start-up and on every `revocations_reload_secs` tick (`main.rs` `sync_revocation_feed`), and `required` accepts either `revocations_path` or `revocations_feed_name` as its revocation source. "No network feed in this stage" and "No signed feed is fetched" describe the file-only stage.

### Concurrency and the ledger

The gate verifies outside the ledger lock (P66, which replaces P33 and P50): the lock is held to read the ledger, released for the signature checks, and held again for the ledger checks and the charge, so of two concurrent calls with one nonce, or two that would together pass a limit, only one is accepted. Consequence: the ledger checks, the charge and, with a durable ledger, its write are serialised on one mutex per node; the up to nine signature checks are not. No measurement was made. Plain requests, malformed bodies and rate-limited requests never take the lock. Every `AUTH_REQUEST` is charged to the connection's command bucket before the gate runs.

Order: the nonce and the charge are written to the durable ledger, then committed in memory, then the command runs. A crash between the write and the run leaves the call charged and not run. If the command is refused after authorisation (`rate_limit` for a tool call, `session_capacity`), there is no receipt, the client sees that error code, and **the nonce and the charge are not refunded** (a retry needs a new nonce and counts against the limit). A command that ran and answered an error (for example `capability_denied` from `execute_binary`, `invalid_request` from a handler) is receipted, as a command that ran.

### Resource model

Every command is an operation on the node's own resource tree. The owner is the node's public key; the path is `["node", <area>]`, with nine areas: `session`, `outbound`, `binaries`, `knowledge`, `names`, `resources`, `status`, `mesh`, `tools`. A grant with the prefix pattern `["node"]` covers the whole node; a grant on `["node", "names"]` covers the name service only. Because step 3 requires the root's issuer to own every resource, only a chain rooted at the node's key can authorise a command.

A grant on `["node", "names"]` is the node saying who may use its name service. It says nothing about who owns a name: `publish_name` and `publish_resource` carry a record signed by the name's own key, and layer 2 checks that signature as it does today.

### Command classification

`classify` is a total function from a command to an action, an effect class and a node resource. Its match has no wildcard arm, so a command cannot be added without being classified. The rule for the effect class:

- `read`: nothing leaves the node and nothing on it changes.
- `reversible`: only the node's own state changes, in a way a later command or an expiry undoes, or the node sends namespace lookups whose form the caller does not control.
- `irreversible`: something leaves the node that the caller shaped and the node cannot recall (an HTTP request to a URL the caller chose, a call or a publication signed with the node's key), or code runs whose effect the node cannot bound.

Anything that makes the node send traffic, sign, execute or store is not the action `read`. No command needs `admin` yet.

| Command | Action | Effect | Resource | Reason |
| --- | --- | --- | --- | --- |
| `navigate` | `invoke` | `irreversible` | `node/outbound` | The node sends an HTTP request to a URL the caller chose; a request that has been sent cannot be recalled. |
| `get_ur` | `read` | `read` | `node/session` | Returns the page already loaded in the session. |
| `get_raw_html` | `read` | `read` | `node/session` | Returns the HTML already loaded in the session. |
| `execute_binary` | `invoke` | `irreversible` | `node/binaries` | Runs a caller-supplied program that may navigate, search and store; the node does not bound its effect. |
| `store_knowledge` | `invoke` | `reversible` (`irreversible` in a `research` build) | `node/knowledge` | Writes an entry to the node's store; a `research` build also broadcasts it to the cluster. |
| `query_knowledge` | `read` | `read` | `node/knowledge` | Reads the node's store. |
| `get_binary_capabilities` | `read` | `read` | `node/session` | Returns the capability list of the session's binary. |
| `resolve_name` | `invoke` | `reversible` | `node/names` | May send a mesh lookup and caches the record; the cache entry expires. |
| `resolve_names` | `invoke` | `reversible` | `node/names` | As `resolve_name`, for up to 256 names. |
| `find_providers` | `invoke` | `reversible` | `node/names` | Sends a capability lookup to the mesh and caches what comes back. |
| `publish_name` | `publish` | `irreversible` | `node/names` | The node stores a signed record and announces it; peers keep it until it expires. |
| `fetch_name` | `invoke` | `reversible` | `node/names` | Resolves the name and returns its endpoints; it dials nothing. |
| `crawl_names` | `invoke` | `reversible` | `node/names` | Resolves a bounded set of linked names. |
| `publish_resource` | `publish` | `irreversible` | `node/resources` | The node stores bytes and announces their signed binding. |
| `read_resource` | `read` | `read` | `node/resources` | Reads bytes from the node's own store. |
| `namespace_status` | `read` | `read` | `node/status` | Returns the node's identity and its peer list. |
| `mesh_call` | `invoke` | `irreversible` | `node/mesh` | The node signs a call with its own key and sends it to a peer, which may do anything with it. |
| `tool_call` | `invoke` | `irreversible` | `node/tools` | Runs a tool. The two tools that exist are pure, but the class must hold for any tool registered later. |
| `capability_query` | `read` | `read` | `node/tools` | Lists what the node offers. |
| `delete_resource` | `publish` | `irreversible` | `node/resources` | Removes a blob's bytes on the owner's proof; the bytes cannot be recovered from the node. The owner's proof is a second, independent check (P44). |
| `delete_knowledge` | `invoke` | `reversible` | `node/knowledge` | Removes this session's entries with a key; storing the value again restores the state. |

> Note 2026-12-18 on the row for `tool_call`, "The two tools that exist are pure". `tools.rs` (`capabilities`, `invoke`) now offers three: `spine.html/parse` and `spine.content/hash`, which are pure functions of the supplied text (at most 1 MiB), and `spine.wasm/execute`, which runs a caller-supplied compiled `SpineBinary` in the fuel-, memory- and capability-confined WASM sandbox (`execute_confined`; a dry-run call validates and estimates only). All three advertise the effect `read`. The gate still classifies `tool_call` as `irreversible` whatever the tool, so the third tool is not pure and the class is no longer only a precaution for tools added later.

### The gate

`AuthorityGate` holds the node's public key (the recipient), the trusted roots, the verification settings (skew, maximum invocation age, revocation staleness bounds), one usage ledger shared by all callers and one revocation set. `authorize` takes the encoded chain, the encoded invocation, the command about to run, the hash of the command body, the session value and the time. It refuses unless all of these hold, in this order:

1. The eleven verification steps pass (`verify_encoded_with_invocation`, which returns the decoded invocation so the gate decodes it once) against this node's key, the session value, the trusted roots, the revocation set and the ledger.
2. The invocation's `act` equals the command's action.
3. The invocation's declared `effect` is the command's class or a higher one, under the order `read` < `reversible` < `irreversible`. An invoker may declare more than the command needs, never less.
4. The invocation's `res` is exactly one resource, the command's node resource on this node. A wider resource, a deeper one, or an extra one is refused.
5. The invocation's `op` equals the hash of the command body.
6. The ledger records the nonce and charges every limited grant of the chain. With a durable ledger (`AuthorityGate::new_durable`) the rows are written first and a failed write refuses the call as step 11 (`LedgerUnavailable`); nothing else about the checks or their order differs (P37 to P43).

Checks 2 to 5 are the part of step 10 that the library cannot do, because it does not know what the operation is (P14). The ledger is locked briefly before check 1 to read it, not during the verification, and locked again for the ledger checks and check 6 together (P66), so of two concurrent requests with one nonce, or two that would together pass a limit, exactly as many are accepted as the grants allow. A refusal at any point records no nonce and charges nothing.

The operation hash is `SHA-256("spine-authority-op-v1" || 0x00 || bytes)` over the exact bytes of the command body as they were on the wire (P58). The node computes it from what it received; it is never taken from the caller. How the bytes reach the gate is the carrier's business.

A refusal gives the caller a step number (as a stable name, `authority_step_1` to `authority_step_11`) and nothing else. A failure of checks 2 to 5 is reported as step 10; a replayed nonce as step 9; a full ledger, or a first grant at its nonce quota, as step 11 (the log names which). The full reason is kept for the node's own log.

`receipt` signs a receipt for an authorised invocation once the command has run. The gate issues no receipt for a refusal.

### Single-user mode

`issue_self_root` is a pure function: the node's key grants an audience key the whole node tree, all four actions, the effect ceiling `irreversible`, no limits, the role `principal`, a validity window and a nonce the caller supplies, and delegation through as many links as a chain allows (7). A gate in single-user mode trusts the node's own key as the only root. The holder of that grant delegates narrower grants to agents.

### Configuration

The `[authority]` section of the node's configuration is parsed and validated. `mode` selects what the daemon does with an `AUTH_REQUEST` and reports the mode in `HELLO_ACK`; the other keys feed the gate in modes `audit` and `required`:

| Key | Default | Rule |
| --- | --- | --- |
| `mode` | `"off"` | `"off"`, `"audit"` or `"required"`. `"off"`: an `AUTH_REQUEST` is refused `authority_not_enabled` and its command does not run. `"audit"`: the gate runs for every `AUTH_REQUEST` and nothing is enforced (`00-wire.md` 8.5). `"required"`: every command needs a verified chain and invocation. The node refuses to start in `required` unless it can honour it: a `research` build, `namespace.tasks_enabled`, no node key file (the key is never created as a side effect in this mode), no `namespace.records_path` (the ledger must be durable), no `revocations_path`, or a revocation source that cannot be read at start-up. `server.allow_unauthenticated_remote` is orthogonal: it is about the transport and neither replaces nor weakens authority. At start-up the node logs one line stating the mode and what is and is not mediated. |
| `trusted_roots` | `[]` | Ed25519 public keys, 64 hex characters each, no key twice. Accepted as roots in addition to the node's own key. Under the resource model above they cannot authorise any command. In `audit` the node's key is `[namespace] key_path`, created on first use. |
| `skew_secs` | `0` | At most 300 (P7). |
| `max_invocation_age_secs` | `60` | 1 to 3600 (P11). |
| `revocations_path` | `""` | File or directory of revocations. Needed by `required`; optional in `audit`. |
| `revocations_reload_secs` | `30` | 1 to 3600. |
| `revocations_max_age_secs` | `120` | At least `revocations_reload_secs`, at most 86400. |

An unknown key in the section is refused.

> Note 2026-12-18: the table above is incomplete, and one row is out of date. Keys of `AuthorityConfig` (`config.rs`) that the table omits:
>
> - `revocations_read_max_age_secs`, `revocations_reversible_max_age_secs`, `revocations_irreversible_max_age_secs`: unset by default. Optional per-effect-class staleness bounds; an unset key falls back to `revocations_max_age_secs`. When set, each is at least `revocations_reload_secs` and at most 86400.
> - `revocations_feed_name`: `""` by default. An optional self-certifying `did:` `spine://` name whose signed resource holds a CBOR revocation feed bundle. A value that does not parse, or is not a `did:` name, is refused at validation.
> - `self_root_path`: `""` by default. When set in mode `audit` or `required` and the file does not exist, the daemon issues a single-user self-root grant for the node's own key (`AuthorityGate::issue_self_root`, the default lifetime of `authority_files::DEFAULT_TTL_SECS`) and writes it with owner-only permissions (`0600` on Unix). An existing file is left alone (P72).
>
> The `mode` row lists `namespace.tasks_enabled` and "no `revocations_path`" among the reasons to refuse `required`. Neither is exact now: `tasks_enabled` is accepted (see the note under "What is mediated"), and the revocation source may be `revocations_path` or `revocations_feed_name`; `validate_for_node` refuses `required` for want of a revocation source only when both are empty.

### What is not done

- **Enforcement by default.** Enforcement exists in mode `required` only. The default is `off`.
- **Session binding.** The invocation's `session` is the connection's `HELLO_ACK.binding`, 32 bytes the node draws per connection (`00-wire.md` 6.3). Layer 1's own session layer defines none; the binding is the wire's, not layer 1's.
  Changed 2026-12-20 (`docs/design/invocation-binding.md`, Option A): on the client to daemon path `session` is `SHA-256("spine-wire-session-v2" 00 || T || u8(len(channel)) || channel)`, where `T` is the digest of the `HELLO` and `HELLO_ACK` bodies (so it holds `binding`) and `channel` is the transport's RFC 5705 exporter value, empty where the transport has none (`spine-protocol` `identify.rs` `session_value`). The field's type and the invocation's encoding are unchanged; the old value is refused at step 9 and nothing negotiates between the two. In mode `required`, an `AUTH_REQUEST` on a connection with an empty `channel` whose peer is not on a loopback address is refused as `authority_step_9` before the chain is read, unless `authority.allow_unbound_transport` is set (default `false`). Mesh task calls still use the static value of `mesh_task_session_binding`. Provisional: the owner's to overturn.
- **Connection identity.** A connection that proved a key with `IDENTIFY` may carry only invocations by that key; a mismatch is refused at step 9 before the gate and consumes no nonce. An anonymous connection is not subject to the rule.
- **`did:`-rooted resources named by commands.** `publish_name` and `publish_resource` name a resource owned by the record's key. The gate does not extract it, so it cannot check a delegated `publish` grant from a name's owner. The record's own signature is still checked by layer 2.
- **Durable ledger in the daemon.** `AuthorityGate::new_durable` keeps the ledger in a backend and survives a restart (see "Durable ledger (node side)"). In mode `audit` the daemon builds a durable gate over its record store when `[namespace] records_path` is set and an in-memory one otherwise. In `required` the ledger is always durable. The revocation set is not persisted: it is rebuilt from `revocations_path` at start-up.
- **Revocation feeds.** No signed feed is fetched. The daemon reads signed revocation records from a local path (see "Revocation source"). In `audit` with no `revocations_path` the node still states an empty set complete as of now before each check, so nothing is refused as revoked.
- **Receipt distribution.** In mode `audit` the node returns a receipt in a `RECEIPT` frame before the `RESPONSE` of an authorised and executed `AUTH_REQUEST` (`00-wire.md` 8.6); it stores none, and signs none for a refusal (P25).
- **Mediation outside the 21 commands.** See "What is mediated": the mesh name protocol and the metrics listener are not gated; the gateway can use `required` only with a chain of its own, never per caller (P67); a `research` build cannot.
- **Per-argument resources.** The resource does not depend on the command's arguments: a grant cannot say which URLs, which tools or which names.
- **Fixed: the invocation was decoded twice.** `verify_encoded` discarded the invocation it decoded and the gate decoded it again. `verify_encoded_with_invocation` returns it with the `Decision`, the gate uses it, and `verify_encoded` is a wrapper over it.

> Note 2026-12-18 on three bullets above. "Revocation feeds: No signed feed is fetched": an optional feed is fetched when `revocations_feed_name` is set (see the note under "Revocation source"). "Receipt distribution: ... it stores none": when a storage backend is configured, which `required` demands through `namespace.records_path`, the node keeps receipts in `ReceiptStore` (`src/spine-core/src/authority_ledger.rs`, namespace `spine-authority-receipts-v1`). It is a ring of at most 4,096 receipts (`MAX_STORED_RECEIPTS`) keyed by invocation id; when it is full the oldest is evicted first, and it is reloaded at start-up. A receipt is written after the command has run and been answered, and a failed write is logged while the client still gets its receipt. Without a backend, as in `audit` with no `records_path`, nothing is stored. This is retention of the most recent receipts. It is not a durable audit log: older receipts are evicted, a refusal produces no receipt, and nothing makes the set complete. `spine authority list-receipts` reads the ring. Cost and bytes: see the note under "Node enforcement".

## Data cannot grant

Grants and invocations are a distinct message class at layer 1. Layer-4 objects have no field that can hold one. Content fetched by an agent can describe a grant, but nothing the stack does treats content as an invocation. This is the structural half of the defence against instruction injection; the other half is provenance labels in layer 4.

## How existing behaviour maps onto this

| Today | Under this design |
| --- | --- |
| Any client connected to the native server has operator-level access | Single-user mode: at first start the node issues itself a root grant over its own resources. Other clients need a grant from it. |
| Coordinator allowlist for signed mesh tasks | The worker's owner issues each coordinator a grant with `invoke` on the task interface. The allowlist becomes a set of issued grants. |
| Owner-scoped tasks and knowledge | Ownership is the root issuer of the chain that created the task. |
| Publication signed by the name's key | Unchanged for the owner. Delegated publication becomes possible through a `publish` grant. |

## Prior art considered

This is closest to authorization capabilities as in UCAN and ZCAP-LD. Macaroons were rejected because verification needs the root secret, so a third party cannot audit a chain. Biscuit's logic language is more expressive than this fixed field set; it was set aside for now because a fixed set is easier to specify, review and implement on constrained devices. These are references for reviewers, not dependencies.

## Provisional decisions

The pure core of this layer is implemented in `src/spine-authority` (grant and invocation types, one canonical encoding, attenuation, the eleven verification steps, revocation records and feeds, receipts, the usage ledger, independent vectors in `03-authority.vectors.json`). The draft above left several points open or ambiguous. The code decided each one in the most conservative direction so that it could be written. **None of these is settled**; each row states the alternative and what would change. The crate README lists the encoding, the bounds and the scope rule in full.

| # | Decision | Alternative, and what changes |
| --- | --- | --- |
| P1 | A party (`iss`, `aud`, resource owner, invoker, recipient) is a 32-byte Ed25519 public key, the key of a `did:` authority, not a full name. | Full names allow a grant to follow a rotated key but need layer-2 key succession (see P9) and change the types of `iss`, `aud` and `owner`. |
| P2 | A resource is `(owner key, path segments)`. Names with a query, a fragment or a trailing slash are refused as resources, as are segments that are empty, `.`, `..`, contain `/` or a control character; `blob:`, `cap:` and `host:` names cannot be resources. | Accepting them needs a rule for whether `/a/` and `/a` are one resource (layer 2 keys them differently) and whether a query narrows a pattern. |
| P3 | A prefix pattern contains its own base path as well as everything below it, compared segment by segment: `/data` contains `/data` and `/data/x`, never `/database`. | Strictly-below needs a second pattern form to name the base; the attenuation tables change. |
| P4 | `role` is a closed set of four labels (`principal`, `operator`, `agent`, `service`); `nbf` is mandatory; `res` and `act` are non-empty; `act` is a strictly ascending set. | Open roles, an optional `nbf` or unordered sets give several encodings of one meaning, so the canonical-form check would need to normalise. |
| P5 | Step 3 also requires the root's issuer to be in a list of trusted roots the verifier supplies (empty trusts none), in addition to owning the resources. | For `did:` names ownership is derivable from the name, so trusted roots could become an optional narrowing. |
| P6 (Q6) | The caveat registry is empty. Any caveat fails step 2 (`UnknownCaveat`) and the builders refuse to issue one. The rule that a child repeats every parent caveat is implemented and tested. | Registering caveats (for example a fresh co-signature from the principal for irreversible actions) adds names with defined arguments and a check at step 10 or 11. Approval by short-lived per-action grants needs no caveat. |
| P7 (Q7) | Time is Unix seconds (`u64`) passed in by the caller. Skew defaults to 0, is clamped to 300 seconds, and softens only the start of a validity window and the future bound of an invocation, never an expiry. | Symmetric skew accepts a grant just after it expired when the verifier's clock runs slow. Behaviour for devices with no clock is not defined. |
| P8 (Q1) | Revocation staleness bounds default to 0 for every effect class (only data as of now is accepted; no data refuses). A verifier raises a bound per class. Revocation distribution and record format are not implemented. | The draft defaults only irreversible effects to current data. Looser defaults for read and reversible make offline use easier. The bounds are already per class, so only defaults change. |
| P9 | Step 5 verifies against `iss` itself; layer 2 has no key succession. | When it exists, a fail-closed key-view parameter is added to `verify`. |
| P10 | An invocation cites the id of the last grant (`leaf`) and the full chain is supplied. The draft's "ids of grants the recipient already holds" is not modelled. | A confirmed-grant cache keyed by id saves bytes and bears on the privacy question (Q3); it adds a lookup before step 2 and a rule for cached expiry. |
| P11 | An invocation is accepted only if its `time` is at most 60 seconds in the past (configurable) and not beyond now plus skew. Nonces are 16 bytes supplied by the caller (the crate has no RNG) and unique per invoker. | The window bounds how long a ledger must remember nonces. A different window changes only the context. |
| P12 (Q5) | `calls` counts one per invocation; `cost` and `bytes` are the amounts the invocation declares; `rate` is calls per rolling 60 seconds. All are charged against every grant of the chain. `Some(0)` is a real limit. A grant without limits does not consult the ledger. | `cost` has no unit until layer 5 defines declared cost. Charging only the leaf would let a delegate exceed its delegator by splitting. |
| P13 | Verification is read-only. The caller records the nonce and charges (`Decision`) in the same atomic step that performs the operation. | A ledger that charges inside `verify` hides the atomicity requirement but forces a mutable, I/O-capable parameter into a pure function. |
| P14 | The invocation's `effect` is the class the invoker declares; the verifier does not know the true class of an operation. | A layer-5 registry from operation to effect class would let step 10 compare a computed class. |
| P15 | Superseded by P55 (stage 6). A grant id was SHA-256 over a domain and the whole signed encoding including the signature. | The draft says "hash of its signed bytes" without saying whether the signature is included. It was assumed that with deterministic Ed25519 the two coincide; they do not once an issuer signs the same body twice with a randomised signer, or a body is re-issued by a different signing implementation. |
| P16 | `session` is an opaque 32-byte value supplied by the verifier and signed in the invocation. | Layer 1 may define a handshake hash or channel id; the field type may change. |
| P17 | A refusal is one of several variants per step (`Denial::step` gives the step number alone, as the draft says). | Reporting only the step follows the draft sentence literally and loses information a caller may want. |
| P18 | `delegable` is a `u32`, strictly lower per link; a chain has at most 8 grants and an encoded grant at most 4096 bytes. | Different caps change constants only. Larger post-quantum signatures (Q4) would not fit the grant bound. |
| P19 (Q1) | Who may revoke: the issuer of the revoked grant, or of any grant above it in the chain. The right is checked at step 8 from the chain presented, so a record names only a grant id and a revoker key. | The draft says only "an issuer revokes a grant by publishing a record under its own name". Letting only the grant's own issuer revoke means a root cannot cut off a sub-delegation without the cooperation of the intermediate. Letting the audience also surrender a grant it holds adds `aud` to the authorised set; no format change. |
| P20 (Q1) | A record revokes exactly one grant id, carries an informational `revoked_at` (never after its head's `as_of`) and a nonce, and is permanent. Descendants are covered because step 8 checks every grant of the chain. | The draft says a record lists grant ids: one record for many ids saves signatures and makes partial publication possible. A reinstatement record would need a rule for revoke and reinstate in the same feed. |
| P21 (Q1) | Feeds: one trusted publisher key per feed, a head with a strictly increasing sequence, an `as_of` time, a count and a digest over the sorted record ids; a feed loads all or nothing, is immutable, and a feed that fails to load is no data. | The draft publishes each record "under its own name" through layer 2, which means one feed per issuer. A Merkle structure would allow inclusion proofs and incremental update; a transparency log would also expose a publisher that shows different feeds to different verifiers. The head here does neither. |
| P22 (Q1, Q7) | Freshness is the head's `as_of` against the existing per-effect-class bounds (P8, default 0). With no last-accepted sequence (first contact, or lost state) a rolled-back head cannot be detected; only the bounds limit its age. | Requiring a persisted last-accepted sequence before any use would close that, at the cost of a bootstrap rule. |
| P23 | `RevocationView` gains `chain_revoked(chain, ids)`, which step 8 calls instead of asking about each id; its default asks `is_revoked` for each id, so existing views behave as before. `RevocationFeed` overrides it to check each record's revoker against the chain. | Requiring `is_revoked` itself to be chain-aware is impossible, since it takes only an id. Filtering the feed against the chain before verification would move the same check out of the pure function. |
| P24 (Q3) | A receipt cites the invocation by hash and the last grant by id; it does not repeat the chain or the operation hash (both are reachable from the invocation). The invocation id is SHA-256 over its own domain and the signed encoding, as for grants (P15). | The draft lists the whole chain and the operation in the receipt: a receipt then stands alone and an auditor sees the delegation path without the invocation, at the cost of size and of disclosing more (Q3). |
| P25 | A receipt may record a denial (the step number only, zero amounts, zero result), not only an invocation that had an effect. Whether to issue one is the performing party's choice. | The draft has receipts only for invocations that had an effect. A signed refusal lets a requester prove it was refused; but anyone able to send an invocation can then demand a signature, so a performer under load may choose not to issue them. |
| P26 (Q5, Q7) | The ledger charges every limited grant of the chain and records the nonce atomically; a grant with no limit is not tracked; a nonce is kept until the low-water mark passes its invocation's time (P56) and is dropped only after that; a full table refuses to charge instead of evicting a live record; usage records go when the grant expires; `charge` returns an error and `Decision` carries the chain's limits, expiries, the invocation time and the floor. | Evicting the oldest nonce when full is simpler and bounds memory without refusing, but admits a replay inside the freshness window. A persistent or shared ledger needs the same atomicity from its store, which this crate cannot provide. |
| P27 | Size bounds: revocation, feed head and receipt at most 512 bytes each, a feed at most 16384 records, the in-memory ledger 65536 nonces and 16384 grant records by default. | Changing them changes constants only. A larger signature (Q4) would need larger object bounds. |
| P28 | A command is an operation on the node's own resource tree: owner the node's key, path `["node", <area>]`, nine areas, one resource per command, independent of the command's arguments. Only the node's key can root a chain that authorises a command. | One resource per command name gives finer grants but puts 21 names into grants and changes what a grant means whenever a command is added. Resources derived from arguments (the host of a `navigate` URL, the tool of a `tool_call`, the name being resolved or published) are finer still and need a canonical map from arguments to path segments; for `publish_name` and `publish_resource` that map is the `did:` name itself and brings in roots other than the node. |
| P29 | Classification is conservative: a command that makes the node send traffic, sign, execute or store is never the action `read`, so resolution is `invoke`; a request to a caller-chosen URL, a signed call, a publication and the running of a program or a tool are `irreversible`; `tool_call` has one class whatever the tool; `store_knowledge` is `irreversible` only in a `research` build. | HTTP defines `GET` as safe, so `navigate` could be `reversible`. A lookup could be `read`, since it changes nothing a caller can observe later. `tool_call` could take its class from the tool registry, where the two existing tools are pure. Each changes rows of the table, and with them which grants and which revocation staleness bound a command needs. |
| P30 | The gate requires the invocation's action to equal the command's, its declared effect to be the command's class or higher, its resources to be exactly the command's one resource, and its `op` to equal the hash of the command body. | Requiring the effect to be equal refuses an invoker that over-declares; over-declaring only costs the invoker a higher ceiling and a stricter staleness bound. Allowing a superset of resources accepts an invocation that claims to touch more than the command does. |
| P31 | A failure of the command binding is reported as step 10, a charge refused for a replayed nonce as step 9, any other charge failure as step 11. The caller is given `authority_step_N` and nothing else. | A twelfth step or a separate error for "this invocation is for another command" tells an honest client that its grant is wide enough and its request was built wrongly. That is more than "names the failed step and nothing else" allows. |
| P32 | `op` is the hash of the exact command body bytes as received, computed by the node; the domain string of the hash is P58 (it was none).  | A hash of a canonical re-encoding gives the same value for deterministic CBOR and is one more thing to get wrong. A domain-separated hash that also covers the request id binds the invocation to one request, not to one body; the nonce already makes an invocation single-use. |
| P33 | One lock is held across verification, the command binding and the charge, so all authorisations on a node run one at a time, signature checks included. | Verifying outside the lock and relying on the charge to re-check the nonce and the limits (it does both) runs verifications in parallel and gives the same outcomes and step numbers. Only throughput changes. |
| P34 | The single-user root grant is from the node's key to an audience key over the whole node tree: four actions, ceiling `irreversible`, no limits, delegable through 7 links, window and nonce supplied by the caller. It is not written to disk by this layer. | A narrower default (no `admin`, ceiling `reversible`) is safer and makes the first delegation of an irreversible command impossible without a second root. Issuing the grant to the node's own key keeps one key but needs the node's key online to sign every delegation. |
| P35 | The gate's revocation data is a local set of grant ids the operator vouches for, with a completeness time the caller states and that only moves forward. A new gate has no data and refuses everything at step 8. | Holding a signed feed (P21) needs something to fetch it. Treating a single-user node's own set as always current removes the need to state a time, but an intermediate issuer may revoke (P19) and the node would not learn of it. |
| P36 | Configuration: `[authority]` with `mode` `off` (default), `audit` (added with P45) or `required`; `required` is accepted only when the node can honour it (P46); unknown keys in the section are refused; `skew_secs` at most 300; `max_invocation_age_secs` 1 to 3600. | Accepting `required` and refusing every command fails closed and gives an operator a way to lock a node, but looks like working enforcement. A log-only mode needs the carrier as well. |
| P37 | The durable ledger is `MemoryLedger` plus a backend, in `spine-core`; `spine-authority` gains only pure pieces: `plan_charge` and `commit` (the two halves of `charge`), `restore_nonce`, `restore_usage`, `expire` and `usage_record`. | Giving the library a store trait would put I/O in a pure crate. Cloning the whole ledger to compute a charge, or recomputing the charge in the node, would copy up to 65536 nonces per call or duplicate the limit arithmetic in a second place. |
| P38 | A charge writes its rows, then changes memory. A failed write refuses the charge and leaves memory unchanged. | Changing memory first and writing after would admit a call whose limit is not recorded, and a crash would let it be spent twice. Writing in the background is faster and loses exactly what this layer exists to keep. |
| P39 | The nonce row is written first, then the usage rows in chain order. A failure or crash in between leaves the backend ahead of memory (a burned nonce, or some grants charged for a refused call), never behind. A crash after the write and before the reply counts a call that did not run. | Usage first leaves a charged call with a free nonce: a retry with the same nonce charges twice. Both orders err on the safe side; this one burns the nonce, which an honest invoker replaces. One `batch_put` per namespace would be closer to a transaction, but the two kinds of row are in two namespaces and the default `batch_put` is a loop; a single namespace with a kind byte in the key would allow it and is the alternative. |
| P40 | Two namespaces, `spine-authority-nonces-v1` and `spine-authority-usage-v1`, fixed-layout big-endian rows with a version byte; no CBOR. A row has a version so a later layout can be told from a corrupt one. | `spine-core` has no `spine-cbor` dependency and a Cargo change is out of scope; a fixed layout is smaller and has one encoding by construction. |
| P41 | On open, a nonce is restored if its time is not below the stored floor, a usage row if its `expires` is after `now`; expired rows are queued for deletion, at most 64 deleted per charge, and a failed delete never refuses a charge. A row re-written before its queued delete runs is removed from the queue. | Deleting everything on open is unbounded work at start. Deleting after a failed write retry refuses calls for the sake of housekeeping. A row left behind is dropped again on the next open. |
| P42 | A row that cannot be read fails closed: a key of the wrong length refuses the open; an unreadable nonce value is kept with a time that is never below the floor; an unreadable floor value refuses every invocation; an unreadable usage value is kept as exhausted. Counts are reported. | Dropping an unreadable usage row restores the grant to unspent, which is the failure this ledger exists to prevent. Refusing to open on every bad value is also safe but lets one corrupt byte take the node's enforcement down; the grant it belongs to is known from the key and is the only one affected. An operator releases it by deleting the row. |
| P43 | Rows over a bound on open are all restored and charges are refused (`LedgerFull`) until they expire. A charge that cannot be written is step 11, reported as `LedgerUnavailable`, with no new refusal cause. | Refusing to open after a configuration change that lowers a bound is safe but makes a restart fail; forgetting the excess admits replays. A new step or error for a store failure tells the caller more than the step number (P31). |
| P44 | `delete_resource` is `publish`/`irreversible` on `node/resources` and `delete_knowledge` is `invoke`/`reversible` on `node/knowledge` (answers to question 8 of `00-wire-revision.md` E, provisional 2026-11-24). A grant says the caller may use the node's store; the owner's proof of `00-wire.md` 12.2 says whose blob, and both must pass once the gate is called (it is not called yet). | `admin` instead of `publish` for `delete_resource` would be the first use of that action and let a grant be issued for deletes alone; a grant that may delete any publisher's blob would let the owner proof go (question 9). Neither is chosen. |
| P45 | The carrier is the frame `AUTH_REQUEST` (`0x12`) with the body `{auth: {chain, invocation}, command}` and the answer is a `RECEIPT` (`0x13`) before the `RESPONSE`, per request and not by handle (`00-wire.md` 8.5, 8.6; questions 2, 4, 5, 7, 11 and 16 of `00-wire-revision.md` E, provisional 2026-11-24). Mode `audit` runs the gate for every `AUTH_REQUEST`, runs the command whatever the verdict, and reports nothing about the verdict to the client; `off` refuses an `AUTH_REQUEST` (`authority_not_enabled`) and does not run it. The invocation's `session` is `HELLO_ACK.binding`; `op` is the SHA-256 of the command item's encoding; an identified connection carries only its own key's invocations (step 9, before the gate); the node's key is `[namespace] key_path`, created on first use; the node states an empty revocation set complete as of now before each check. | Handles save bytes and no cryptography (C3.1). An `audit` that blocks is `required`. A refusal that is visible in `audit` would let a client probe a node's chain bounds for free. Taking the node key from a separate setting, or refusing to start without a key file, changes the first start only. A timer that refreshes an empty set adds nothing; the real fix is a fetched, checked feed. |
| P46 | `required` starts only when it can be honoured: durable ledger (`records_path`), `revocations_path` readable at start, an existing node key file, `tasks_enabled` false, and not a `research` build. | Creating the node key on first start in `required` would leave a root of authority nobody holds. An in-memory ledger would let a restart replay every nonce and reset every limit. Allowing `research` or mesh tasks with a documented hole would ship a mode whose name overstates it. |
| P47 | In `required` a plain `REQUEST` is refused before its body is decoded, counted, not logged, and charged nothing. | Decoding first and refusing after costs CPU for an unauthenticated flood and lets a malformed body be answered differently from a well-formed one; logging each refusal lets a flood fill the disk. |
| P48 | Inbound mesh application calls are refused entirely in `required` (the node serves no application). | Carrying a chain in the mesh envelope needs a mesh format change in a crate this stage does not touch; serving the call without a grant is the hole being closed. |
| P49 | `execute_binary` programs that declare `network`, `storage` or `search` are refused in `required`. | Extending the invocation to several resources would let one grant cover a program's side effects but changes the one-resource rule of the carrier (C3); trusting the declaration without a refusal would let a `node/binaries` grant reach `node/outbound`. |
| P50 | P33 is kept: verify under the ledger lock. | Verifying outside the lock and charging inside needs a second consistency check between the two and has no measurement behind it; the cost is serialised signature checks per node, stated above. Revisit when a measurement shows it matters. |
| P51 | Revocations are a local file or directory read every `revocations_reload_secs`; the union only grows; a failed load keeps the last good data, which then ages to refusal at `revocations_max_age_secs`. | A network feed adds a fetch, a publisher key and a rollback check (parts exist in the library) and is a later stage. Replacing the set on each load would un-revoke a grant when a file is deleted. Keeping stale data forever would turn a broken source into silent non-revocation. |
| P52 | The authority log is limited to 20 lines a second, with a suppressed counter. | One line per refused request lets a flood fill the disk; dropping logs entirely hides refusals (the counters stay exact). |
| P53 | Superseded by P67. The gateway does not use `required`. | Giving the gateway a chain makes it the holder of ambient authority for every caller; passing callers' chains through needs a gateway protocol change. |
| P54 | The default mode stays `off`. Recommendation, not done: make `audit` the default in the next minor release, and require `required` (or an explicit `off`) for a non-loopback `host` after one release of field use. | Changing the default changes what every existing deployment does on upgrade; the owner decides. |

| P55 | Ids do not cover the signature (stage 6). A grant id is SHA-256 over `spine-authority-grant-id-v2` (with its NUL) and the canonical encoding of the grant's `body`. A revocation id and an invocation id are the same over `spine-authority-revocation-id-v2` and `spine-authority-invocation-id-v2`. The v1 domains are removed, not accepted. | With the signature inside the id (P15), an issuer who signed one body twice held two ids for one grant: revoking one left the other valid, and a `parent` link named only one of them. The 16-byte `nonce` of the body keeps distinct grants distinct, so nothing is lost. Provisional: the owner's to overturn. |

| P56 | The nonce table is governed by a monotone, durable low-water mark `W = max(W, now - maximum invocation age)` and not by the wall clock: a nonce is forgotten only when its invocation's `time` is below `W`; step 9 refuses `time < W` (`InvocationBelowFloor`); the mark is stored beside the nonces before it is relied on. Supersedes the replay horizon of P26. | With a horizon on the wall clock, a backward clock step brought an already-run invocation's `time` back inside the window after its nonce had been forgotten, and it replayed, across a restart as well. Now a backward step refuses (fail closed) until the clock catches up; it never replays. A large forward step also raises `W` and refuses what is dated in between until the owner clears it by deleting the floor row. Provisional: the owner's to overturn. |

| P57 | An invocation carries `exp` (unsigned integer, Unix seconds) beside `time`, chosen by the client. Step 9 refuses `now >= exp` and `exp - time` above the verifier's maximum invocation age (`InvocationStale`), and `exp <= time` as malformed (`InvocationMalformed`). Skew never extends `exp`. | Without a deadline of its own, an invocation dated inside the freshness window could be held by a relay and submitted at any moment of that window, and one dated in the future (the client used the unauthenticated `HELLO_ACK.time`) at any time up to the future date. A deadline the signer chose bounds how long a captured invocation lives to what the signer allowed, independently of any clock a relay claims. The side effect: an invocation dated exactly the maximum age ago can no longer be accepted (its `exp` is at most now). Provisional: the owner's to overturn. |

| P66 | The gate does not hold the ledger lock across verification. Three phases: (1) lock the ledger, read its low-water mark and whether the invocation's nonce was seen, release it; (2) verify (steps 1 to 11 and the gate's own checks 2 to 5) against that snapshot, which answers the two step 9 questions from what was read and answers every step 11 question with "nothing spent"; (3) lock the ledger, repeat the ledger-dependent checks against it (`recheck_ledger`: below the mark and nonce seen, step 9; the limits, step 11, from the one function step 11 uses), then charge. The revocation read lock is held throughout; the order is revocations, then ledger. The charge stays the authority: it checks the mark, the nonce and every limit again and records atomically, so two requests with one nonce, or two that together pass a limit, cannot both be accepted whatever their snapshots said; `recheck_ledger` only keeps the refusal's step and denial instead of a generic charge error. One change in refusal order: a request that fails a gate check (action, effect, resource or op) and would also exceed a limit is refused for the gate check, where it was refused at step 11. Nothing else changes: the snapshot is asked the same questions at the same point, so a stale or replayed invocation is still refused before any signature is verified. | A peer that sends chains with expensive but valid-looking requests held the one mutex for up to nine signature verifications each and stalled every connection of the node. P33 and P50 kept the lock and said to revisit with a measurement; the stall needs no measurement, only the observation that verification reads state and the charge re-checks it. Still serialised: the ledger checks, the charge and, with a durable ledger, the store write, all under the mutex. A request whose snapshot is stale pays for its signatures and is then refused in phase 3 (a replay that raced the first use of its nonce); that is bounded by the signature checks any request can already cause. Provisional: the owner's to overturn. |
| P67 | Supersedes P53. The gateway may hold authority credentials of its own, opt-in and off by default: `SPINE_GATEWAY_AUTH_CHAIN`, `SPINE_GATEWAY_AUTH_KEY` and `SPINE_GATEWAY_AUTH_NODE_KEY`, all three or none, in the formats the CLI already reads (see "The gateway and authority"). With them every command the gateway sends to its backend is an `AUTH_REQUEST` signed with the gateway's key and covered by the gateway's chain, built with `with_require_enforced(true)` so a node that does not enforce is refused before anything is signed; a command the chain does not cover is a 403 and is never retried without credentials; a bad or partial setting refuses start-up; while they are set a session may use only the configured backend address. The trade: the gateway becomes the holder of ambient authority for all of its callers, since its bearer token is still the only thing that authenticates an HTTP caller, so anyone holding the token can do everything the chain grants. The chain is the bound, and is issued narrow, short-lived and revocable. At start-up the gateway reads the chain's validity window (the tightest across its grants) and refuses to start on a chain that has already expired, warns when it expires within 24 hours, and reports the expiry as `credentials_expires_at` in `GET /health`; no wire or node change. | Rejected: pass-through of callers' own chains. An invocation is signed by the chain's last audience over the connection's `HELLO_ACK.binding` and the hash of the exact command bytes, and a caller's key must not be held by the gateway, so the caller would have to sign for a connection that exists only between gateway and node. That needs a gateway protocol change (a request that carries a chain and a pre-signed invocation, and a way to give the caller the binding first); it is not done. Also rejected: no credentials at all (P53), which leaves the gateway unusable in front of a `required` node. Provisional: the owner's to overturn. |
| P65 | A low-water mark that is ahead of the clock is reported and can be reset offline. At start the node warns when `W` is ahead of `now` by more than the maximum invocation age, and the gauge `spine_authority_floor_ahead_seconds` reports `W - now` (0 when not ahead). `spine authority reset-floor --config <file> --yes-the-node-is-stopped` sets `W` to `now + S` (`S` = `authority.skew_secs`, at most 300) and deletes the nonce rows dated below it; it refuses when `W` is not above `now + S`, prints the old and new mark, and cannot detect a running node (the store has no lock to test). A monotonic-clock guard on raising `W` was considered and is not done. | The mark never falls (P56), so a clock that stepped far ahead and was corrected refused every invocation until real time caught up, with no cap and no operator reset. Lowering to `now + S` reopens no replay of an invocation made with a correct clock: it was dated at or before the true time plus `S`, so it is below the new mark and refused, or at it and its row is kept. It does not cover an invocation dated in the future that was accepted while the clock ran ahead and whose row was deleted after the old mark passed it (see "The low-water mark"). The reset is manual and offline so that nothing lowers the mark on its own authority; a monotonic-clock guard (refuse to raise `W` by more than the time elapsed on a monotonic clock) would stop the mark running ahead but adds a second clock to trust, a restart resets a monotonic clock, and it is left for a decision of its own. Provisional: the owner's to overturn. |
| P64 | The nonce table has a quota of live nonces per first grant of the chain (`chain_ids[0]`, the grant the trusted root issued): `LedgerConfig::max_nonces_per_root_grant`, default 1024, not exposed in the daemon's configuration. A charge that finds the first grant at its quota is refused with `ChargeError::ChainNonceQuota`, reported as step 11 with its own reason in the log, after the replay checks and the limit checks and before the global bound. The nonce row stores the first grant's id (41 bytes), so the counts survive a restart; a count falls when the mark passes the nonce. | The table is shared (65536), and the holder of a chain with no `rate` limit could fill it with valid invocations until `LedgerFull` refused everybody until the mark passed. A quota per invoker would not help, since a holder can delegate to any number of keys of its own; the first grant is the part of a chain that one party cannot multiply. Everything under one root-issued grant shares one quota, so a holder can starve only its own subtree. It is not a rate limit: 1024 live nonces per grant is reached after 1024 invocations inside the window, and a grant that legitimately needs more must be issued as several root grants. The vectors state the order (`nonce-quota-per-first-grant`). Provisional: the owner's to overturn. |
| P63 | The cheap half of step 9 is evaluated before step 5, and the invocation's signature after step 8; the nonce is looked up before the invocation's signature is verified. Step numbers are unchanged. | Step 5 costs one signature verification per grant (up to eight) and a replayed, stale or misdirected request is the cheap case to refuse, so a flood of captured requests no longer costs eight verifications each. Looking the nonce up before the invocation's signature lets a caller without the key learn whether a given `(invoker, nonce)` was used; both values are only known to someone who has seen the signed invocation, who can already replay it. Provisional: the owner's to overturn. |
| P62 | A public key is canonical when its `y` coordinate, the low 255 bits read little-endian, is below `2^255 - 19`. `spine_name::pubkey::is_canonical` is the check on the bytes and `spine_name::pubkey::parse` is that check and the point decoding; every place that reads a key from the wire or a file uses one of them: grant `iss` and `aud`, invocation `invoker` and `recipient`, receipt `recipient`, revocation `revoker`, feed head `publisher`, the `IDENTIFY` key, the `delete_resource` owner, name record and succession keys, mesh envelope keys, `authority.trusted_roots`, `namespace.seed_keys` and the public keys of the command line. A grant, an invocation or a receipt that names a non-canonical key is malformed (step 2 `Malformed`, step 9 `InvocationMalformed`, receipt `Malformed`). | `ed25519-dalek` decodes a `y` of `2^255 - 19` or more by reducing it, so one key has a second 32-byte spelling that verifies the same signatures; RFC 8032 section 5.1.3 says to refuse it. Keys here are compared as bytes (a trusted root, an audience, an owner), so two spellings of one key would be two parties. The `spine-session` mesh handshake (`handshake.rs`) still decodes a key with `VerifyingKey::from_bytes` and is not changed in this stage. Provisional: the owner's to overturn. |
| P61 | Every signed or hashed domain string of the workspace ends in exactly one zero byte, has none before it, and is not a prefix of another; `src/spine-core/tests/domains.rs` lists them and checks this. The mesh session handshake labels of `spine-session` (`spine-mesh-hs-v1`, its `/initiator` and `/responder` forms, `spine-mesh-i2r`, `spine-mesh-r2i`) are an exception that is documented, not changed: they have no zero byte and one is a prefix of two others. | If one domain is a prefix of another, a signature over the longer message could be read as a signature over the shorter domain followed by other bytes. The rule held by habit; a test keeps it holding when a string is added. The mesh labels feed a key derivation and a transcript hash, are not prefixes of signed messages, and sit in the handshake this stage does not touch. Provisional: the owner's to overturn. |
| P60 | A receipt carries a `transcript`, `SHA-256("spine-wire-transcript-v1" \|\| 0x00 \|\| SHA-256(HELLO body) \|\| SHA-256(HELLO_ACK body))`, which the node takes from the connection and the client compares with its own; `MAX_RECEIPT_BYTES` stays 512 (the largest receipt of the vectors is 379 bytes). A client holding credentials that connects to a node in `off` gets an error and nothing is sent. `Credentials::require_enforced` (default false) makes the client also refuse a node in `audit`. | Without it a receipt is a signed statement with no connection in it: a node's receipt for one connection could be shown as the answer on another. It does not authenticate `HELLO_ACK`, which nothing signs, so a man in the middle who rewrites the handshake for both sides still changes both transcripts consistently; it names the handshake each side saw. A silent plain request to an `off` node dropped the credentials without telling the caller, who attached them because they expected the node to check them. `audit` still runs a refused command, so a client that depends on enforcement has to be able to say so. Provisional: the owner's to overturn. |
| P59 | A `delete_resource` proof is good once per connection. The message becomes `"spine-wire-delete-resource-v2" 00 \|\| hash \|\| binding \|\| owner \|\| nonce`; the command carries a 16-byte `nonce`; the node keeps the `(owner, nonce)` pairs of one connection (at most 1024, then it refuses) and refuses a repeat as `delete_refused`. | `binding` stopped a proof moving to another connection but not a repeat on the same one. A repeated delete is idempotent today, so the harm is small, but a proof that can be replayed is a proof a holder of the connection's traffic can reuse after the owner meant it once. The owner's key is in the message so the proof names whose it is. Refusing at the cap, not forgetting, keeps a connection from cycling nonces to replay an old proof. Provisional: the owner's to overturn. |
| P58 | `op` is `SHA-256("spine-authority-op-v1" || 0x00 || bytes)`, `bytes` being the encoding of the command item. `spine_protocol::auth::command_op` and the gate's `operation_hash` are one function. | A plain SHA-256 of caller-chosen bytes is a value any other layer that hashes the same bytes would also produce, so an `op` could be confused with, or reused as, another layer's digest of the same bytes. Provisional: the owner's to overturn. |
| P68 | Supersedes P48 and extends P46: mesh task RPCs (`spine-protocol::tasks`) carry an optional `auth: {chain, invocation}` object alongside the `TaskOperation`, bound to `session = SHA-256("spine-mesh-task-session-v1\0" || caller_pubkey || recipient_pubkey)` and `op = SHA-256("spine-mesh-task-op-v1\0" || cbor(op))`. In `required` mode `TaskService` requires valid `auth` matching the authenticated mesh peer key (`caller`), verifies through `AuthorityGate`, persists a signed receipt, and returns `"receipt"` hex in the reply; `tasks_enabled = true` is now admitted in `required` mode. | Refusing all mesh tasks in `required` mode (P48) blocked distributed task execution on enforcing nodes. Provisional: the owner's to overturn. |
| P69 | Extends P51 and P8: nodes support per-effect-class revocation staleness bounds (`revocations_{read,reversible,irreversible}_max_age_secs`, defaulting to `revocations_max_age_secs`) and a Layer 2 revocation feed resource (`authority.revocations_feed_name`, a `spine://did:.../` name carrying a canonical CBOR `RevocationFeedBundle { v: 1, head, revocations }`). The gate verifies the bundle via `RevocationFeed::load`, enforces monotonic `sequence` per publisher (idempotent on identical `(seq, digest, as_of)`, refusing rollbacks/equivocation), and advances completeness to `head.as_of` (never local wall-clock `now`). | Local files alone (P51) required out-of-band distribution; Layer 2 publication reuses signed records and content-addressed retrieval. Provisional: the owner's to overturn. |
| P70 | Extends P12: the node enforces server-measured `(cost, bytes)` floors (`measured_command_cost(cmd, command_bytes_len)`) and charges `max(declared, measured)` against every limited grant in the chain before committing to the durable ledger and signing the receipt. | Relying purely on client-declared `cost` and `bytes` let a caller declaring `0` bypass grant cost and byte budgets. Provisional: the owner's to overturn. |
| P71 | Issued authority receipts are persisted in a bounded durable ring (`spine-authority-receipts-v1`, capped at 4,096 receipts, evicting oldest) whenever a storage backend is configured, and are inspectable/verifiable offline via `spine authority list-receipts` and `spine authority verify-receipt`. | Ephemeral receipts were lost if a client disconnected before saving them; a bounded ring preserves audit evidence without unbounded disk growth. Provisional: the owner's to overturn. |
| P72 | Single-user self-root issuance is opt-in via `authority.self_root_path` (keeping default `authority.mode = "off"` until handshake review completes): when set in `audit` or `required` mode and missing on disk, the daemon issues a 24 h self-root grant for the node's own key (`0600` on Unix) without clobbering existing files; `spine authority issue-self-root` provides the same offline flow. | Automatic self-root issuance removes manual bootstrapping friction for single-user deployments while keeping default `mode = "off"` untouched. Provisional: the owner's to overturn. |

Open questions touched (none is resolved): 1 (P8, P19 to P23, P35), 4 (P18 and P27, bounds assume 64-byte signatures), 5 (P12, P26), 6 (P6), 7 (P7, P22, P26, P36). Question 3 (privacy) is touched by P10 and P24. Question 2 (confused deputy) is not touched. P28 to P44 are the choices of the node enforcement component and its durable ledger and are no more settled than the rest.

## Open questions

1. **Offline revocation.** Is there a staleness bound that is both safe for reversible effects and usable without a reachable authority? Unresolved.

> Not a fact to establish (2026-12-08): this is a decision. The code applies one staleness bound to every effect class: `AuthorityNode::attach_revocations` sets the `read`, `reversible` and `irreversible` bounds of the gate to the same `authority.revocations_max_age_secs` (default 120 seconds, at least `revocations_reload_secs`, default 30, at most 86,400), and `verify` refuses at step 8 with `Denial::RevocationDataStale` when the data is older, or when there is no data. Whether one bound is safe for reversible effects and usable offline is not a property the code can answer. (`src/spine-core/src/authority_audit.rs` `AuthorityNode::attach_revocations`, `src/spine-core/src/config.rs` `AuthorityConfig`, `src/spine-authority/src/verification.rs` `verify`.)

2. **Confused deputy.** A service holding many chains must use the caller's chain, never its own, when acting for a caller. The format allows this; whether the API makes the wrong thing hard is a layer-5 question.

> Not a fact to establish (2026-12-08): this is a decision. What the code does today: an invocation is signed over the connection's `HELLO_ACK.binding` and the hash of the command, and a connection that identified itself with `IDENTIFY` may not present an invocation signed by another key (`RefusalCause::IdentityMismatch`, reported as step 9); nothing in the node stops a service from signing with its own chain,; P67 records the gateway doing so for all its callers in its opt-in credentials mode. (`src/spine-core/src/authority.rs` `RefusalCause::IdentityMismatch`, `src/spine-core/src/authority_audit.rs`.)

3. **Privacy.** A chain reveals the whole delegation path to the recipient. Whether the principal's identity should be hideable from the performing party, while staying auditable later, is undecided.

> Not a fact to establish (2026-12-08): this is a decision. By default today every `AUTH_REQUEST` carries the whole chain, root first, up to eight grants, and the node reads all of it; there is no node-side cache of confirmed grants and no way to hide a principal. (`src/spine-protocol/src/auth.rs` `AuthRequest`, `src/spine-authority/src/verification.rs` `verify`.)

4. **Post-quantum signatures.** Chains multiply signature size. Ed25519 is 64 bytes per link; ML-DSA is kilobytes. The session layer is moving to hybrid key exchange, but signatures on long-lived grants are the more exposed asset.

> Not a fact to establish (2026-12-08): this is a decision. By default today every grant, invocation and receipt is signed with Ed25519 (64-byte `sig`, `ed25519_dalek`), and no ML-DSA or other post-quantum signature crate is a dependency of the root workspace or of `research`. (`src/spine-authority/src/grant.rs`.)

5. **Cost units.** `cost` needs a unit that means the same thing to both sides. Undefined until layer 5 defines declared cost.

> Not a fact to establish (2026-12-08): this is a decision. By default today `cost` is an unsigned integer in an invocation and a grant `limits.cost`, charged against the ledger as given, with no unit: the source comment says "layer-5 units (undefined yet)". (`src/spine-authority/src/grant.rs` `Limits`, `src/spine-authority/src/invocation.rs` `InvocationBody`.)

6. **Human approval.** Where approval of an irreversible action attaches: as a caveat requiring a fresh co-signature from the principal, or as a short-lived grant issued per action. The second is simpler; the first is more flexible.

> Not a fact to establish (2026-12-08): this is a decision. By default today neither mechanism exists: `KNOWN_CAVEATS` is empty, so any caveat fails step 2 (`UnknownCaveat`) and a co-signature caveat cannot be issued; a short-lived grant per action is possible with the existing grant format but nothing issues one on approval. (`src/spine-authority/src/grant.rs` `KNOWN_CAVEATS`.)

7. **Clock trust.** Validity windows assume roughly agreeing clocks. The skew allowance and behaviour for devices without a clock are unspecified.

> Resolved 2026-12-08 for the facts asked, with the design question left open: the skew allowance is specified in code. `VerifyContext::skew_secs` (configured as `authority.skew_secs`, default 0, reduced to at most `MAX_CLOCK_SKEW_SECS`, 300) is added only to the start of a window (a grant's `nbf`) and to an invocation's `time` being in the future, and is never applied to an expiry (`exp` of a grant or an invocation); an invocation older than `max_invocation_age_secs` (default 60) or living longer than that is refused as stale. Nothing handles a device without a clock: the verifier takes `now` as a parameter, and the daemon's `unix_now` returns 0 when the system clock is before the Unix epoch. Whether devices without a clock should be supported is a decision. (`src/spine-authority/src/verification.rs` `verify`, `VerifyContext`; `src/spine-core/src/config.rs` `AuthorityConfig`; `src/spine-core/src/main.rs` `unix_now`.)

Status 2026-12-08: 7 entries; 1 resolved, 6 are decisions, 0 still undetermined.
