# Layer 2: Names (normative specification)

Status (updated 2026-12-16): normative specification for SPINE Layer 2 on branch `completion/agent-web`, checked by the independent Python reference (`scripts/names_v1.py`) and conformance test vectors (`docs/spec/02-names.vectors.json`) in CI. Section 10 (key succession) is normative and wired through local storage, the mesh, the daemon, the CLI and the gateway. All Stage 3 fixes (multi-byte URI parsing, lookup quorum and expiry, deterministic tie-break, `Unavailable` vs `NotFound`, capability placement, liveness-checked bucket replacement, bounded peer registries and records, strict Ed25519 verification, v2 record signing) are incorporated. Section 9 lists remaining known issues.

Primary sources: `src/spine-name/src/` (uri.rs, base32.rs, key.rs, record.rs, link.rs, lib.rs, store.rs, cache.rs, resolver.rs, routing.rs, frontier.rs), the naming code in `src/spine-mesh`, and the node glue in `src/spine-core`. Key words MUST and MUST NOT in the normative sections describe what a conforming implementation does; they restate the code, they do not change it.

## 1. Scope and terminology

In scope: the `spine://` name syntax, the `NameRecord` object and its signature, the record store and caches, the Kademlia-style lookup and the messages it exchanges, and publication and renewal. Out of scope: the session layer that carries the messages (layer 1) and authority (layer 3, `03-authority.md`).

| Term | Meaning in this document |
| --- | --- |
| name | A parsed `spine://` URI (`SpineUri`, uri.rs:141). |
| authority | The part after `spine://` up to the first `/`. One of four kinds: `did`, `blob`, `cap`, `host` (uri.rs:36). |
| origin | A name reduced to its authority and path `/` (uri.rs:319). |
| record | A `NameRecord` (record.rs:53). |
| routing key | `NameKey`, a 256-bit value; names and nodes share one keyspace (key.rs:18). |
| node key | A node's Ed25519 public key used directly as its keyspace position (mesh.rs:630). |
| store | `RecordStore`, a node's verified record collection (store.rs:43). |
| walk / lookup | An iterative Kademlia query (`Lookup`, naming.rs:214). |

All integers in the signed encoding are big-endian. "Hash" means SHA-256 (sha2 crate) everywhere.

## 2. Name syntax

### 2.1 Overall form

`spine://` authority [`/` path] [`?` query] [`#` fragment]. Parsing is `SpineUri::parse` (uri.rs:183-232).

Parse steps, in order:

1. Trim ASCII/Unicode whitespace from both ends of the whole input (uri.rs:184).
2. Require the 8-byte prefix `spine://`, compared case-insensitively. Otherwise `NotSpineScheme` (uri.rs:185-192).
3. Empty remainder is `InvalidAuthority("")` (uri.rs:194).
4. Split at the first `#`; the right side is the fragment (uri.rs:199). Then split the left side at the first `?`; the right side is the raw query (uri.rs:203). Then split at the first `/`; left is the authority, right (including the `/`) is the path; no `/` means path `/` (uri.rs:207-210).
5. Parse the authority (section 2.2), normalise the path (section 2.3), parse and sort the query (section 2.4). An empty fragment is dropped (uri.rs:230).

No percent-decoding or percent-encoding is performed on any component. Non-ASCII characters are accepted in path, query and fragment and are kept as is.

Canonical string form (`Display`, uri.rs:421-447): `spine://` + canonical authority + path, then `?` and `k=v` pairs joined by `&` (a pair with empty value prints as bare `k`), then `#fragment` if present. `FromStr`, serde `Serialize` (canonical string) and `Deserialize` (parses and rejects malformed input) are in uri.rs:450-470.

### 2.2 Authority kinds

The authority is split at the first `:` into tag and rest. The tag is lowercased before matching (uri.rs:79-83). No colon gives `InvalidAuthority`. An unknown tag gives `UnknownAuthorityKind` (uri.rs:123). The kinds:

| Kind | Grammar of `rest` | Canonical form | Source | Rejected |
| --- | --- | --- | --- | --- |
| `did` | base32 (2.5) decoding to exactly 32 bytes; an Ed25519 public key | `did:` + 52 lowercase symbols | uri.rs:84-86, 68 | any decode failure or length other than 32 bytes: `InvalidAuthority` |
| `blob` | same as `did`; a SHA-256 hash | `blob:` + 52 lowercase symbols | uri.rs:87-89, 69 | same |
| `cap` | trim, then lowercase; any string that is non-empty and contains no whitespace and no `/` | `cap:` + term | uri.rs:90-96, 70 | empty; contains whitespace or `/` |
| `host` | trim; non-empty. If the text after the last `:` is non-empty and all ASCII digits, it is a port (`u16`, must parse) and the part before it must be non-empty. Otherwise the whole text is the host. Host is lowercased | `host:` + host, plus `:port` when present | uri.rs:97-122, 71-74 | empty; port not fitting `u16`; empty host before a port |

Notes derived from the code:

- A `cap` term has no further syntax: no check for dots, character set or length (uri.rs:91-95). `Capability(t)` stores whatever passed. `SpineUri::capability` lowercases but does not validate (uri.rs:178-180).
- A `host` is not validated as a hostname or address. Any non-whitespace-trimmed text is accepted, including spaces inside it and characters that would not form a valid host. Only the final `:digits` suffix is interpreted.
- Because the host splits on the last colon, `host:fe80::1` parses as host `fe80:` with port 1, not as an IPv6 literal. The comment at uri.rs:102 claims bracketed IPv6 works; `[::1]:9440` does (host `[::1]`, port 9440) but a bare IPv6 address does not.
- `did` and `blob` have identical syntax and differ only in meaning. `is_self_certifying` is true for both; `is_immutable` is true for `blob` only (uri.rs:55-63).
- Kind semantics: `did` can sign records. `blob` can never have a record (section 3.2). `cap` names a set and cannot be resolved as a single name (resolver.rs:299). `host` resolves to a synthesised unsigned record (section 4.1).

### 2.3 Path normalisation

`normalize_path` (uri.rs:396-419). Split on `/`. Empty and `.` segments are dropped. `..` pops one segment if any (so it cannot climb above the root). A trailing `/` in the input is preserved if at least one segment remains. The result is `/` joined to each segment; if empty, `/`. Path comparison is case-sensitive. Test: `/a//b/./c` and `/a/b/x/../c` both become `/a/b/c` (uri.rs:557-564); `/../../etc/passwd` becomes `/etc/passwd` (uri.rs:567-571).

Consequence of preserving the trailing slash: `/a` and `/a/` are different paths, therefore different routing keys (section 2.6).

### 2.4 Query and fragment

Query: split on `&`, drop empty pairs, split each at the first `=`; no `=` gives an empty value. The pairs are sorted lexicographically by (key, value), so order is not significant (uri.rs:215-225). Duplicates are kept. The query does not take part in the routing key. The fragment does not either (uri.rs:257-261, 323-335).

### 2.5 Base32 (base32.rs: `encode`, `decode`, `decode_key`)

The alphabet is `abcdefghijklmnopqrstuvwxyz234567` (RFC 4648 section 6, lower case) with no padding.

- Encoding: the input bits are written most significant first and cut into 5-bit groups; a final partial group is padded on the right with zero bits. A 32-byte key is 256 bits, so 52 symbols, the last carrying one data bit and four zero padding bits. The empty input encodes to the empty string.
- Decoding accepts upper and lower case letters and nothing else. It MUST refuse a length of 1, 3 or 6 symbols modulo 8 (no byte string encodes to it) and MUST refuse a final group whose padding bits are not all zero. Hence a byte string has exactly one spelling up to letter case, and `decode_key` additionally requires exactly 32 bytes.
- The same codec spells a `NameKey` in JSON (key.rs: `key_bytes`) and a record signature in JSON (record.rs: `sig_bytes`).

History: before the change that accompanies the vectors, `decode` shifted the padding bits out without testing them, so several 52-symbol strings named one key. See `keys[].noncanonical_base32` and `invalid_names` in the vectors.

### 2.6 Routing key (uri.rs: `SpineUri::key`, `routing_form`)

The routing key of a name is SHA-256 over the UTF-8 bytes of `spine://` + canonical authority + normalised path. The query and the fragment are not part of it, so names that differ only there share a key and a slot in every `RecordStore` (store.rs: `put`, `get`). The signed name (3.3) does include them. The routing key has no domain separation (open issue 3). The vectors give the key of every name in `names[]`.

Capability routing key (spine-mesh naming.rs: `capability_key`): SHA-256 over `cap:` + lower-case term, with no `spine://` prefix and no trailing `/`. This is not `SpineUri::capability(term).key()`, which hashes `spine://cap:<term>/` (open issue 4).

### 2.7 Joining references

`SpineUri::join` (uri.rs:341-391) resolves a reference like an href. Absolute `spine://` references are re-parsed. A rooted reference replaces the path. Anything else is resolved against the base path's directory (up to and including its last `/`). The reference's own query and fragment replace the base's. Empty reference returns the base.

### 2.8 Non-ASCII input to the parser (resolved)

The earlier reading of this section found that `SpineUri::parse` and `SpineUri::join` could panic when byte 8 of the input fell inside a multi-byte character. The code now compares the scheme prefix through `str::get(..SCHEME.len())` (uri.rs: `parse`, `join`), which returns `None` rather than panicking. The vectors include non-ASCII paths, queries and fragments (`names[]`).

### 2.9 Resource id (lib.rs: `resource_id`, `verify_resource`, `validate_content_type`, `content_hash`)

`content_hash(bytes)` is plain SHA-256. A resource id is

    SHA-256( "spine/resource-id/v1" 0x00 || u32_be(len(content_type)) || content_type
             || u64_be(len(bytes)) || bytes )

so it commits to the content type as well as the bytes, and the prefix and length framing keep it from equalling the plain hash of any ordinary byte string and make ("a", "bcdef") and ("ab", "cdef") different. A content type is valid only in canonical form: 1 to 256 bytes of printable ASCII (0x20 to 0x7e), no upper-case letters, no leading or trailing space; otherwise `resource_id` returns `InvalidContentType`. `verify_resource(id, type, bytes)` recomputes the id and returns `ResourceIdMismatch` if it differs. `resource_id` is the only function that computes an id. `NameRecord::content_hash` holds a resource id, not a plain hash. Vectors: `resource_ids[]`, `invalid_content_types[]`.

## 3. NameRecord

### 3.1 Fields (record.rs: `NameRecord`, `Endpoint`; link.rs: `Link`, `Rel`)

| Field | Type | Signed | Notes |
| --- | --- | --- | --- |
| `name` | `SpineUri` | yes (canonical string, including query and fragment) | MUST have a `did` authority. |
| `seq` | `u64` | yes | Version counter. |
| `ttl_secs` | `u32` | yes | Default 3600 (`DEFAULT_TTL_SECS`). 0 is accepted and means expired at publication. At most `MAX_RECORD_TTL_SECS` (604800, 7 days): `sign` refuses more and `verify` fails with `TtlTooLong` (3.5). |
| `published_at` | `u64` | yes | Unix seconds, set by the publisher. A verifier with a clock refuses a value more than `MAX_CLOCK_SKEW_SECS` (300) ahead of it (3.5). |
| `endpoints` | `Vec<Endpoint>` | yes | Each `{transport, address, priority: u8}`; strings are free text. |
| `capabilities` | `Vec<String>` | yes | Free text. `with_capability` lower-cases; deserialisation does not, and the signature covers the string as stored. |
| `content_hash` | `Option<[u8; 32]>` | yes | A resource id (2.9) of the current representation. |
| `links` | `Vec<Link>` | yes | Every field of every link is signed: `rel`, `target`, `title` and `capabilities`. |
| `meta` | `BTreeMap<String, String>` | yes | Signed in byte-wise key order. The key `spine.revoked` is reserved: it marks a tombstone (3.7). |
| `signature` | `Vec<u8>` | n/a | 64 bytes of Ed25519; JSON form is unpadded lower-case base32. |

`Rel` is `child, parent, peer, provides, requires, alternate, describes, snapshot` or `Other(String)`. Its wire string is the lower-case name, and `Other` carries its own string. Deserialising `Other(s)` where `s` is exactly a built-in name yields the built-in variant (link.rs: `Rel::other`, `From<RelRepr>`), so the alias cannot come out of deserialisation; `Rel::parse` lower-cases and also maps built-in names. `Other("Mirrors")` keeps its case, which is signed. Constructing `Rel::Other("child")` directly in Rust is still possible and signs as `child` (open issue 1).

JSON shape (serde, record.rs and link.rs): an object with `name` (string), `seq`, `ttl_secs`, `published_at` (numbers), `endpoints` (array of `{transport, address, priority}`), `capabilities` (array of strings), `content_hash` (array of 32 integers or `null`), `links`, `meta` (object) and `signature` (base32 string). A link is `{rel, target}` plus `title` only when present and `capabilities` only when non-empty; `rel` is a string for a built-in relation and `{"other": "<name>"}` otherwise. Missing `endpoints`, `capabilities`, `content_hash`, `links`, `meta` and `signature` default to empty or null on input. The vectors carry this form as `records[].json`. This form is not canonical and is not what is signed.

### 3.2 Which names can have records

`NameRecord::new` fails with `NotSignable` unless the authority is `did`. `verify` fails with `NotSignable` for any other authority. `RecordStore::put` verifies first. Therefore a `blob:`, `cap:` or `host:` name can never be stored, cached via `cache_record`, or resolved from a store; `host:` records are synthesised (4.1).

### 3.3 Signed bytes (record.rs: `NameRecord::signing_bytes`, layout v2)

`str(x)` is a big-endian `u32` byte length followed by the UTF-8 bytes of `x`. Every count is a big-endian `u32`. Integers are big-endian. The signed bytes are the concatenation, in order, of:

| # | Bytes |
| --- | --- |
| 1 | `spine-name-record-v2` followed by `0x00` (21 bytes) |
| 2 | `str(name)`, `name` being the canonical string including query and fragment |
| 3 | `seq` (8 bytes), `ttl_secs` (4), `published_at` (8) |
| 4 | endpoint count; per endpoint, in stored order: `str(transport)`, `str(address)`, `priority` (1 byte) |
| 5 | capability count; per capability, in stored order: `str(term)` |
| 6 | `0x00`, or `0x01` followed by the 32 bytes of `content_hash` |
| 7 | link count; per link, in stored order: `str(rel)`, `str(target)`, then `0x00` or `0x01` followed by `str(title)`, then the count of link capabilities and `str(term)` for each in stored order |
| 8 | meta count; per entry in byte-wise key order: `str(key)`, `str(value)` |

Everything in the record except `signature` is covered. No field is terminated by a sentinel, so no string content can move a field boundary: the encoding is injective. Endpoints, capabilities, links and link capabilities are signed in stored order, so reordering them invalidates the signature; meta order does not matter. `str(rel)` is the wire string, so `Rel::Other("child")` and `Rel::Child` sign identically. `signing_bytes` is public API. The vectors give the bytes for every record in `records[]`; Python builds them from the structured description in `records[].record`.

### 3.4 Signature and verification (record.rs: `sign`, `verify`)

- Algorithm: Ed25519 over exactly the bytes of 3.3, no prehash, no context. The key is the 32-byte key of the `did:` authority of `name`.
- `sign` fails with `KeyMismatch` unless the signing key's public key equals the key in the name. It also fails, after that check, if the record breaks the lifetime rules of 3.5 (`TtlTooLong`, `MalformedTombstone`): no honest signer produces a record every verifier refuses.
- `verify` MUST fail with `BadSignature` unless the signature is exactly 64 bytes and the key in the name is a valid point, and then uses `verify_strict` (`ed25519_dalek::VerifyingKey::verify_strict`): in addition to RFC 8032 verification it rejects a small-order public key or R and a non-canonical S. The reference implementation's strict profile is RFC 8032 section 5.1.7 plus rejecting S >= L and a small-order A or R. `invalid_records[]` includes S + L and an identity public key with R = identity, S = 0 (accepted by non-strict verification).
- After the signature, `verify` applies the clock-free lifetime rules of 3.5 (`validate_lifetime`), so a record that verifies has `ttl_secs <= MAX_RECORD_TTL_SECS` and, if it carries the tombstone marker, is a well-formed tombstone. Every path that verifies untrusted input therefore enforces them.
- Verification is performed at every ingress (store put, resolver publish and cache, lookup responses, announcements, restore from disk). Signature validity does not depend on time.

### 3.5 Validity, expiry and lifetime bounds (record.rs: `validate_lifetime`, `validate_not_postdated`, `validate`, `is_expired`)

Constants: `MAX_RECORD_TTL_SECS` = 604800 (7 days), `MAX_CLOCK_SKEW_SECS` = 300.

- `expires_at = published_at + ttl_secs`, saturating. `is_expired(now)` is `now >= expires_at`. A record is fresh for `published_at <= t < expires_at`.
- Maximum lifetime. A record MUST have `ttl_secs <= MAX_RECORD_TTL_SECS`. `sign` refuses to sign more (`TtlTooLong`); `verify` fails with `TtlTooLong` for a signed record that has more; `validate_lifetime` makes the same test without a signature. The bound exists because a record cannot be recalled from a replica that never hears of its replacement or revocation: it limits how long a withdrawn or compromised record can keep resolving there to seven days from its `published_at`.
- Post-dating. A verifier that has a clock MUST refuse a record whose `published_at` is greater than `now + MAX_CLOCK_SKEW_SECS` (`PostDated`; `now + 300` saturates at the largest `u64`). Without it a signer extends a record's life by publishing it in the future. A record published in the past is never refused for that reason; whether it is still fresh is a separate test.
- Admission. `NameRecord::validate(now)` is the full check made on a record from outside: size (`validate_size`), then lifetime, then the bound on `published_at`. It is called, with the caller's clock and before `verify`, at: `RecordStore::put` (the bound on `published_at`, with `verify` supplying the lifetime rules), `LocalResolver::publish`, `LocalResolver::cache_record`, the daemon's resource store `ResourceStore::put_at` (the bound on `published_at`, before the authority check), `LocalResolver::persistent` (restore: a record that fails is skipped, like a bad signature), `NameService::publish`, `NameService::accept_announcement` (mesh announcements), `Lookup` (records and providers in lookup responses: size, lifetime, and the bound when the lookup was given a clock, which a lookup started without one is not), the gateway resource routes, the CLI `read_record`, and the agent client's `read_resource` and `fetch_resource_with` (the bound). Pure functions take the time as an argument; none reads a clock.
- Admission and key succession (section 10). Where the list above says `verify`, the check made is now the holder's `LogBook::authorise` (logbook.rs), which for a name with no succession log held, and a record with no `spine.succession` claim, is exactly `NameRecord::verify` (no lookup when the book is empty), and for any other record is `record_authorised` (10.6) against the best log held. This is the check at: `RecordStore::put`; `LocalResolver::publish` (the record and the persisted predecessor it is compared with), `cache_record`, `persistent` (logs and proofs are restored and validated first, then records) and `published_records`; `NameService::publish` and `accept_announcement` (through `put`, after the log carried by the announcement has been taken); `Lookup` (records and providers, against the service's book, after the logs carried by the response have been taken; a record the lookup already holds is judged again when a log is learned); the mesh builders `announce_name_with_log` and `announce_name_to_with_log` (sender side, against the log supplied); the CLI `read_record` when `--log` is given; and the daemon's resource store, `ResourceStore::put_at` (spine-core resources.rs), through the check the daemon installs with `with_record_authority`: `LocalResolver::authorise`, which is `LogBook::authorise` on the local resolver's book, read-only (decision 40). `PublishResource` offers the log sent beside the record to that resolver before the store judges the record. The resource store judges the record once, when the bytes are stored; it does not keep the record, and loading and reading a blob check its resource id only (decision 41). The client paths take the log from the caller, because a resolve answer carries none (decision 46): the agent client's `publish_resource_with_log`, `read_resource_with_log` and `fetch_resource_with_log` (`authorise_with_log`: the log is replayed from the key in the name, then `authorise_record`), and the CLI `upload --log` and `fetch --log` through them. Without a log, the agent client's `publish_resource`, `read_resource` and `fetch_resource_with`, the gateway resource routes and the CLI `read_record` with no log judge a record with no `spine.succession` claim by `verify`, as before, and refuse a record that carries one with `NeedSuccessionLog` (`authorise_without_log`), never as a bad signature and never accepted. Left on the inception key alone (`verify`), because they hold no log book: a `ResourceStore` built without `with_record_authority` (embedders and tests), and `Lookup::on_response` called without a book. At those a record of a rotated name signed by its current key is refused (it does not verify under the key in the name), and a record signed by a superseded key is still accepted (10.11). A record with no claim signed by a superseded key is also still accepted by a client that holds no log: it has nothing to say the key was superseded (10.6).
- Signature validity does not depend on time. Stores accept expired records (`put` does not test expiry). Expiry is applied at read time: `get_fresh`, `providers_of`, `handle_request`, and by sweeping.
- Publication at the origin rejects an already-expired record (main.rs `PublishName`, `PublishResource`).
- Clock: injected function returning Unix seconds (resolver.rs, naming_mesh.rs). The only tolerance is the 300 s skew above.

### 3.6 Ordering and conflict resolution (record.rs: `supersedes`)

`self` replaces `other` iff `(seq, is_tombstone, published_at, signature)` of `self` is lexicographically greater than that of `other` (`false` below `true`; signatures compared as byte strings). The second component makes a tombstone beat an ordinary record of the same `seq` whatever the arrival order; between two ordinary records, or two tombstones, the rule is the earlier `(seq, published_at, signature)` order. The signature is the final tiebreak, which makes the order total over distinct records, so replicas converge when they see the same set. Records are compared only within one routing key (same authority and path; query and fragment ignored).

- `RecordStore::put`: an existing record for the key is replaced only if the new one supersedes it; otherwise the outcome is `Superseded` and the stored record is kept.
- `LocalResolver::publish`: a different record that does not supersede the stored one returns `StalePublication`; offering the identical record again is accepted as a no-op.
- A publisher that signs two records with the same `seq` and `published_at` is not detected or penalised; replicas converge on the one with the greater signature, which the publisher does not control.
- `seq` is a bare counter chosen by the signer: no chain, no hash link, no required step of one. `renewed` verifies the old record, increments `seq` by one (checked: `SequenceExhausted` at `u64::MAX`), sets `published_at` and `ttl_secs`, and re-signs.
- The resolver cache does not compare `seq` (cache.rs: `ResolverCache::put`), so a node can cache an older valid record over a newer one (8.6 g).

### 3.7 Tombstones (revocation) (record.rs: `NameRecord::tombstone`, `is_tombstone`)

A tombstone withdraws a name. It is not a new signed object type: it is an ordinary `NameRecord`, signed with the unchanged layout v2 (3.3), for the same name as the records it withdraws.

- Encoding. The `meta` entry `spine.revoked` with value `1` (`REVOKED_META_KEY`). Because `meta` is signed (3.3, row 8), the marker is covered by the signature, and no byte of the layout changes: the signing domain stays `spine-name-record-v2`, and every existing record keeps its bytes and signature. `is_tombstone` is true iff the key `spine.revoked` is present.
- Shape. A well-formed tombstone has `meta` equal to exactly `{spine.revoked: "1"}`, no endpoints, no capabilities, no content hash and no links, and `ttl_secs` equal to `MAX_RECORD_TTL_SECS`. Anything else carrying the key (another value, extra metadata, content, a different ttl) is refused with `MalformedTombstone`, by `sign` and by `verify`.
- Supersession. A tombstone has a `seq` above that of the records it withdraws and supersedes them by 3.6. Replicas converge on it by the same rule as for any record.
- Holders. A store, resolver or replica that holds a fresh tombstone for a name MUST NOT accept a record for that name of the same or lower `seq` (it does not supersede, 3.6: `RecordStore::put` answers `Superseded`, `LocalResolver::publish` answers `StalePublication`) and MUST answer a resolution of the name with the distinct outcome revoked, not "not found": `LocalResolver::resolve` returns `NameError::Revoked`, from cache or store. `find_providers` never returns a tombstone (it has no capabilities). A higher `seq` re-publishes the name.
- Replication. A tombstone is announced, stored, replicated, re-offered by maintenance and answered in a lookup exactly like a record; nothing on those paths needs an endpoint or a capability. A lookup returns it as the highest-`seq` record (`MeshNameResolver::resolve` returns the signed tombstone, which the caller maps to revoked); the daemon reports it as `NameResolution::Invalid` with a reason naming the revocation, as it does for a locally held tombstone.
- Renewal. `NameRecord::renewed` refuses a tombstone (`Revoked`), and owner renewal (5.3) skips a tombstone and any name this node holds a fresh tombstone for.
- Lifetime and the limit of revocation. A tombstone has the same maximum lifetime as any record and is required to have exactly that: `ttl_secs == MAX_RECORD_TTL_SECS`. After it expires the name is simply unknown again unless it is re-published with a higher `seq`. Revocation by tombstone is therefore not permanent: permanence needs the succession log (section 10: a `retire` entry, for verifiers that hold the log; open issue 9.10). Note 2026-12-08: a replica now keeps a tombstone across a restart and for its whole window (section "Replica persistence and tombstone retention"); the replay argument below is what makes that window sufficient, and the section states what is left.

Replay argument. Let T be a tombstone and R a record it withdraws, signed by an owner who assigns `seq` in publication order, so `published_at(R) <= published_at(T)`; since `ttl(R) <= MAX_RECORD_TTL_SECS = ttl(T)`, `expires_at(R) <= expires_at(T)`, so R is already expired when T lapses and an attacker replaying R afterwards gets a record that `is_expired` and that no replica serves. The bound on `ttl_secs` is what makes `ttl(T) = MAX` enough, and the bound on `published_at` is what stops R from having been post-dated beyond what its signer's own clock allowed when T was signed; a key holder who signs a lower-`seq` record dated after T is acting with the key, which no tombstone defends against.

### 3.8 Provisional decisions

Taken for the lifetime and revocation change; each is open to revision, with the alternative that was not taken.

1. Maximum lifetime 7 days (604800 s). Alternative: 24 hours (shorter exposure, but owners offline for a day lose their names) or 30 days (fewer renewals, a longer window for a withdrawn record).
2. Clock skew 300 s. Alternative: 60 s (less room for honest clock error) or 900 s.
3. Tombstone marker as the reserved `meta` key `spine.revoked` = `1`, with the v2 signing layout unchanged. Alternative: a v3 layout with an explicit record-kind byte, which is unambiguous in the layout but invalidates every signed record and the vectors.
4. A tombstone's `ttl_secs` must equal the maximum. Alternative: at least the maximum or free; equality is the simplest rule to verify and to prove (3.7).
5. A tombstone beats an ordinary record of equal `seq`. Alternative: leave equal-`seq` ties to `published_at`, which lets two replicas that see a tombstone and a record in different orders disagree.
6. The revoked outcome is `NameError::Revoked` at the local resolver, and the mesh returns the tombstone record. Revised 2026-11-24 (decision 53): the daemon maps it to `NameResolution::Revoked` with the tombstone and the log; until then it was `NameResolution::Invalid`. The original alternative, a `NameResolution::Revoked` wire variant, is what was done.
7. The lifetime bound (clock-free) is part of `verify`; the clock-dependent bound is part of `validate(now)`. Alternative: only in `validate(now)`, which leaves every plain `verify` call site (resource store, mesh envelope builders) unprotected.
8. `RecordStore::put`, `NameService::publish` and `NameService::accept_announcement` take `now`. Alternative: a clock stored in the store, which is a hidden time source in a pure structure.
9. A `Lookup` without a clock (`now` = 0) skips the bound on `published_at`, as it already skips expiry. Alternative: refuse every record, which breaks callers that never supply a clock.

## 4. Resolution

### 4.1 Local algorithm (`LocalResolver::resolve`)

1. `cap` authority: error `NotASingleName`.
2. `host` authority: build an unsigned record from the name itself: sequence 0, ttl from `DEFAULT_TTL_SECS`, one endpoint `("tcp", host[:port])`, return provenance `Address` (record.rs:120-140). Never cached. `is_attested` is false.
3. Cache lookup:
   - Fresh hit: provenance `Cache`; a fresh tombstone gives error `Revoked`.
   - Negative hit: error `NotFound`.
   - Stale hit: if the store holds a fresh record, return it with `Local` (a fresh tombstone gives `Revoked`); otherwise return the stale record with `StaleCache`, except that a lapsed tombstone gives `NotFound`.
   - Miss: continue.
4. Store: fresh record gives `Local`; a fresh tombstone gives error `Revoked`; otherwise error `NotFound`.

`blob` names go through the same path and, since no record can exist for them, always end in `NotFound` locally (the cache never holds them either, since `cache_record` verifies). The cache's "immutable entries never expire" branch (cache.rs:119) is therefore unreachable for `blob` names in practice.

Provenance values: `Cache`, `StaleCache`, `Local`, `Network`, `Address` (resolver.rs:27-45). `Network` is attached at the origin layer, not inside spine-name (main.rs:484).

`find_providers(term)`: store only; fresh records whose capability set contains the lowercased term, sorted by endpoint count (descending), then `published_at` (descending), then name string (store.rs:168-186). The resolver cache is not consulted.

> Update 2026-12-07 (later the same day): the node-side order changed. `FindProviders` and `RecordStore::providers_of` now order by name only, so endpoint count and publication time no longer decide position or who survives `limit`. A provider can still pick a key whose name sorts early, so `limit` remains a weak cut; `find_providers_ranked` asks for the full set and ranks by the caller's policy.

### 4.2 Network lookup parameters

| Parameter | Value | Source |
| --- | --- | --- |
| Keyspace | 256 bit; names hashed per 2.6, capabilities per the second paragraph of 2.6; nodes use their Ed25519 public key unhashed | key.rs:22, mesh.rs:630 |
| Distance | XOR of the two keys, compared as big-endian unsigned (derived `Ord`) | key.rs:40-46, 70-71 |
| Bucket index | 255 minus the number of leading zero bits of the XOR distance | key.rs:51-54 |
| k (routing table bucket width) | 20 (`DEFAULT_K`) | routing.rs:17 |
| K (shortlist size, max providers returned, max nodes referred) | 20 | naming.rs:35 |
| alpha (queries per wave) | 3 | naming.rs:32 |
| Maximum waves per lookup | 16 (`MAX_ROUNDS`); a wave is issued on every response as well as at start, so the bound on distinct peers queried is 16 x 3 = 48 | naming.rs:39, 279-310 |
| Overall lookup deadline | 10 s (`DEFAULT_LOOKUP_TIMEOUT`), one deadline for the whole lookup, none per peer | naming_mesh.rs:64, 768 |
| Routing table size | unbounded number of buckets (up to 256), at most 20 nodes each | routing.rs:45-51 |

Routing table insertion (routing.rs:89-122): a known node is refreshed if the new `last_seen` is not older. When a bucket is full a newcomer replaces the entry with the smallest `last_seen` only if the newcomer's `last_seen` is strictly greater. `last_seen` is a value supplied by whoever described the node (see section 8.8).

> Update 2026-12-07: superseded. See the update under section 8.4: a referral's `last_seen` is ignored and a full bucket gives up only an entry this node marked unreachable.

### 4.3 Messages

Payload variants carried in a signed `MeshEnvelope` (mesh.rs:220-224 and builders mesh.rs:640-724). The envelope and its signature are defined by spine-mesh (`src/spine-mesh`, mesh.rs) and are about to change; they are not specified here, and this layer does not depend on their layout.

| Message | Fields | Direction and use |
| --- | --- | --- |
| `NameResolveRequest` | `request_id: u64`, `query` | Directed to one peer (`MeshTarget::Agent`). |
| `ResolveQuery` | `Name(SpineUri)`, `Capability(String)`, `Node(NameKey)` | Target key per 2.6 for names, capability key for capabilities, the key itself for `Node` (naming.rs:77-85). |
| `NameResolveResponse` | `request_id`, `record: Option<NameRecord>`, `providers: Vec<NameRecord>` (default empty), `closer: Vec<KeyspacePeer>` (default empty), `logs: Vec<SuccessionLog>` (default empty, omitted when empty; 10.11; for a name the responder holds an equivocation proof of, the proof's two logs, decision 51) | Sent back on the connection the request arrived on when the transport supports it (naming_mesh.rs:964-971). |
| `KeyspacePeer` | `info: NodeInfo {id: NameKey, endpoints: Vec<String>, last_seen: u64}`, `agent_id: AgentId` | Referral: a keyspace position plus the mesh identity needed to address it (naming.rs:109). |
| `NameAnnounce` | `AnnouncedRecord { record, log: Option<SuccessionLog> }` (`log` omitted when the name has no log; 10.11) | Directed to a peer by replication, or broadcast as a fallback (mesh.rs:640-667). No reply is defined. |
| `NameHello` | `public_key: [u8;32]`, `endpoints` | Broadcast envelope to an address with unknown identity (mesh.rs:699). |
| `NameHelloAck` | `public_key`, `endpoints`, `closer: Vec<KeyspacePeer>` | Reply to hello (mesh.rs:710). |

Responder behaviour (`NameService::handle_request`, naming.rs:553-584): for `Name`, return the stored record if fresh (`get_fresh`), and the name's succession log, or the two logs of its equivocation proof when it holds one (10.10 decision 51; no record is held for such a name); for `Capability`, return up to K fresh providers; for `Node`, nothing. In every case also return `closer`: up to K nodes from the routing table nearest the target, filtered to those strictly closer to the target than the responder itself, and only those whose mesh identity is known (`as_keyspace_peers`, naming.rs:527). An answer is a response with a record or at least one provider (naming.rs:152).

> Update 2026-12-07: `closer` in a resolve answer, and in a hello ack, now holds only peers this node has itself verified (section "Peer exchange in bootstrap"); the scan is `PEER_LIST_SCAN` entries wide and at most K are kept. `as_keyspace_peers` is still what replica placement and `find_node` use.

### 4.4 Lookup state machine (`Lookup`, naming.rs:214-421)

- Seeds: the up to K routing-table nodes nearest the target (naming.rs:704). For a `Capability` query the local store's providers are also fed in as a pseudo-response (naming.rs:706-715).
- `next_wave`: up to 3 not-yet-queried shortlist nodes, nearest first; each is marked queried at once. Returns empty if finished, if 16 waves have been issued, or if the shortlist has no unqueried node. In the last case the lookup is exhausted only when nothing is in flight (naming.rs:279-310).
- `on_response`: a returned record counts only if `record.verify()` passes and `record.name.key()` equals the queried key (naming.rs:319-329, 391-394). Providers count only if they verify and advertise the term (`has_capability`) and are not already present by name (naming.rs:331-338). All `closer` entries are merged into the shortlist, which is sorted by distance and truncated to K (naming.rs:340, 409-420).
- Completion: a `Name` lookup completes on the first valid record. A `Capability` lookup completes at 20 providers or when exhausted. A `Node` lookup never completes early; its result is the converged shortlist (naming.rs:358-372).
- Outcome: `Found(record)`, `Providers(list)`, `Closest(nodes)`, or `NotFound` (naming.rs:375-389).
- Not checked: that a returned record is unexpired, that it carries the highest seq among all replicas, or that a referred node is genuinely nearer than the referrer.

Driver (`MeshNameResolver::run_lookup`, naming_mesh.rs:738-785): first tries local resolution for `Name` and `Node` (skipped for `Capability`). Otherwise starts the lookup, dispatches each wave concurrently, and waits up to the timeout. A peer with no known mesh identity, or a failed send, is marked unreachable, removed from the routing table, and the lookup continues with a follow-up wave (naming_mesh.rs:810-851). If nothing was delivered and nothing remains, the lookup settles at once as `NotFound` (naming_mesh.rs:855-857). There is no retry of a request to the same peer and no per-peer timeout: a peer that accepts the send and never answers holds the lookup until the 10 s deadline.

### 4.5 Local naming-mesh node behaviour

- `is_responsible_for(key)`: true if fewer than K known nodes are closer to the key than this node (naming.rs:792-800). With an empty routing table this is true for every key.
- Announcements: `accept_announcement` verifies, then stores only if responsible; otherwise returns `Rejected` (naming.rs:488-496). The handler counts accepted, declined (rejected for proximity or capacity) and rejected (error, for example a bad signature) (naming_mesh.rs:938-955).
- Store capacity 10,000 records (`DEFAULT_CAPACITY`, store.rs:39). When full, the record whose key is furthest from the node's own key is evicted, and an incoming record that is itself furthest is refused. Without a home key, the oldest-published is evicted (store.rs:89-145; `RecordStore::with_capacity(cap)` builds such a store). Before any eviction, when the store is full and a name not held arrives, `RecordStore::put` drops every record expired at the `now` it is given (`sweep_expired`); a lapsed record, an expired tombstone included, does not count against capacity, and an unexpired tombstone is not dropped by this step. Only if the store is still full does the eviction rule apply: a live record is the victim, a tombstone only when no live record is held, and tombstones are capped at half of capacity (decision 52). Revised 2026-12-08 (decision 54): a tombstone that would exceed the half of capacity is refused and counted, not admitted by evicting the oldest tombstone, and the mesh store's records are written to storage when `namespace.records_path` is set, so what is said here holds across a restart.
- Own publication through `NameService::publish` is stored without a proximity test (naming.rs:469-474) but subject to the capacity rule. If the store refuses the record under that rule (`PutOutcome::Rejected`), `NameService::publish` returns `NameError::Capacity`, so `MeshNameResolver::publish` and `publish_local` fail with it before any lookup or copy is sent (decision 47). An update (`Updated`) is answered as before; a record the store already outranks (`Superseded`) is decision 49.

### 4.6 Caching and negative caching

- Resolver cache: at most 4096 positive entries (resolver.rs:124); eviction removes the oldest-inserted mutable entry first, then oldest of any (cache.rs:216-233). The negative map is not bounded by capacity in the code read (cache.rs:88, 157-160); `sweep` removes expired entries.
- Negative TTL: 30 s (cache.rs:22). `put` clears the negative entry for that key (cache.rs:143). `LocalResolver::publish` removes both positive and negative entries for the name (resolver.rs:238, 246).
- Positive TTL: the record's own `expires_at`. A stale entry is returned as `StaleCache` only if no fresh stored record exists (resolver.rs:320-325).
- `touch` rewrites `published_at` of a cached record in place without re-signing (cache.rs:173-179). It has no caller in the workspace outside tests (searched); if it were used, a cached record would no longer verify.
- Defect: the negative cache does not suppress network walks. A negative hit returns `NameError::NotFound` (resolver.rs:317), and `resolve_one` treats every `NotFound` from the local resolver as a reason to call `resolve_over_mesh` (main.rs:478). So a name cached as absent is walked again on every request. The negative entry is only effective for callers that use `LocalResolver` directly.

### 4.7 Found, absent and unavailable at the origin

`resolve_one` (spine-core main.rs, with the mapping in `name_outcome.rs`) and `NameResolution` (spine-protocol lib.rs) report one of (the outcomes with evidence, `Retired`, `Compromised` and `Revoked`, and the `log` of `Resolved`, are in `00-wire.md` 12.5; decision 53):

| Result | When |
| --- | --- |
| `Resolved{record, provenance, log}` | A record came from cache, store, host synthesis, or a successful mesh walk (a mesh-found record is cached after signature verification, main.rs:480). |
| `Unchanged{ttl_secs}` | Caller supplied `if_none_match` equal to the record's `content_hash` (main.rs:457-463). |
| `NotFound{name}` | The local resolver returned `NotFound` and `resolve_over_mesh` returned `Ok(None)`; then a 30 s negative entry is written (main.rs:492-499). `Ok(None)` arises when there is no mesh configured at all (main.rs:517-519), or when the mesh lookup outcome was not `Found`, including a lookup that settled `NotFound` because no peer could be reached or all dispatches failed (naming_mesh.rs:855-857, 761). |
| `Invalid{name, reason}` | Parse failure, serialisation failure, or any local resolver error other than `NotFound`, including `cap:` names (`NotASingleName`); a revoked, retired or compromised name is answered by its own outcome (below). A tombstone found on the mesh is cached so later resolutions answer the same without a walk. |
| `Unavailable{name, reason}` | Only when the mesh is configured but the routing table has zero addressable peers (main.rs:520-522), or the mesh lookup returned an error, which in practice is the 10 s timeout (naming_mesh.rs:781-782, main.rs:526). |
| `Retired{name, log}` | The name's log ends in `retire` (`NameError::Retired`), locally held or adopted from a mesh lookup. The log is the evidence (decision 53). |
| `Compromised{name, logs}` | The local resolver holds an equivocation proof for the name (`NameError::Equivocated`); the two logs are `Equivocation::logs()` (decision 53). |
| `Revoked{record, provenance, log}` | A fresh tombstone is held (`NameError::Revoked`), locally or found on the mesh; the record is the tombstone (`LocalResolver::tombstone`), the log is the one held (decision 53). Before 2026-11-24 this was `Invalid`. |

Consequence: "absent" is reported when every peer in a non-empty routing table was unreachable or when the walk ended without an answer, and it is then negatively cached for 30 s. "Unavailable" is reported only for an empty table or a timeout. COMPLETION_STATUS.md describes disconnected lookup as unavailable and notes that partial visibility cannot prove global absence; the code agrees with the second statement and only partly with the first.

> Update 2026-12-07: a name lookup that ends `NotFound` with no peer having answered is now an error (`MeshNameResolver::settled`, "no peer answered the lookup"), so it is neither reported nor cached as an absence. An absence reported after at least one peer answered is still not a proof that the name does not exist.

### 4.8 Batches and capability queries at the origin

- `ResolveNames`: more than 256 names is an error for the whole command (main.rs:675-684). Names are processed in chunks of 16, each chunk concurrently; results are returned in input order; a failed task aborts the whole batch (main.rs:686-711). Each name gets its own result (main.rs:672-719).
- Library trait default `resolve_many` is sequential and independent per name (resolver.rs:84-90).
- `FindProviders`: local providers, then, if the mesh has at least one peer, the mesh providers; each remote record that is unexpired and verifies is cached and merged by name, preferring the higher `(seq, published_at)`. A mesh error fails the whole call with "capability lookup unavailable" (main.rs:721-762). Result is re-sorted as in 4.1 and truncated to `limit` if given.

## 5. Publication and renewal

### 5.1 Publication path (`PublishName`, main.rs:791-828)

1. Deserialise the record; reject malformed input.
2. Reject if `is_expired(now)` (main.rs:796).
3. `LocalResolver::publish` (resolver.rs:195-248): verify; reject a different, non-superseding record for the same routing key with `StalePublication`; if a persistent backend is configured, apply the persistence steps below; insert into the in-memory store; a store `Rejected` outcome becomes `Capacity`; remove the name from the resolver cache.
4. If a mesh resolver exists, `MeshNameResolver::publish` stores the record in the mesh node's own `NameService` store (a second, separate store from the `LocalResolver` store) and calls `replicate` (naming_mesh.rs:583-586). If that store refuses the record for want of room, the call fails with `NameError::Capacity` and nothing is replicated (decision 47).
5. `replicate` (naming_mesh.rs:601-640): run a `Node` lookup on `record.name.key()` to refresh the routing table; take up to K addressable peers nearest the key (excluding self); send a directed `NameAnnounce` to each, concurrently. If no addressable peer exists, send one broadcast `NameAnnounce` and report `broadcast = true`.

Persistence (feature `storage`, resolver.rs:203-240): table `spine-name-publishers-v1`; key is the UTF-8 canonical name string (including query and fragment); value is the record as serde JSON. The write happens after verification, a supersedes check against the persisted record, a capacity check (10,000 rows), and a trial insert on a clone of the store; the in-memory store is replaced only after the backend write succeeds. On start, all rows are loaded, their key is checked against the record name, signatures verified, and rows still fresh are published to the store. Expired rows stay on disk as sequence markers. Mesh replicas, resolver cache entries and negative entries are not persisted (resolver.rs:136-139).

Inconsistency: the persisted row key is the full canonical name, while the in-memory store key is the routing key (query and fragment dropped). Two names that differ only in query would be two rows on disk but one slot in memory. Behaviour in that case was not traced further.

Replicas receiving a `NameAnnounce` apply `accept_announcement` (4.5). A replica's copy is held in memory only (NameService uses `RecordStore`, naming.rs:430) and is lost on that node's restart.

### 5.2 What the publisher learns

The origin returns JSON with `stored: true`, `local_persistent`, `replicas` and `replication_sent` (count of completed directed sends), `replication_failed`, `replication_broadcast`, `replication_error`, `replication_acknowledged: 0`, `durable: false` (main.rs:413-420). `ReplicationReport::is_durable()` is hard-coded false and its comment states that no remote storage acknowledgement exists (naming_mesh.rs:222-226). There is no acknowledgement message for `NameAnnounce`; a successful send means only that the transport accepted the envelope. Receivers do not report accept or decline to the sender (counters are local, naming_mesh.rs:948-952). Note 2026-12-08: `durable: false` means that no remote node acknowledged storing the record, and it stays so. `local_persistent` is about this node's own published records; since decision 54 the records other nodes announce to a node are persisted too when `namespace.records_path` is set. Neither is a promise that any replica holds the record.

### 5.3 Renewal and maintenance

- Owner renewal (`spawn_owner_renewal`, namespace.rs:199-235): off unless `renew_owned_records` is set (config.rs:287). Every `renewal_secs` (default 60) it takes persisted records whose authority equals the node's own key, that are not tombstones and whose name the node does not hold a fresh tombstone for, `ttl_secs > 0`, and remaining life no more than `min(lapse_window_secs, ttl_secs / 2)`, renews each with `renewed(...)` keeping the same ttl (capped at `MAX_RECORD_TTL_SECS`), and publishes locally and to the mesh, at most `maintain_batch` (64) per tick (namespace.rs: `owned_renewals`). A revoked name is not renewed back to life. It only renews records the node key may sign; records for other `did` names that were published to this node are never renewed here. With key succession (`plan_owned_renewals`, decision 37): a name with no log held is renewed when its key is the node key, as above; a rotated name is renewed when the current key of the log the resolver holds is the node key, with `renewed_current`, so the record carries the head claim, and it is published locally and to the mesh with the log; a name whose inception key is the node key and whose log has rotated it off that key is not renewed: the node key is then a superseded key, so the name is reported in a warning on every pass and nothing is signed, and its owner renews it with the current key (`spine name renew --log`).
- Replica maintenance (`maintain`, naming_mesh.rs:662-716), run every `maintain_secs` (config default 3600, namespace.rs:245-260): sweep expired records from the mesh store; take held, unexpired records for which this node is responsible; re-offer up to `max_records` (64) of them via `replicate`, one at a time, resuming from a key cursor on the next pass; report names within `lapse_window_secs` (900) of expiry as lapsing. Re-announcing does not extend life because expiry is signed into the record (naming_mesh.rs:659-661).
- Sweep also drops expired entries from the `LocalResolver` store and cache (resolver.rs:274-278); who calls it on a schedule was not traced (Undetermined; searched namespace.rs and main.rs for `sweep`). Resolved 2026-12-08 (8.7): nothing calls `LocalResolver::sweep` on a schedule (a test does); the mesh store is swept by `NameService::sweep` from `MeshNameResolver::maintain` every `maintain_secs`.

## 6. Test vectors

The vectors for this layer are `docs/spec/02-names.vectors.json`, generated by `scripts/names_v1.py` (standard-library Python, 3.8 or later, written from this specification and not from the Rust code) and checked against the crate by `src/spine-name/tests/vectors.rs`.

    python scripts/names_v1.py generate > docs/spec/02-names.vectors.json
    python scripts/names_v1.py check docs/spec/02-names.vectors.json

The script carries its own Ed25519 (RFC 8032 section 6 reference algorithm) and asserts RFC 8032 section 7.1 test vectors 1 to 3 before generating or checking. Generation is deterministic (fixed seeds `0x01`, `0x02`, `0x03` repeated 32 times, sorted keys, LF, no times). CI (the `wire-vectors` job) runs `check` and diffs `generate` against the committed file; the `test` job runs the Rust side.

| Section | Content |
| --- | --- |
| `keys` | seed, public key, base32, `did:` authority, name, and a non-canonical spelling that MUST be refused |
| `names` | parse input, canonical form, routing key, and the parsed authority, path, query and fragment |
| `invalid_names` | strings that MUST NOT parse, including non-zero trailing bits |
| `resource_ids` | content type, bytes, id and plain hash; empty bytes; the ("a", "bcdef") / ("ab", "cdef") boundary pair |
| `invalid_content_types` | types that `resource_id` MUST refuse |
| `rel_aliases` | `Rel` JSON forms, including `{"other": "<built-in>"}` |
| `records` | structured record, signing bytes, signature, `is_tombstone` and serde JSON: minimal, every optional field, every relation, multi-byte UTF-8, empty strings, numeric extremes (with the maximum ttl), case, a record at the maximum lifetime, and a tombstone. All MUST verify |
| `invalid_records` | each with a `reason`. `signature`: one field changed after signing (per field), signature damaged in several ways, a signature by another key, and a weak-key signature. `ttl`: correctly signed, `ttl_secs` one over the maximum and at the `u32` maximum. `tombstone`: correctly signed, carrying the marker but with a ttl other than the maximum, an endpoint, a capability, a content hash, extra metadata, another marker value, or on an ordinary record. All MUST fail `verify` (with `BadSignature`, `TtlTooLong`, `MalformedTombstone` respectively) and `sign` MUST refuse the last two groups |
| `succession_keys`, `succession_logs`, `invalid_succession_logs`, `succession_equivocation`, `succession_records` | key succession (section 10): the keys; valid logs with their replayed state (empty, one, two and three rotations, rotate then retire, retire at once, 64 entries, two forks); refused logs with a reason (every check of 10.3, every field tampered, a truncated signature, 65 entries); equivocation verdicts; record authorisation outcomes against a log (authorised, need_log, refused with a reason) |
| `admission` | a record from the two sections above, the verifier's clock `now`, and whether it is admitted (3.5): published exactly the skew ahead (admit), one second past it (reject), in the past, at the `u64` maximum with the clock at the maximum (admit) and at 1.7e9 (reject), the maximum lifetime, a tombstone, and over-long or malformed ones |

The Rust test pins the layout two ways: it compares `signing_bytes()` byte for byte with the vector, and, because Ed25519 is deterministic, re-signs the deserialised record with the vector's seed and compares the signature. It also compares `serde_json::to_value(&record)` with `records[].json`.

Not covered by vectors: distance and bucket arithmetic (key.rs tests assert relations and the extreme indexes), `join`, equal-`(seq, published_at)` conflicts and the tombstone ordering of 3.6, and the resolution and replication behaviour of sections 4 and 5 (the Rust tests cover a tombstone's supersession, the revoked outcome locally and through a lookup from a second node, and refusal at every admission point).

## 7. What is not defined in this layer

No wire encoding for naming messages is specified independently of serde JSON of Rust types; no limits on record size or field counts; no rate limits on announcements or lookups; no definition of how `Link` targets are fetched. These matter for a second implementation and are not answered by the code read.

## Caller trust policy (client-side ranking), 2026-12-07

Plan Stage 10: ranking is computed by the caller's trust policy. Nothing here changes the wire, a record or any signed byte. The code is `spine-agent/src/trust.rs`.

### Where ordering happens today

- **Node side.** The daemon's `FindProviders` handler (`spine-core/src/main.rs`) merges the local store and the mesh answer, sorts by endpoint count (descending), then `published_at` (descending), then name, and then truncates to the caller's `limit` if one was sent. `RecordStore::providers_of` (`spine-name/src/store.rs`) and the `Resolver::find_providers` of `LocalResolver` use the same order. Endpoint count is declared by the provider.

> Update 2026-12-07 (later the same day): the node-side order changed. `FindProviders` and `RecordStore::providers_of` now order by name only, so endpoint count and publication time no longer decide position or who survives `limit`. A provider can still pick a key whose name sorts early, so `limit` remains a weak cut; `find_providers_ranked` asks for the full set and ranks by the caller's policy.
- **Truncation.** The SDK's `find_providers(capability, limit)` passes `limit` to the node, so a caller that sends one gets the first `limit` providers by the self-declared order: a provider that lists many endpoints is kept and others are cut before the client sees them. With no limit the client receives the full set the node holds (the `FindProviders` mesh lookup has its own cap of 20 answers per lookup, section 8.4, which is not an endpoint-count ordering). The SDK returns the raw JSON of the answer; it does no ranking.
- **Remaining weakness.** The node-side ordering and the truncation under a caller's `limit` are still by the self-declared value. Replacing it with a neutral order (for example by key) would be a node-side change that is not a wire change; it was not made here, and it is the owner's call.

### The policy

`TrustPolicy::new()` is neutral. `trust(key, weight)`, `distrust(key)`, `require_trusted(bool)` and `with_seed([u8; 32])` build it; `rank(Vec<NameRecord>)` applies it. `AgentClient::find_providers_ranked(capability, &policy, limit)` is the call that uses it.

1. Distrusted providers are removed.
2. With `require_trusted(true)`, providers whose key the policy does not trust are removed.
3. The rest are ordered by the caller's weight, highest first; unknown providers come after every trusted one (a trusted key of weight 0 still precedes an unknown provider).
4. Ties are broken by SHA-256 over the 32-byte seed followed by the provider's key, compared as bytes; then by name. A provider cannot influence this: its key is its identity, and so unknown providers are ordered pseudo-randomly per seed, not by anything self-declared. The default seed is all zeros, so every caller with the default sees the same order; a caller that wants its load spread across providers should set its own key or a random value as the seed.
5. Endpoint count, metadata and publication time are never read. `rank` has no clock and no randomness.

`find_providers_ranked` asks the node with no limit, so the node's ordering cannot cut the list first, then keeps only records that are unexpired, advertise the capability and verify under the key in their name (a record that claims a key rotation cannot be judged without the log and is dropped), then ranks, then applies `limit`. The existing `find_providers` and the node's ordering are unchanged.

### What it does not do

- No attestations: provider records carry none (a record format change).
- No admission cost for publishing `cap:` records (section 8.4): an attacker with many keys still fills the unknown set, which the policy orders pseudo-randomly rather than refuses. Use `require_trusted` where that matters.
- No change to the node's ordering or truncation (above).
- The keys in a policy come from the caller; nothing here tells a caller whom to trust.

### Provisional decisions (the owner's to overturn)

1. The default ordering of the existing `find_providers` is unchanged. Changing it is open.
2. Ranking is client-side, by key only, with a SHA-256 tie-break under a seed that defaults to zeros.
3. Unknown providers rank below every trusted one, including a trusted key of weight 0.
4. Records of rotated names are dropped by `find_providers_ranked` for want of a log.
5. `find_providers_ranked` always asks the node for the full set.

## Peer exchange in bootstrap, 2026-12-07

Plan Stage 10: peer exchange in bounded bootstrap discovery, verifying the identities learned through it. Behaviour only: no message, field, encoding, signed byte or wire vector changed. The code is `spine-mesh/src/naming.rs` (`NameService`) and `naming_mesh.rs` (`MeshNameResolver`).

### What was found before this change

- **Peers learned beyond the seed.** From the seed's `NameHelloAck.closer`: the seed answers with `NameService::peers_for_newcomer`, the up to K (20) peers nearest the newcomer's key. From every `NameResolveResponse.closer` during a lookup, including the self-lookup that ends `MeshNameResolver::bootstrap`: up to K (20) per response. Bounds: K per message (`bound_referrals`), at most `MAX_NODE_ENDPOINTS` (8) endpoints of at most `MAX_ENDPOINT_BYTES` (256) bytes each per peer, `MAX_PEERS` (1,024) identity mappings in total, and the routing table's own limit of 20 per bucket. There was no per-source bound beyond the per-message one: a node that answers many lookups can supply up to K new peers each time.
- **Checks on a learned peer.** Its `agent_id` must be `AgentId::from_public_key` of its key (`derived_referrals`, `adopt_peer`; a miss is counted in `agent_id_mismatches` and the entry dropped), endpoints are bounded, and the local node is never bucketed. A pair that survives is pinned in the transport's identity table (`NameTransport::learn_peer`, first claim stands), so a dial to it must prove that key and a different one fails with `PinMismatch`. Nothing proved the key to this node before the entry was used.
- **Passing on.** A resolve answer and a hello ack offered any peer with an identity mapping, whether or not this node had ever contacted it. A liar's claim therefore travelled through every node that heard it.
- **A hello ack's referrals** were entered with `add_peer`, the call for a peer this node has itself heard from, so they were stamped as freshly observed.
- **Does bootstrap continue past the seeds?** Yes. After the greetings it ran a self-lookup toward the node's own key, which dials the referred peers and follows what they refer, bounded by `MAX_ROUNDS` (16 waves) of `ALPHA` (3) and one lookup deadline. But it was a lookup for the node's own `did:` name, so a node that held its own record answered it from the local store without walking at all, and a walk that found a record settled at `QUORUM` answers.
- **On a failed dial** a referred peer was only marked unreachable. A dial that proved another key counted as a pin mismatch in the transport and nowhere in the resolver, and the address, the pinned key and the pooled connection stayed.

### What was added

- **Verified and unverified peers (in memory).** `PeerSlot.verified`. A peer is verified when this node has seen proof it holds its key: a hello or ack verified against the key it carries (and against the connection's key where the transport has one), a registration by the operator (`add_peer`), or a response to a question this node asked, verified against the key recorded for the sender (`NameService::on_response_from_keys`, which `MeshNameResolver` calls only after `authenticate_sender`). A response attributed by agent id alone (`on_response_from`) verifies nobody. A peer named only by a referral is unverified (`NameService::add_referred_peer`, used by `learn_referrals` and by `MeshNameResolver::adopt_referral` for an ack's `closer`). `NameService::is_verified`, `mark_verified`, `verified_peers`.
- **Unverified peers are dialled but not passed on.** `handle_request` and `peers_for_newcomer` build their lists with `as_verified_peers` over a scan of `PEER_LIST_SCAN` (4 x K = 80) nearest entries, so unverified entries near the target cannot crowd verified ones out; at most K are kept. A peer becomes shareable the first time it answers.
- **Identity table bound.** An unverified newcomer never evicts a verified peer; at `MAX_PEERS` it replaces only the least recently touched unverified one, or is not remembered (and is then removed from the routing table too, unless it was already there). A verified newcomer evicts an unverified peer first, and otherwise the least recently touched, as before.
- **A dial that proves another key.** When a send to a peer fails with `NameMeshError::PinMismatch`, the resolver counts it in `ResolverMetrics::peer_identity_mismatches` and marks the peer unreachable for the lookup as before. If the peer was unverified it is also removed outright from the routing table and the identity table (`NameService::forget_peer`) and the transport forgets the address, the pin and the connection (`NameTransport::forget_peer`, implemented by the TCP, QUIC and WebSocket transports; the default does nothing). A verified peer keeps its transport state, because its pin is what refuses the impostor on the next dial. `ResolverMetrics` is an in-memory struct that is not serialised and is not on any wire, and the operations snapshot's rendered metrics do not include the new field.
- **The bootstrap walk** is a node query for the node's own key (`refresh_self`, `ResolveQuery::Node`), so a locally held record cannot skip it and a found record cannot end it early. Its bounds are the lookup's own, stated once as `BOOTSTRAP_WALK_MAX_CONTACTS` (`MAX_ROUNDS` x `ALPHA` = 48 peers contacted), one `DEFAULT_LOOKUP_TIMEOUT` (10 s unless set), and the end of the walk when no unqueried peer among the K nearest remains. It runs once per `bootstrap` call; nothing retries it. Every bound listed above is unchanged, and none was weakened.

### Constants

`PEER_LIST_SCAN` = 80 (new). `BOOTSTRAP_WALK_MAX_CONTACTS` = 48 (new name for the existing product of `MAX_ROUNDS` and `ALPHA`). Unchanged: `K` = 20, `ALPHA` = 3, `MAX_ROUNDS` = 16, `MAX_PEERS` = 1,024, `MAX_NODE_ENDPOINTS` = 8, `MAX_ENDPOINT_BYTES` = 256, `QUORUM` = 3, `DEFAULT_LOOKUP_TIMEOUT` = 10 s.

### What remains

- **Pins are in memory only.** A restart forgets every key learned from a referral or recorded from a first contact, and the table is not persisted.
- **First contact with an unconfigured seed is trust on first use.** An address given without `pin_seed` is accepted at its first handshake and its key recorded. A seed given its key is held to it.
- **No admission cost.** A node that answers is verified whatever it is: one key minted per peer fills the verified set as cheaply as it fills the routing table. Verification shows that a node holds the key it is filed under, not that it is honest or that it is a distinct machine.
- **A peer is verified only by answering a lookup**, so a referred peer outside the K nearest of every walk this node runs stays unverified, and so unshared, until a later lookup reaches it.
- **A seed can still choose which peers it names**, and a node that answers a newcomer's hello is adopted as verified; an eclipse by a seed that names only its own sybils is not prevented, only made to cost each sybil one answered request.
- **Not tested over real sockets:** the unit-level walk bound (an endless run of fabricated peers each nearer than the last) drives `NameService` by hand; the in-process harness answers only for its own honest nodes.

## Capability admission cost (proof of work, optional), 2026-12-07

Plan Stage 10: "an admission cost for publishing a capability (vouch, stake or proof of work). Today it costs one key generation." The owner chose proof of work, optional and required by node configuration, off by default. Nothing here changes a record's fields, `signing_bytes`, a mesh message, a CBOR body or a vector: the stamp is an entry of the signed `meta` map, which section 3.3 already signs and section 3.5 already bounds. Records and vectors that existed before are byte-identical, and a node that does not ask for a stamp treats `spine.pow` as any other metadata. The code is `spine-name/src/admission.rs` (stamp, policy, cache), with enforcement in `spine-name` (`LocalResolver`), `spine-mesh` (`NameService`, `MeshNameResolver`) and `spine-core` (daemon wiring), and the publisher side in `spine-agent/src/admission.rs` and `spine name create|renew --admission-bits`. The whole of it is provisional (the decisions below are the owner's to overturn). It was written without a build; CI is its first compilation and its first test run.

### The stamp

A stamp is a proof of work bound to the publisher's key and a day, not to the record. One stamp therefore admits every record the key publishes that day (renewals and sequence bumps do not re-mine), and it cannot be moved to another key.

```
epoch   = floor(unix_seconds / EPOCH_SECS)          EPOCH_SECS = 86_400
input   = "spine-admission-pow-v1" 0x00             (23 bytes: the 22 characters and a NUL)
       || publisher_public_key                      (32 bytes)
       || epoch  as u64, big-endian                 (8 bytes)
       || nonce  as u64, big-endian                 (8 bytes)
digest  = Argon2id(password = input,
                   salt     = "spine-admission-pow-v1"      (the 22 characters, no NUL)
                   m = 19_456 KiB, t = 2, p = 1, version 0x13, no secret, no associated data,
                   output length 32 bytes)
valid  iff the digest has at least `difficulty` leading zero bits  (bits counted from the
          most significant bit of byte 0)
meta["spine.pow"] = "v1:<epoch in canonical decimal>:<nonce as exactly 16 lowercase hex digits>"
```

The publisher key is the 32-byte key in the record's `did:` name (`NameRecord::name.public_key()`): the inception key the name is derived from, so a name that has rotated keeps one admission identity, and the stamp is checked against it whichever key signed the record. The text is strict: exactly three fields split on `:`, the first `v1`, an epoch of 1 to 20 ASCII digits with no sign, no leading zero (except the epoch `0` itself) and a value that fits a `u64`, a nonce of exactly 16 characters from `0-9a-f`, no whitespace, at most 40 bytes in all. Anything else carrying the key is malformed. `difficulty` is not in the stamp: the verifier counts the digest's leading zero bits and compares them with its own requirement, so each node sets its own price and one stamp may satisfy several nodes.

The nonce search order is not part of the format: any nonce that makes the digest meet the difficulty is valid. The code tries `0, 1, 2, ...` and gives up after `2^(bits + 4)` attempts (`default_max_attempts`), sixteen times the expected number.

`research/spine-cluster/src/sybil.rs` (`ProofOfWork`) was the starting point: also an Argon2id proof of work over a key-like identity and a nonce. It differs in what it binds and what it costs. That proof binds a node id and has no epoch, so one proof is good for ever, and the price is paid once; this one binds a publisher key and a day, so the price recurs. It counts leading zero *bytes* (a step of 256 in work), this one leading zero *bits* (a step of 2). It derives its salt from the input; this one uses a fixed salt. Its parameters are m = 4,096 KiB, t = 3; these are m = 19,456 KiB (19 MiB, the minimum Argon2id setting OWASP recommends) and t = 2, so one evaluation holds about 19 MiB for a moment. It lives in the research workspace; this one is in `spine-name`, which adds `argon2` 0.5 as a dependency (already in the lock file at 0.5.3, no new package).

### Epoch window

A verifier whose clock reads `now` accepts a stamp whose epoch is the current one (`floor(now / 86_400)`), the one before it, or the one after it. The previous epoch means a stamp does not die in flight at midnight and a publisher has a day to re-mine; the next epoch absorbs a publisher whose clock is ahead of the verifier's. Any other epoch is refused before any hashing (`AdmissionStamp::epoch_acceptable`). The clock is the verifier's own (`now` of the call), never the record's `published_at`.

### Where it is enforced

Only for a record with at least one capability (`!record.capabilities.is_empty()`): a record that advertises none is never asked for a stamp, at any requirement. At every place a node accepts such a record into a store from a client or a peer, after the cheap checks (size, lifetime, signature and succession, sequence and, on the mesh, responsibility) and before the record is stored or re-announced:

| Path | Where | Notes |
|---|---|---|
| Native `publish_name` and `publish_resource` | `LocalResolver::publish` (`spine-name/src/resolver.rs`), after the sequence check and before the record is persisted; reached from `handle_command` in `spine-core/src/main.rs`, which first evaluates the stamp on a blocking thread (`admit_publication`, before `publish_resource` stores any bytes) so the verdict is a cache hit | refusal is the wire code `record_rejected` (below) |
| Gateway `POST /v1/names/publish` | no gate of its own: the route forwards the record to the node (`AgentClient::publish_name`) and relays the refusal, which it answers as 400 | checked, nothing to add |
| The node's own mesh publication, and the mesh copy of a native publication | `NameService::publish` (`spine-mesh/src/naming.rs`), reached from `MeshNameResolver::publish` and `publish_local` | the evaluation is made by `warm_admission` before the service lock is taken |
| Mesh announcements and replication | `NameService::accept_announcement_with_log`, after the succession log carried by the announcement is taken and immediately before `RecordStore::put`; the `NameAnnounce` handler of `MeshNameResolver::handle_envelope` first runs `warm_admission` for a record the node is responsible for | a refusal is counted in `announcements_rejected` and nothing is stored |
| Re-announcement | `MeshNameResolver::replicate`, which `publish` and the maintenance pass use: a held capability record the node would not admit now (its stamp has aged out, or the requirement was raised) is not announced onward | counted as a refusal |
| Owner renewal | `renew_pass` (`spine-core/src/namespace.rs`): a renewed capability record gets a current stamp (kept if current and strong enough, else mined on a blocking thread, then signed again) before it is published; if no stamp can be made the record is not published and an error is logged | the daemon does not otherwise publish capability records of its own |

Not gated, deliberately: records restored from the durable store at start (`LocalResolver::persistent`; a record already held from before the requirement, or from an earlier day, stays held and is not offered to the mesh, with a warning, until owner renewal re-stamps it); records held when the requirement is raised (nothing is purged; they are withheld from re-announcement, not from the node's own `resolve`); the answers to the node's own lookups (`LocalResolver::cache_record`: they are a cache of a peer's answer to a question this node asked, not a record it was asked to hold); and `RecordStore::put` itself, which is a library and has no clock policy. A node with the requirement on can therefore still return an unstamped capability record found by a lookup it made.

### Refusal on the wire

The refusal reaches the client as the existing code `record_rejected` ("the record failed verification or was refused by policy"), with a message that begins `record rejected: capability admission:` and says which of the five reasons applies (no stamp; malformed; wrong epoch; insufficient work, with the bits found and required; verifier busy). No new code was added: `ALL_ERROR_CODES` lists 64 codes whose count and order are asserted by `00-wire.vectors.json` and by tests, so a new code would change a vector. Callers branch on `record_rejected` and read the message; a program that must tell this refusal apart matches the prefix `capability admission:`, which is a convention and not a wire guarantee.

### Cost to mine (arithmetic only)

Expected work is `2^bits` Argon2id evaluations, of 19 MiB each. The time of one evaluation on any machine was not measured; the table is evaluations only, and the time is that count times the time of one.

| bits | expected evaluations | `max_attempts` of the default bound |
|---|---|---|
| 1 | 2 | 32 |
| 4 | 16 | 256 |
| 8 | 256 | 4,096 |
| 12 | 4,096 | 65,536 |
| 16 | 65,536 | about 1.05 million |
| 20 | about 1.05 million | about 16.8 million |
| 24 | about 16.8 million | about 268 million |
| 32 (the maximum) | about 4.29 billion | about 68.7 billion |

The stamp is mined once per publisher key per day, however many records the key publishes. Mining is single-threaded and sequential in the code; an attacker is not so limited, and Argon2id's memory cost narrows, but does not remove, the advantage of specialised hardware.

### Verifier cost and its bounds

One verification is one Argon2id evaluation: about 19 MiB held for its duration, and CPU time that was not measured. The bounds:

- A record with no capability, a requirement of 0, a missing stamp, a malformed stamp or a wrong epoch is decided before any hashing.
- A verified stamp is remembered in a bounded map keyed by (key, epoch, nonce) to the bits it earned (`VERIFY_CACHE_CAPACITY` = 4,096, oldest out first). A publisher's renewals within an epoch, from any number of peers, cost one evaluation.
- At most `VERIFY_PERMITS` = 2 evaluations run at once (so at most about 38 MiB held for this), and one that cannot get a permit within `VERIFY_PERMIT_WAIT` = 250 ms is refused as `busy`, not queued.
- Evaluation is not made on an async executor thread: the daemon runs it with `tokio::task::spawn_blocking` (`warm_admission`), before the service lock is taken, so the verdict taken under the lock is a cache hit. A synchronous caller that finds the stamp evicted between the two evaluates inline, still behind the permits.

What an attacker who sends junk stamps can cost the node: a stamp that is missing, malformed or in the wrong epoch costs one parse. A well-formed stamp in the window that does not meet the requirement costs one evaluation to find out, because that is the only way to know; the attacker pays almost nothing to make it (any 16 hex digits), and the node pays one evaluation. What bounds that is the permits (two evaluations at a time, whatever the rate of arrival, and everything beyond that refused `busy` after at most 250 ms), the pre-checks, and the existing limits on each path: on the native path, the connection limits (`max_connections`, `max_connections_per_ip`) and the per-session token bucket of 100 commands refilled at 10 a second, which counts each `publish_name` and `publish_resource`; on the mesh, the inbound connection limit (`namespace.connection_limit`, 64), the handshake and frame deadlines, and responsibility (an announcement for a key the node is not responsible for is declined before any stamp is looked at). There is no per-peer rate limit on mesh announcements (section 7), so on the mesh the permits are the bound: a flood can keep the two permits busy, at a cost of at most two cores' worth of hashing and 38 MiB, and honest stamped announcements that arrive meanwhile may be refused `busy` and are re-announced at the next maintenance pass. The cache is not a lever: only a stamp that was evaluated enters it, and an entry costs 32 + 8 + 8 + 1 bytes of data.

### Configuration, metrics and logging

- `namespace.capability_admission_bits` (`spine.toml`), env `SPINE_CAPABILITY_ADMISSION_BITS`: a `u8`, default 0. 0 is off: no stamp is looked at, records with or without one (and a malformed one) are accepted exactly as before. Over `MAX_DIFFICULTY_BITS` = 32 the daemon refuses to start; so does an unreadable value in the environment. When above 0, the daemon logs one line at start that states the requirement.
- `/metrics`: `spine_capability_admission_verified_total`; `spine_capability_admission_refused_total{reason}` with the fixed reasons `missing`, `malformed`, `epoch`, `insufficient_work`, `busy` and `error`; `spine_capability_admission_evaluations_total`; `spine_capability_admission_cache_hits_total`. All zero when the node asks no cost.
- Publisher: `spine_agent::admission::with_admission_stamp(record, now, bits)` (and the async `mine_admission_stamp`) before `sign`; `spine name create --admission-bits N` and `spine name renew --admission-bits N`.

### What this does not do

- A rich attacker still buys identities: the cost is per key per day, so an attacker who can afford `2^bits` evaluations per key per day can mint as many capability publishers as it has hardware for. Memory hardness makes that dearer, not impossible.
- The cost is per key per day, not per record: one stamp admits every record the key publishes that day, with any capabilities, so it does not limit how many capabilities one key advertises (`MAX_CAPABILITIES`, 64, still does).
- The requirement is per node. An open node (the default) still stores unstamped records, and a record refused by one node is accepted by the next; the mesh as a whole is not protected until its nodes ask for it, and nothing makes them agree.
- Mesh-wide agreement on the difficulty is not specified: a stamp mined for a low price is refused by a node that asks for more, and a publisher needs the largest price among the nodes it publishes to, which nothing tells it.
- There is no vouching and no stake; the two other mechanisms of the plan item are not built.
- A stamp says nothing about honesty: it shows that someone spent the work for this key on this day, not that the capability is real, the endpoint serves it, or the publisher is distinct from another.
- Verifying costs the node memory and CPU that an attacker spends almost nothing to cause, up to the bounds above.
- The stamp is a `meta` entry, and `meta` holds at most `MAX_META_ENTRIES` (64) entries of at most `MAX_FIELD_BYTES` (1,024) bytes per key and per value (section 3.5): the stamp uses one entry, the key `spine.pow` (9 bytes) and a value of at most 40 bytes. A record that already has 64 entries has no room for it.

### Provisional decisions (the owner's to overturn)

1. The cost is a proof of work. Vouching and stake are not built.
2. It is optional per node and off by default (`capability_admission_bits` = 0); with 0 a malformed stamp is ignored, like any other metadata.
3. The stamp binds the publisher key and the epoch, not the record, so renewals do not re-mine.
4. The key is the one in the `did:` name (the inception key), so a rotated name keeps one admission identity.
5. An epoch is a day (86,400 seconds); the window is the current epoch, the one before and the one after, by the verifier's clock.
6. Argon2id with m = 19,456 KiB, t = 2, p = 1, a fixed salt and 32 output bytes; the difficulty counts leading zero bits and is not in the stamp.
7. The stamp lives in `meta["spine.pow"]` as `v1:<epoch>:<16 hex>`; no field, message or wire code was added; the refusal is `record_rejected` with a message prefix.
8. Only a record that advertises a capability is asked for a stamp.
9. The maximum difficulty is 32 bits; a larger configuration is refused.
10. The verification cache holds 4,096 entries, oldest out; two evaluations run at once; a third waits at most 250 ms and is then refused as `busy`.
11. A stamp already held or restored is not purged when the requirement is turned on; it is withheld from re-announcement, and owner renewal re-stamps it.
12. Owner renewal re-mines a node's own capability record when its stamp is out of the window or too weak, and does not publish a record it could not stamp.

## Replica persistence and tombstone retention, 2026-12-08

Scope: node-local storage behaviour only. No mesh message, `spine-protocol` type, signed byte or vector changed. What this closes is the open issue "replica records are memory-only, an evicted tombstone allows resurrection" (HANDOFF.md, Names; open issue 11 in section 9). What it does not do is acknowledged replication (8.5): remote durability is still not promised.

### What was found (before this change)

Persisted by a node: the records it published itself (`LocalResolver::persistent`, namespace `spine-name-publishers-v1`, key the full canonical name, value the record as JSON; tombstones included, expired rows kept as the sequence floor); the local resolver's succession logs and equivocation proofs (`spine-name-successions-v1`, `spine-name-equivocations-v1`); and the mesh service's log book (`spine-mesh-successions-v1`, `spine-mesh-equivocations-v1`, `BackendLogBookStore`, decision 50). At start `publish_local` offers every persisted own record to the mesh store again.

Memory only: the mesh service's `RecordStore` (`NameService`, home key, `DEFAULT_CAPACITY`), that is every record another node announced to this one, and every tombstone among them; the local resolver's `ResolverCache` (4,096 entries: records and tombstones learned from lookups, and the negative entries); lookups in flight.

`ReplicationReport::is_durable` (naming_mesh.rs) returns false unconditionally. Nothing outside tests reads it; the daemon's `PublishName` answer states the same thing itself (`durable: false`, `replication_acknowledged: 0`) next to `local_persistent`.

A tombstone is an ordinary `NameRecord` whose `meta` is exactly `{spine.revoked: "1"}`, with a `seq` above the records it withdraws and `ttl_secs == MAX_RECORD_TTL_SECS` (7 days), so it expires at `published_at` plus 7 days (3.7; the 7-day maximum applies and is the exact value). A record of the same or lower `seq` arriving after it does not supersede it (`NameRecord::supersedes`): `RecordStore::put` answers `Superseded` and stores nothing.

A tombstone left a node's memory by: expiry (`RecordStore::sweep_expired`, run by `MeshNameResolver::maintain` every `maintain_secs` and by `put` on a full store); capacity eviction (decision 52: a new-name tombstone beyond half of capacity evicted the oldest-published tombstone, and a store full of nothing but tombstones gave one up for a live record); a succession log that stopped authorising it (`RecordStore::apply_log`); and a restart, which lost every replica tombstone.

Resurrection after an early loss (eviction or restart): any holder of the older record R sends `NameAnnounce` for it. Holders are plentiful: the publisher's own maintenance and every replica re-offer held records (`records_to_maintain`, one pass per `maintain_secs`, 64 per pass). The node accepts R if it is responsible for the name, R verifies and is not post-dated, and no tombstone is held. R is then served until `R.expires_at()`. The bound is confirmed from the code: an expired record is stored if offered (`put` does not test expiry) but never served (`get_fresh`, `handle_request`, `providers_of` all test `is_expired`), and when the owner assigns `seq` in publication order, `R.published_at <= T.published_at` and `ttl(R) <= MAX_RECORD_TTL_SECS == ttl(T)`, so `R.expires_at() <= T.expires_at()`. Resurrection therefore never outlasts the tombstone's own window, and lasts at most `R.expires_at()` minus the moment the tombstone was lost: up to 7 days for a maximum-lifetime R and a tombstone lost right after it was signed, an hour for a default-lifetime R (`DEFAULT_TTL_SECS` is 3,600). It is bounded, not harmless: a name revoked because its key or content went bad is live again for that long, on every node that restarted or evicted.

What replication promises: nothing about remote storage. `NameAnnounce` has no acknowledgement; a completed send means the transport took the envelope (`ReplicationReport::sent`); the receiver counts accept, decline and refusal locally and tells nobody. Counters exist for send outcomes only (`replicas_sent`, `replicas_failed`, `namespace_replicas_*_total`); there is no per-record retry accounting, only the periodic re-offer.

### Rules

1. Replica persistence (decision 54). `NameService::restore_replicas` and `MeshNameResolver::with_replica_store` back the mesh store with a `ReplicaStore` (spine-mesh `replica_store.rs`; spine-core implements it as `BackendReplicaStore`) in the namespace `spine-mesh-replicas-v1`: key the 32-byte routing key of the name (`NameRecord::name.key()`), value the record as JSON. It is on exactly when `namespace.records_path` is set, as the log book is. A record accepted by `accept_announcement_with_log` (`Inserted` or `Updated`) is written; a record that leaves the store (capacity eviction, expiry, a log that no longer authorises it) has its row deleted (`RecordStore::track_dropped`, `take_dropped`). The node's own published records are not written here (the local resolver keeps them): `NameService::publish` deletes a replica row of the same name instead.
2. Load. Every row is judged as an announcement at the clock of the start: it must decode and its key must be the record's routing key (spine-core, at read); pass `NameRecord::validate` (size, lifetime, not post-dated); not be expired; be authorised by the succession log held (so the log book is restored first; a row of a rotated name whose log is not held is dropped, as the announcement would be refused); and fit `RecordStore::put` (capacity, and the share for tombstones). Tombstones are restored first, then by key, so what a full store keeps does not depend on the backend's order. A row that fails is dropped, counted and deleted; nothing is trusted because it was on disk. The responsibility test of an announcement is not repeated (it asks the routing table, which is empty at start) and the capability admission stamp is not asked for (the policy is set after; the same exemption as for restored own records, 11).
3. Failure. A write or delete that fails is counted and logged and the record stays in memory: a storage fault degrades the node to memory-only for that record, it does not refuse it. A row left behind by a failed delete is judged again at the next load. A store that cannot be read at all fails the join, as the log book does.
4. Blocking. The calls are synchronous, made with the service lock held, exactly as the log book's are (`LogBookStore`); a write is one small SQLite `put`. Nothing was moved to a blocking thread; if a slow disk makes that matter, the place to change is `NameService::persist_replica`.
5. Tombstone retention. A tombstone is retained for its whole lifetime, `published_at + MAX_RECORD_TTL_SECS`, by when no record it supersedes can be valid (above). It is never evicted for another tombstone or for a live record while a live record can go instead (decision 52, unchanged). New: tombstones hold at most `capacity / TOMBSTONE_SHARE_DIVISOR` places (5,000 of 10,000; the divisor is the named constant, 2), and a tombstone that would take a place beyond that is refused (`PutOutcome::Rejected`, `RecordStore::tombstones_refused`) after the lapsed records are dropped, instead of evicting the oldest held tombstone. This covers a tombstone of a new name and one that replaces a live record of its own name; a tombstone that replaces a tombstone takes no new place. A tombstone is given up early only when the store is full and holds no live record (`RecordStore::tombstones_evicted`), or when a succession log stops authorising it. Why refuse and not evict the oldest: the oldest-published tombstone is the nearest to lapsing, so evicting it costs the least protection, but it is still protection a flood of cheap tombstones (one keygen each) could strip one by one from honest revocations; refusing keeps what was promised and costs the newest arrival, which the owner can re-offer once a place frees (a held tombstone lapses) and which every other replica may still hold.
6. After the window. The tombstone is dropped when it lapses and the name is unknown again. That is safe for records signed in publication order because the older record has lapsed by then (above). What remains: a key holder can sign a lower-`seq` record dated after the tombstone (open issue 13); an owner whose clock stepped back between signing R and T can have `R.published_at > T.published_at`, so R outlives T by up to the step; a record post-dated up to `MAX_CLOCK_SKEW_SECS` (300 s) ahead of a verifier's clock lives that much longer on that verifier. Each is bounded by clock error or by the key, not by a flood, and none is covered by a longer retention without a wire change.

### Constants and names

- `spine-mesh-replicas-v1` (`MESH_REPLICAS_NAMESPACE`, spine-core `namespace.rs`).
- `TOMBSTONE_SHARE_DIVISOR` = 2 (spine-name `store.rs`); `RecordStore::tombstone_limit`.
- Metrics, fixed label sets, none: `spine_namespace_replica_rows_loaded_total`, `spine_namespace_replica_rows_dropped_total`, `spine_namespace_replica_store_failures_total`, `spine_namespace_tombstones_refused_total`, `spine_namespace_tombstones_evicted_total` (`ResolverMetrics`).

### What remains

- No acknowledged replication, no read-back and no per-record retry accounting (8.5, needs a message). `ReplicationReport::is_durable` stays false, and its documentation now says what it does not speak for: this node's own storage.
- A node that was offline for a whole window (a restart after the tombstone lapsed, or after the tombstone's holders all lapsed) has nothing to defend with, and does not need to: the older record has lapsed too.
- A node that restarts without `namespace.records_path` is memory-only as before.
- The learned cache and the negative cache of the local resolver are not persisted: they are copies of what a peer answered, and a tombstone in the cache is a convenience, the mesh store being the one the node enforces from.
- The clock assumptions of rule 6.
- Decision 54, under 10.10.

## 8. Gaps against the target design

Target design reference: docs/FIRST_PRINCIPLES.md layer 2 and layer 6. Each item states what the code does today.

### 8.1 Key rotation: absent

- A `did:` authority is the raw Ed25519 public key (uri.rs:39, 84). The name is the key; there is no inception key, no succession record, and no field in `NameRecord` that names a successor or a prior key (record.rs:53-85).
- Verification checks the signature against the key in the name only (record.rs:269-282). A new key means a new name, and nothing links the two.
- Update: section 10 defines the inception key, the succession log and what rotation means for records; it is not wired into resolution yet. What follows describes the code as it resolves today.
- A lost or compromised key therefore ends the name or hands it to the attacker permanently. The node key is a file written once (`spine-node.key`, namespace.rs:289-328) and doubles as the node's DHT position, so a node identity change also relocates the node.

### 8.2 Revocation: names yes, keys no

Resolved for names (3.5, 3.7): record lifetime is capped at 7 days, and an owner withdraws a name with a signed tombstone that supersedes lower-`seq` records and is answered as revoked. What this read originally found, and what remains:

- A name is revoked by a tombstone; a key is not. There is still no key rotation, succession or key revocation record (8.1): an attacker holding the key can publish a higher `seq`, including a tombstone of its own, and the legitimate holder cannot override it without a still higher `seq` under the same key.
- Revocation lasts until the tombstone expires (at most 7 days after publication). It is not permanent (open issue 9.10). Note 2026-12-08: a replica no longer loses a tombstone to a restart or to a newer tombstone before then (decision 54).
- The only ways a record stops being served are expiry, replacement by a record that supersedes it, and a tombstone. Removal APIs exist locally (`RecordStore::remove`) but are not signed or propagated.
- Rollback exposure at lookup is reduced, not removed: a `Name` lookup now settles on the highest-`seq` record seen once a quorum has answered (naming.rs: `name_settled`), so a tombstone held by one peer wins against an older record held by another, but a lookup whose peers all hold only the old record cannot learn of a tombstone it never hears, and the old record stays authoritative there for at most its remaining lifetime, bounded by 7 days.

### 8.3 Human-meaningful labels and attestations: absent

- The namespace has four authority kinds, none of which is a label (uri.rs:36-50). The only free text is `meta` (signed but self-asserted, record.rs:80-81), `Link.title` (signed since layout v2, link.rs: `Link`) and `cap:` terms (record.rs:68).
- No attestation object, no verifier of third-party claims, no petname or label-to-key binding exists. Searched for attest: the only hits are `is_attested`, which means "has a signature that verifies" (record.rs:144-146, resolver.rs:68-70), a different concept.

### 8.4 Sybil and admission cost for `cap:` publishing: absent (proof of work built, optional and off by default, 2026-12-07; vouch and stake absent)

> Update 2026-12-07 (admission cost): the statements below describe the code as it was read; an optional proof-of-work admission cost for a record that advertises a capability now exists ("Capability admission cost (proof of work, optional)"). It is off by default, so a node that does not set `namespace.capability_admission_bits` is as described here; a node that sets it refuses a capability record without a stamp, bound to the publisher's key and the day, of the difficulty it asks. It does not remove the gap: the cost is per key per day, the requirement is per node, and there is still no vouch, stake or reputation field.

- Any `did:` key can publish a record claiming any capability terms and any number of them. The code states the premise itself: minting a `did:` name costs one keygen (store.rs:35-38, naming.rs:478-487).
- The only bounds are store capacity (10,000 records, store.rs:39) with distance-based eviction (store.rs:89-145), proximity filtering of announcements (naming.rs:488-496, 792-800), and the 20-provider cap on a lookup (naming.rs:367). None is an admission cost. With an empty routing table every key counts as "near" (naming.rs:792-800).
- Providers are ranked by endpoint count, then recency, then name (store.rs:178-185, main.rs:763-769). Endpoint count is self-declared and unsigned by anyone else, so a spammer wins ranking by listing many endpoints. There is no vouch, stake, proof of work or reputation field. Note (2026-12-07): a caller can now rank providers by its own trust policy and a seeded tie-break instead of endpoint count ("Caller trust policy"); the node's ordering and truncation under a `limit` are unchanged, and there is still no admission cost, so this stays open.

> Update 2026-12-07 (later the same day): the node-side order changed. `FindProviders` and `RecordStore::providers_of` now order by name only, so endpoint count and publication time no longer decide position or who survives `limit`. A provider can still pick a key whose name sorts early, so `limit` remains a weak cut; `find_providers_ranked` asks for the full set and ranks by the caller's policy.
- Capability routing defect: a capability lookup is routed toward `SHA-256("cap:" + term)` (naming.rs:80-82), but replication places a record only at the nodes closest to `record.name.key()` (naming_mesh.rs:602-603). No code path stores a record under the capability key. So remote capability discovery succeeds only if a queried node happens to hold the provider's record for other reasons; nodes near the capability key are not given provider records. The mesh test at naming_mesh.rs:1617 exercises a small mesh; its behaviour at scale was not examined (Undetermined for network-scale behaviour). In practice `FindProviders` mostly returns local providers. Note 2026-12-08: the placement half of this is stale. `capability_placement_keys` (naming.rs) gives up to `MAX_CAPABILITY_KEYS` keys per record, `accept_announcement_with_log` accepts a record when this node is responsible for any of them, and `replicate` sends to the nodes nearest those keys too (`ReplicationReport::capability_sent`). Behaviour at network scale is still undetermined (8.7).

> Update 2026-12-07: fixed. `capability_placement_keys` gives one key per advertised term, and replication and accepted announcements place a record at those keys as well as at its name key.
- Eclipse and poisoning exposure in the DHT, relevant to any naming use: referrals are unauthenticated hints. Every `closer` entry from any response is inserted into the peer map and routing table (naming.rs:726-729, 340-420). `NodeInfo.last_seen` is attacker-supplied, and a full bucket replaces the stalest contact whenever the newcomer's `last_seen` is greater (routing.rs:108-121), so a peer can claim a huge `last_seen` to displace established contacts. The agent-id to key mapping is taken from the referral (naming.rs:727). The peers map (`NameService.peers`) has no size cap (naming.rs:437), unlike the transport address book (mesh_tcp.rs:67). Whether the transport later rejects an agent whose key does not match its claimed `agent_id` was not determined here (Undetermined; identity.rs derives `AgentId` by hashing the seed, identity.rs:167, lib.rs:245-249, so the id is not derivable from the public key by a verifier). Resolved 2026-12-08 (8.7): the agent id is `AgentId::from_public_key` of the key and every handler that learns or uses an (id, key) pair requires `AgentId::is_derived_from`, counted in `agent_id_mismatches`; the remark that the id is not derivable by a verifier is out of date.

> Update 2026-12-07: the `last_seen` replacement rule described above no longer exists. `RoutingTable::insert` ignores a referral's `last_seen`, does not touch a node it already holds, and in a full bucket replaces only an entry this node has itself marked unreachable (`RoutingTable::mark_unreachable`). Only `RoutingTable::insert_observed`, called for a node this node has heard from, sets `last_seen`, and it uses the local clock. Referrals remain unauthenticated hints.

> Update 2026-11-21: the open question is answered and the id is now derivable. `AgentId::from_public_key` (first 16 bytes of SHA-256(`"spine-agent-id-v1\0"` || key)) is the id of every identity that signs mesh envelopes, and the resolver drops any `KeyspacePeer` referral, hello, ack or registration whose `agent_id` is not that derivation of its key (`ResolverMetrics::agent_id_mismatches`) before it reaches the peer map, the routing table or a transport. Referrals remain unsigned hints about endpoints; the `last_seen` and unbounded-peer-map observations above are unchanged.

> Update 2026-12-07 (peer exchange): the peer map is bounded (`MAX_PEERS`, 1,024, least recently touched out first), and a referred peer is now unverified until it has answered this node, is never offered on before that, and is dropped if a dial to it proves another key. See "Peer exchange in bootstrap".

### 8.5 Acknowledged replication: absent

- Replication sends `NameAnnounce` and counts completed sends (naming_mesh.rs:629-634). There is no acknowledgement message, no read-back verification, no retry accounting beyond periodic re-offer every `maintain_secs` (default 3600, config.rs:292) for at most 64 records per pass, and replicas are memory-only (naming.rs:430). The origin reports `durable: false` and `replication_acknowledged: 0` (main.rs:419-420); COMPLETION_STATUS.md lists acknowledged replica storage as an open gate (docs/COMPLETION_STATUS.md:84). Note 2026-12-08: replicas are no longer memory-only when `namespace.records_path` is set (decision 54). The rest stands: no acknowledgement, no read-back, no per-record retry accounting; counters exist for send outcomes only (`replicas_sent`, `replicas_failed`).
- A publisher cannot distinguish "peer stored it", "peer declined it for proximity or capacity", and "peer dropped it" (naming_mesh.rs:948-952 count locally only).

### 8.6 Other defects found while reading

| # | Finding | Reference |
| --- | --- | --- |
| a | Parser panic on non-ASCII input: resolved (section 2.8) | uri.rs: `parse`, `join` |
| b | Negative cache does not prevent repeated mesh walks (section 4.6) | main.rs:478, resolver.rs:317 |
| c | "Absent" reported when all known peers were unreachable (section 4.7) | naming_mesh.rs:855-857, main.rs:492-499 |
| d | Equal `(seq, published_at)` conflicting records did not converge: resolved by the signature tiebreak (section 3.6) | record.rs: `supersedes` |
| e | `Link.title` and `Link.capabilities` were outside the signature: resolved, signed since layout v2 (section 3.3) | record.rs: `signing_bytes` |
| f | Strings in `signing_bytes` were NUL-terminated: resolved, length-prefixed since layout v2 (section 3.3) | record.rs: `signing_bytes` |
| g | Cache accepts an older valid record over a newer one | cache.rs:140-154, resolver.rs:251 |
| h | Lookup does not check that a returned record is unexpired | naming.rs:319-329 |
| i | Resolved 2026-11-21 (v3 deterministic CBOR via `spine-cbor`, not `serde_json` output) and 2026-12-18 (all `[u8; 32]` payload fields — `NameHello::public_key`, `NameHelloAck::public_key`, `ApplicationMessage::{public_key, recipient_key}`, and `NameRecord::content_hash` — encode as 32-byte CBOR `bstr` items under `spine-cbor` while preserving 32-integer JSON arrays on the JSON wire) | spine-mesh `mesh.rs` `signature_data`, `naming.rs`; spine-name `record.rs` |
| j | `verify` rather than `verify_strict`: resolved (section 3.4) | record.rs: `verify` |
| k | Record store capacity is count-based only; no byte or field-count limits | store.rs:39, record.rs |
| l | `host:` parsing treats a bare IPv6 address as host plus port | uri.rs:104-106 |

### 8.7 Undetermined items

| Item | Looked in |
| --- | --- |
| Whether a record is size-limited before JSON parsing at the origin or in mesh ingress | naming.rs, naming_mesh.rs, spine-name (no check found; frame limit 4 MiB in mesh_tcp.rs:62 only) |
| Who calls `LocalResolver::sweep` on a schedule | namespace.rs, main.rs |
| Whether the transport binds a peer's claimed `agent_id` to its public key | identity.rs, mesh_tcp.rs (mesh.rs:734 verifies only against the key the message carries) |
| Behaviour of capability lookup at network scale | naming_mesh.rs tests read only to function level |
| Behaviour when two names differing only in query are published to the persistent resolver | resolver.rs:198-240 |
| The wire encoding used by the QUIC and WebSocket mesh transports | mesh_tcp.rs only for TCP: JSON frames; other transport files not read |

Resolved 2026-12-08 against the code:

- Record size before JSON parsing: mesh ingress is bounded before the parse (`mesh_tcp::read_envelope` refuses a frame over `MAX_FRAME_BYTES` before reading it, and `decode_envelope` refuses an envelope over `MAX_ENVELOPE_ITEMS` JSON items before decoding it), and the record's own field bounds apply right after the parse (`NameRecord::validate` in `NameService::accept_announcement_with_log`, `LocalResolver::publish` and `cache_record`). Still undetermined: the size bound on the daemon's client socket before `PublishName` is parsed (spine-protocol native framing; not traced).
- Who calls `LocalResolver::sweep`: no scheduled caller (only a test). Expired records never resolve fresh (`RecordStore::get_fresh`), leave the store when `RecordStore::put` finds it full (`sweep_expired`) and are skipped by `LocalResolver::persistent` at load. The mesh store is swept by `NameService::sweep`, from `MeshNameResolver::maintain`, every `maintain_secs` (the maintenance loop of spine-core namespace.rs).
- Whether the transport binds `agent_id` to the key: it is a function of the key, `AgentId::from_public_key`, and every handler that learns or uses an (id, key) pair from the network requires `AgentId::is_derived_from` and counts a refusal in `agent_id_mismatches`; the transports record the key a dial must prove (`learn_peer`) and a mismatch is `NameMeshError::PinMismatch`. Resolved; the "not derivable" remark in 8.6 is out of date.
- Capability lookup at network scale: still undetermined. It needs a multi-node run, and the tests exercise a small mesh only. The placement half of the defect in 8.4 is fixed (`capability_placement_keys`, `MAX_CAPABILITY_KEYS`).
- Two names differing only in query or fragment: the persisted row key is the full canonical name (`LocalResolver::publish`, `persistent`), the store key is the routing key, which ignores both. Both rows stay on disk; at load each goes through `publish` in scan order and the one that supersedes (3.6) is the one held and served; a record of the other name with a lower `seq` is refused `StalePublication`; a tombstone of either revokes both in the store (open issue 9).
- The wire encoding of the QUIC and WebSocket transports: the same as TCP's. `mesh_quic.rs` calls `mesh_tcp::write_envelope` and `read_envelope`; `mesh_ws.rs` shares `mesh_tcp::attach`, `attach_secure` and `pump` (its module documentation says one framing path serves all three): length-prefixed JSON envelopes under `MAX_FRAME_BYTES`.

## 9. Open issues

Each item was checked against the source when this section was written.

1. `Rel::Other("child")` signs identically to `Rel::Child` (link.rs: `Rel::as_str`; record.rs: `signing_bytes`). Deserialisation now normalises the alias (`Rel::other`), but the variant is public, so Rust code can still build `Other("child")`, which is then a distinct value that compares unequal to `Child` and signs the same. Making `Other` unconstructible (private field or a newtype) would close it.
2. The base32 decoder used to accept non-zero trailing bits, giving several spellings of one key. Fixed (base32.rs: `decode`); retained here because any other implementation MUST do the same, and `invalid_names` pins it.
3. The routing key has no domain separation: it is a bare SHA-256 of `spine://` + authority + path (uri.rs: `SpineUri::key`), in a keyspace shared with node ids that are raw Ed25519 keys (key.rs: `NameKey::from_bytes`). It excludes the query and fragment while the signed name (record.rs: `signing_bytes`) includes them, so records for names that differ only there collide in the store's by-key map (store.rs: `put`). The persisted row key is the full canonical name string (resolver.rs: `LocalResolver::publish`, `persistent`), unlike the in-memory key, so the two views of "one name" differ.
4. `capability_key(term)` in spine-mesh hashes `"cap:" + term` (naming.rs: `capability_key`) while `SpineUri::capability(term).key()` hashes `"spine://cap:" + term + "/"` (uri.rs: `SpineUri::key`). Two different points in the keyspace for one capability.
5. Lengths are written with `as u32` (record.rs: `signing_bytes`, `put_str`, `put_count`; lib.rs: `resource_id`), which truncates silently above 4 GiB (or above 2^32 elements). Not reachable for records that pass `validate_size`, but nothing forces that call.
6. `validate_size` is not called inside `sign` or `verify` (record.rs). A peer can sign an enormous record and `verify` will accept it; ingress code must call `validate_size` first (now `validate(now)`, which also applies the lifetime and clock bounds; the lifetime bound alone is inside `verify`).
7. One Ed25519 key signs name records (`spine-name-record-v2\0`), mesh envelopes (`spine-mesh` `mesh.rs`: `ENVELOPE_SIG_DOMAIN`, `spine-mesh-envelope-v3\0`), and the session handshake (`spine-session` `domains.rs`: NUL-terminated `spine-mesh-noise-v2\0` transcript labels), separated only by those prefixes. All three prefixes are distinct and NUL-terminated, but a single key compromise still breaks all three because the domain prefixes are the only separation.
8. A `cap:` term is not validated beyond non-empty, no whitespace, no `/`; a `host:` is not validated as a host; an IPv6 literal without brackets mis-parses (8.6 l).
9. Names that differ only in query or fragment share a routing key and a store slot, so a tombstone for one revokes the others in the store, while the persisted publisher rows (one per full canonical name) are separate; owner renewal consults the store (`LocalResolver::is_revoked`) so it does not renew the others past the tombstone, but the rows remain on disk.
10. Revocation is not permanent. A tombstone lapses after at most 7 days (3.7) and the name is then unknown again, available to anyone who can sign for it. Section 10 defines a permanent revocation (a `retire` entry in a succession log) and key rotation, but they take effect only once the log is wired into resolution (10.11); until then this issue stands. Until then an owner who wants a name to stay dead must renew the tombstone (publish a new one with a higher `seq`) at least every 7 days; the tombstone is the only record `renewed` refuses, so this means signing a fresh one with `spine name revoke`.
11. A tombstone is an ordinary record to the store's capacity rule: under pressure it can be evicted before it expires, after which a replica no longer blocks an older unexpired record, for at most that record's remaining lifetime. Fixed 2026-12-08 (decision 54): a tombstone beyond its share is refused and counted rather than evicting an older one, a held tombstone is kept for its whole lifetime (given up early only when the store is full and holds nothing else), and the mesh store is persisted, so a replica keeps its tombstones across a restart. The residuals are in "Replica persistence and tombstone retention".
12. Fixed 2026-11-24 (decision 53): `NameResolution` has a `Revoked` variant; the daemon no longer reports a revoked name as `Invalid`.
13. A key holder can sign a lower-`seq` record dated after a tombstone; the replay argument in 3.7 assumes `seq` follows publication order.
14. Succession: until entry 1 exists, the inception key alone can take the name (10.4). A name owner who cares should publish a first rotation soon after creating the name; an optional inception commitment record would close the window (decision 12).
15. Succession: the loss of the current key without a copy leaves the name unable to rotate, retire or publish (10.9, decision 13).
16. Succession: a log is at most 64 entries (decision 16); a name that rotates more often than that over its life has no way to compact the log.
17. Succession: a holder of a superseded key can mint fresh records for any verifier that lacks the superseding entry, for as long as it lacks it; the 7-day bound covers only records signed before the rotation (10.8). Until logs are gossiped (10.11, step 5) nothing makes a verifier find out.
18. Succession: equivocation at index 1 needs only the inception key and costs the owner the name at every verifier that sees both logs (10.5); this is a denial of service, accepted as the price of failing closed.
19. Resolved (`8594bdd`, `0cfbcbe`): `NameRecord::sign_current(key, state)` signs a record with a rotated current key and attaches the `spine.succession` head claim; wired into `spine name renew`, `renewed_current`, and daemon owner renewal (10.11). `NameRecord::sign` stays restricted to the inception key.

## 10. Key succession (normative; wired into the store, the resolver, the mesh and the CLI, not yet into the daemon)

Code: `src/spine-name/src/succession.rs` (`Succession`, `SuccessionLog`, `State`, `Equivocation`, `HeadClaim`, `record_authorised`, `NameRecord::sign_current`), `src/spine-name/src/logbook.rs` (`LogBook`, `authorise_record`) and `NameRecord::verify_with` (record.rs). Vectors: section 6 (`succession_*`), checked by `src/spine-name/tests/vectors.rs`. 10.11 says what calls this code and what does not yet. For a name with no log, every behaviour in sections 2 to 5 is unchanged, and no log is looked up, carried or stored.

Problem. A `did:` name is its key (2.2). A lost key ends the name, a stolen key hands it over for good, rotation is impossible, and revocation by tombstone lapses after 7 days (3.7). A name needs identity that survives a key change.

Design in one paragraph. The name's authority stays its inception key for ever. A succession log, an ordered list of signed entries, says which key may sign the name's records now. A name with an empty log behaves exactly as in sections 3 to 5: the inception key signs. Each `rotate` entry reveals the key that becomes current and commits to the key that will follow it (pre-rotation); each entry is signed by the key that was current before it. A `retire` entry ends the name permanently.

### 10.1 Objects

- `Succession`: one signed entry (fields below).
- `SuccessionLog`: a list of entries, at most `MAX_SUCCESSION_ENTRIES` = 64 (code: `MAX_SUCCESSION_ENTRIES`). Order is the whole structure: a log cannot represent a fork.
- `State` (code: `State`, exported as `SuccessionState`): what replaying a log yields: the inception key, the entry count `index` (0 for an empty log), the head (hash of the last entry, none for an empty log), the current key or `Retired`, the commitment the next entry must match (none for an empty log and after a retire), the time of the last entry, and the superseded keys, oldest first.
- `HeadClaim`: `(index, head)`, the log position a record's signer says it holds (10.7).
- `Equivocation`: proof that one key signed two different entries at one index (10.5).

Entry fields:

| Field | Type | Notes |
| --- | --- | --- |
| `inception_key` | 32 bytes | The key in the name's `did:` authority. |
| `index` | `u64` | Position, starting at 1. |
| `prev` | 32 bytes or null | Hash of the entry at `index - 1`; null exactly when `index` is 1. No all-zero sentinel is used. |
| `kind` | `rotate` or `retire` | |
| `key` | 32 bytes | The revealed key. Rotate: it becomes current. Retire at index 1: the inception key. Retire at a later index: the key the previous entry committed to, revealed to show that more than the current signing key authorised the retirement. |
| `commitment` | 32 bytes or null | Rotate: commitment to the key after `key`. Retire: null. |
| `effective_at` | `u64` | Unix seconds the entry says it takes effect. Signed; must not decrease along a log; authorisation never depends on it (decision 18). |
| `signature` | 64 bytes | Ed25519 over the signed bytes (10.2), by the key current before the entry: the inception key for index 1. |

Commitment: `key_commitment(k)` = SHA-256 over `"spine-name-succession-next-v1"` + `0x00` + the 32-byte public key `k`. Revealing `k` later is checked against it; the commitment reveals nothing about `k`.

JSON form (serde): an object with those names; keys, hashes and the signature as unpadded lower-case base32 (as in 2.5), `prev` and `commitment` `null` when absent, `kind` the lower-case word. A log is the JSON array of its entries. Not canonical and not what is signed.

### 10.2 Layouts

All integers big-endian. Signed bytes of an entry (code: `Succession::signing_bytes`), in order:

| # | Bytes |
| --- | --- |
| 1 | `spine-name-succession-v1` followed by `0x00` (25 bytes) |
| 2 | `inception_key` (32 bytes) |
| 3 | `index` (8 bytes) |
| 4 | `0x00` when `prev` is null; else `0x01` followed by the 32 bytes of `prev` |
| 5 | `kind`: `0x00` rotate, `0x01` retire |
| 6 | `key` (32 bytes) |
| 7 | `0x00` when `commitment` is null; else `0x01` followed by its 32 bytes |
| 8 | `effective_at` (8 bytes) |

Every field is fixed-size apart from the two presence flags, so no length prefixes are needed and the encoding is injective. Lengths: 140 bytes for a rotate at index 1 (no `prev`), 172 for a rotate with `prev`, 108 and 140 for a retire.

Entry hash (code: `Succession::hash`): SHA-256 over `"spine-name-succession-entry-v1"` + `0x00`, the signed bytes, and the 64 signature bytes. The next entry's `prev` is this hash, so a chain commits to signatures as well as to content.

The three domains (`...-v1\0`, `...-entry-v1\0`, `...-next-v1\0`) and the record domain `spine-name-record-v2\0` are pairwise distinct and none is a prefix of another, so a signature or hash made for one object cannot be read as another. The same key signs records and entries, separated by these prefixes only (open issue 7 applies).

### 10.3 Verification (code: `SuccessionLog::verify`, `State::apply`)

`verify(inception_key)` replays the log from the empty state. More than 64 entries is refused first, before any entry is examined (`too_many_entries`). Each entry is then applied to the state left by the previous one; the first failing check, in this order, refuses the whole log:

1. The state is `Retired`: `after_retire`.
2. `index` is not the state's index plus one: `index_gap`.
3. `inception_key` differs from the name's: `inception_mismatch`.
4. `prev` differs from the state's head (null for an empty log): `prev_mismatch`.
5. Shape: a rotate without a commitment, or a retire with one, or a retire at index 1 whose `key` is not the inception key: `malformed`.
6. `effective_at` is below the previous entry's: `time_regression`.
7. The signature is not exactly 64 bytes or does not verify, with strict Ed25519 (the profile of 3.4: RFC 8032 plus rejecting S >= L and a small-order key or R), under the current key: `bad_signature`.
8. The state holds a commitment and SHA-256 of `key` under the commitment domain differs from it: `commitment_mismatch`. (Not applicable at index 1.)
9. A rotate whose `key` is the current key or any superseded key: `key_reuse`.

The new state: index and head updated; for a rotate the current key is `key`, the commitment is the entry's, and the old current key joins the superseded keys; for a retire the state is `Retired` with no commitment. The vectors give the reason string of every refusal (`invalid_succession_logs`) and the state of every valid log (`succession_logs`).

Replaying is deterministic and needs no clock. A verifier that holds a longer valid log of the same name that extends the one it has (the shorter is a prefix) replaces it. Two valid logs of which neither is a prefix of the other are equivocation (10.5).

### 10.4 The inception problem and its security consequence

Pre-rotation needs a commitment made before the rotation. A name is only a key, so at inception no commitment exists. Entry 1 therefore has no commitment to match; it is authorised by the inception key alone, and it is the first commitment (it commits to the key after its own). From entry 2 on, an entry needs the current key's signature and a revealed key that matches the previous commitment. The alternative, an optional commitment record published at inception, is decision 12.

Consequence, precisely. Let I be the inception key.

- Before entry 1 exists, whoever holds I can append entry 1: rotate to a key of their own with their own commitment (taking the name for any verifier that accepts that log, permanently) or retire the name. The legitimate owner holds I too, so it is a race to publish entry 1. If both are published, the logs diverge at index 1 and a verifier that sees both fails closed (10.5). A verifier that only ever sees the attacker's entry 1 is deceived.
- After entry 1 exists and a verifier holds it, I alone can do nothing for that verifier: it cannot sign accepted records (refused as `superseded_key`), it cannot append (the signature must be by the current key), and it cannot retire. The only thing I can still do is sign a rival entry 1, which makes an equivocation: denial of service, not takeover, for any verifier that holds both.
- So the weak window is a name's life from creation until its first rotation is published and spread. A name whose owner is concerned about I should rotate soon after creating it.

### 10.5 Equivocation (code: `detect_equivocation`, `Equivocation`)

Two logs of one name that both verify and neither is a prefix of the other diverge at some first index `i`. Their entries before `i` are identical, so both entries at `i` were signed by the same key, the key current after entry `i - 1` (I when `i` is 1): that key signed two different entries at one index. That is equivocation.

`detect_equivocation(inception_key, a, b)` first verifies both logs (an invalid log is an error, not a verdict), then returns none if one is a prefix of the other or they are equal, else the `Equivocation { prefix, first, second }` for the first differing index. `Equivocation::verify(inception_key)` checks a proof alone: the prefix verifies, `first` differs from `second`, and each is a valid next entry after the prefix. Two entries that differ only in the signature (a signer using another nonce) count: the entry hashes differ.

Policy (decision 21): a verifier that holds or is shown a valid proof for a name MUST treat the name as compromised and fail closed. It authorises no record for the name, answers its resolution with a distinct outcome (not `NotFound`), and keeps and forwards the proof. The state is not cleared by later entries. A holder of a proof is not obliged to prefer either log. As built (10.11): a `LogBook` that is offered a valid log conflicting with the one it holds records the proof, drops the name's records, refuses every later record with `NameError::Equivocated` and answers resolution with it, persists the proof and keeps the state across a restart. A proof is not pushed, but it is answered: a verifier that holds a proof for a name sends the proof's two logs (`Equivocation::logs`) in the `logs` of its answer about the name, and a verifier that takes both derives the proof and fails the name closed (decision 51).

What can force equivocation: at index 1, the holder of I alone. At index `i >= 2`, each of the two entries needs the signature of the current key and a revealed `key` that matches the commitment, which means knowing the committed public key, and that key has never been published: only an attacker with the current key and the next key. A holder of the current key alone cannot produce even one valid next entry (10.9).

### 10.6 What rotation means for records (code: `record_authorised`)

A record's layout has no signer field and does not change (3.3). The verifier tries the current key from the log it holds. `record_authorised(record, log_state)` is a pure function of the record and the state of the verifier's best verified log for the name (or none, which is the empty log: the key in the name is current). Rules, in order:

1. The record's name is a `did:` name whose key is the state's inception key: else refused `wrong_name`.
2. The head claim (10.7), if present: malformed is refused `malformed_claim`; an index above the state's returns the distinct outcome `NeedLog` (carrying the claim and the held index); an index below the state's is refused `stale_claim`; at the state's index the heads must be equal, else `head_conflict`.
3. If the state is `Retired`: refused `retired`. A retired name authorises nothing.
4. The signature (and the lifetime rules of 3.5, as in `verify`) verifies under the current key (`NameRecord::verify_with`): `Authorised`. If it does not, and it verifies under a superseded key: refused `superseded_key`. Otherwise `bad_signature`; a record that verifies but breaks the lifetime or tombstone rules is `record_invalid`.

A record signed by a superseded key is refused as soon as the verifier holds the entry that superseded it, whatever its remaining lifetime: that is the point of rotation. A name with an empty log is authorised exactly when `NameRecord::verify` passes (vectors: `records` and `invalid_records` under no log). A tombstone is a record: it is authorised by the current key and refused from a superseded one.

`NameRecord::verify_with(key)` verifies the signature against `key` instead of the name's key and applies the same lifetime rules; it still requires a `did:` name. `verify` is `verify_with` the name's own key and its behaviour is unchanged.

### 10.7 The head claim (code: `HeadClaim`, `SUCCESSION_META_KEY`, `record_head_claim`)

A record may state the log position its signer holds in the reserved `meta` key `spine.succession` (signed with the record, row 8 of 3.3), value `<index>:<head>` where `index` is canonical decimal from 1 to 64 (no sign, no leading zero) and `head` is the entry hash as exactly 64 lower-case hexadecimal digits. Anything else carrying the key is malformed. A record of a name with an empty log carries no claim. The claim is optional: absent means no assertion, and the record is judged on its signature alone.

Use: a fresh record signed by the current key proves the log position its signer had, so a verifier that holds an older log learns it is behind. When the claim names an index above the verifier's, the verifier MUST fetch the log (to at least that index) before accepting the record: `NeedLog`. It is returned before the signature is examined because the signer is not knowable without the log; an implementation should bound the work an unsigned or forged claim can cause (it costs the verifier a fetch). A claim equal to the held index with another head, or below it, is refused.

### 10.8 Freshness and withholding

A verifier that has not seen the newest entry still accepts records signed by the key it believes current, including a key that has been superseded. The exposure has two parts, and the bound differs:

- Records the owner signed before rotating stay acceptable at such a verifier until they expire, at most 7 days after their `published_at` (3.5).
- A holder of a superseded key can sign fresh records after the rotation, with a new `published_at`; a verifier that lacks the entry accepts them for as long as it lacks the entry. The 7-day bound does not cover this. What limits it is the verifier learning of the newer log: from a `NeedLog` claim in any current-key record, from a log offered with a record, or from an independent fetch. A verifier that holds the entry is not exposed.
- A name retired by its owner is retired only for verifiers that hold the retire entry. The permanence tombstones lack holds for them; a verifier without the log still sees whatever the old key signs.

### 10.9 Threat analysis

Holdings are of one name with at least one entry published and held by the verifier: I the inception key, C the current key, N the key committed to by the head and not yet revealed (it has never been published; holding N means knowing its public key and, for control later, its private key).

| Attacker holds | Can do | Cannot do |
| --- | --- | --- |
| I only (after entry 1) | Sign records, accepted only by verifiers that lack entry 1. Sign a rival entry 1: an equivocation, which makes the name fail closed at verifiers that see both. Before entry 1 exists, I alone takes the name (10.4). | Sign records for a verifier that holds entry 1. Append any entry (the signature must be by C). Retire. |
| C only | Sign records that verify until the owner rotates and the verifier holds the entry. | Rotate: a new `key` must match the commitment to N, and C holder cannot produce a preimage. Retire: a retire reveals the committed key too. Produce even one valid next entry, so not equivocate either. |
| N only | Nothing: N is unpublished until used; an entry must be signed by C. | Sign records (N is not current), append entries, rotate or retire. |
| C and N (at least the public key of N) | Everything the owner can short of signing as N later: retire the name, rotate to N or equivocate at the next index, and sign records. With N's private key too, control of the name from then on. | |

If the owner holds C and N and C leaks, the owner rotates (signs with C, reveals N): the attacker holding only C is superseded as soon as verifiers hold the entry (10.8). If C is lost without being copied, the owner cannot rotate, since an entry must be signed by C: the name cannot change key or be retired, and cannot publish records either. That is no worse than a name today, but it is not recoverable (decision 13 gives the alternative that recovers it and what it costs).

### 10.10 Provisional decisions (continuing 3.8)

Each is open to revision, with the alternative not taken.

10. A name's authority stays its inception key for ever; the log only says which key signs. Alternative: a name that is a hash of an inception event (self-addressing), which changes every name, record and vector.
11. Pre-rotation: each rotate commits to the next key by SHA-256 under a domain string. Alternative: no commitment (each entry just names the next key), which lets a thief of the current key choose the next one.
12. Entry 1 is authorised by the inception key alone, because no commitment exists at inception (10.4). Alternative: an optional commitment record published with the name, so that entry 1 is protected too; it needs a new signed object and a place to carry it, and leaves names without one in the weak state.
13. Each entry is signed by the key current before it (what the previous state authorises). Alternative A: signed by the revealed key N (KERI style), which recovers a lost C but lets N alone take the name. Alternative B: signed by both, which is strictest and loses the name if either key is lost.
14. A retire reveals the committed key (and at index 1 the inception key), so a retire is as protected as a rotate. Alternative: a retire with no revealed key, which lets C alone destroy the name permanently.
15. A fixed binary layout with presence flags, like `NameRecord::signing_bytes`, and no new dependency in `spine-name`. `spine-cbor` has no `spine` dependencies and would add no cycle, but it would make this layout different in style from the record's and add a dependency for fixed-size fields. Alternative: deterministic CBOR via `spine-cbor`.
16. At most 64 entries; a longer log is refused whole. Alternative: unbounded, or checkpoints that compact old entries (open issue 16).
17. The entry hash covers the signature (second domain, signed bytes, signature). Alternative: hash the signed bytes only, which lets a re-signature of one entry pass as the same entry.
18. `effective_at` must not decrease but is never used to authorise. Alternative: judge records by `published_at` against `effective_at`, which makes authorisation depend on clocks the signers control.
19. Authorisation is by log position, the verifier tries the current key, and a record has no signer field. Alternative: a v3 record layout with a signer field, which invalidates every signed record and the vectors.
20. The head claim is optional meta `spine.succession`; `NeedLog` is decided before the signature. Alternative: required for any name with a non-empty log (a missing claim is refused), which makes every current-key record prove freshness but refuses records from signers that do not know the convention.
21. Equivocation fails the name closed at every verifier that holds a proof, for good. Alternative: first-seen wins, which lets whoever reaches a verifier first decide.
22. A rotate to a key the name has used is refused (`key_reuse`). Alternative: allow it, which makes superseded-key records valid again.
23. A claim index above 64 is malformed rather than `NeedLog`, since no log can reach it.
24. `State` keeps the superseded keys (at most 64) so the refusal can say `superseded_key` rather than `bad_signature`. This is diagnostic and costs one extra verification per superseded key on a failing record only.
25. `NameRecord::verify_with` is added and `verify` delegates to it. Alternative: a parallel function, which duplicates the checks.

Taken for the wiring (10.11):

26. Logs live with the records: a `LogBook` inside each `RecordStore`, keyed by inception key, so the admission check and the records it guards are under one lock. A daemon therefore has two books, the local resolver's (persisted) and the mesh service's (in memory, like the replicas it holds; its logs and proofs, not the replicas, are persisted from decision 50 on). Alternative: one log service per node shared by both, which needs a lock across the two stores.
27. At most 1024 logs and 256 proofs per book. A log is evicted only if the store holds no record of its name, a live log before a retired one, the oldest adoption first; if every log's name has a record held, a new log is refused. Alternative: least recently used whatever is held, which lets a flood of logs make a verifier forget the rotation of a name it serves.
28. A proof is never evicted. When the proof table is full a conflicting log is refused, the held log stays and that name does not fail closed at this verifier. Alternative: evict the oldest proof (which clears a fail-closed state, against decision 21), or fail closed without keeping the proof (a state that cannot be checked, persisted or forwarded).
29. A proof replaces the name's log: it carries the shared prefix and both entries, so the log row is deleted when the proof is written. Alternative: keep both.
30. When a log is adopted, held records it no longer authorises are dropped from the store and the cache at once. Alternative: leave them to expire, which keeps serving a superseded key's record for up to 7 days at a verifier that knows better.
31. The log travels with the record, in an optional field of the existing messages (`AnnouncedRecord.log`, `ResolveResponse.logs`), omitted when empty. Alternative: a routing key and a request and response pair of its own, which costs a round trip per rotated name and a new payload variant.
32. A lookup response may carry a log with no record, which is how an asker learns that a name is retired. In lookup terms that response is still not an answer; the resolver reports retirement from its own book after the lookup.
33. `NeedLog` is not followed by a fetch. The record is refused and counted, and the log arrives with the next announcement or response from a holder, which always attaches it. Alternative: fetch on `NeedLog`, which needs the dedicated message of 31 and a rate bound, since the claim is unsigned until the log is held. Superseded by 45 for announcements.
34. A receiver takes a log only for a name the message is about (the announced record's, the queried name's, a returned record's or provider's), at most K + 1 per response, checks the entry count and signature lengths before any signature, and for an announcement only when it is responsible for the record. Alternative: take any valid log, which lets a peer fill the table with logs nobody asked for.
35. A tombstone of a rotated name is signed by the current key and carries no head claim, because a tombstone's `meta` is exact (3.7). A verifier that lacks the log refuses it as a bad signature until the log arrives with it. Alternative: allow `spine.succession` in a tombstone, which changes 3.7 and its vectors.
36. `NameRecord::sign_current(key, state)` is a separate function; `sign` is unchanged and still accepts only the key in the name. Alternative: one `sign` with an optional state.
37. Owner renewal signs for a rotated name only when the node's one key is the name's current key in the log the resolver holds (revised 2026-11-23; before, it never signed for a rotated name). That is a name created under another key and rotated to the node key; the inception key of such a name is never the node key, since a log cannot rotate back to a used key (decision 22). A name whose inception key is the node key and that has rotated is reported and not signed, and the rest are renewed. Alternative: give the daemon a key per name, or the name's current key beside the node key, which is configuration and key-handling work in the daemon.
38. `name publish --log` sends one JSON object: the record's fields with the log beside them under `succession_log`, which a reader that does not know the field reads as the record. Alternative: a new field of the daemon's publish command, which is a wire revision.
39. Refusals are distinct `NameError` variants: `Retired`, `SupersededKey`, `Equivocated`, `NeedSuccessionLog`, `SuccessionRefused` (a malformed, stale or conflicting claim, or a log of another name), plus `InvalidSuccessionLog` and `SuccessionCapacity` for a log that is not taken. Alternative: one variant with a reason string, which callers cannot match on.

Taken for the daemon's resource path and owner renewal (2026-11-23):

40. The resource store takes its record check as a function (`ResourceStore::with_record_authority`) and the daemon supplies `LocalResolver::authorise`, a read-only judgement against the local resolver's book. The check replaces `verify`; without it the store behaves as before. The store holds no log and no second book, so the bytes and the name are judged by one book. Alternative: a `LogBook` inside the resource store, which is a third book per daemon to feed and persist, or a `LocalResolver` argument, which makes spine-core's store depend on the resolver type.
41. The resource store judges the binding record once, when the bytes are stored, and never again: it does not keep the record, and a stored blob is bytes under their resource id. Loading the store and the first read check the id only. A blob stored before its name rotated or retired therefore stays readable by id, and its accounting row keeps the referenced-until time the earlier record gave it (at most 7 days, 3.5), so it is not evictable before then. What rotation withdraws is the name's path to the bytes: the resolver drops the superseded record at once (decision 30), stops listing it as a reference, and refuses the superseded key any further publication. Alternative: keep the signer with each blob and drop the blobs a newly adopted log no longer authorises, which needs a record or signer per blob, a hook from log adoption into the resource store, and a rule for bytes that two names share.
42. A blob is charged to the name's inception key (`publisher_of`: the key in the `did:` authority), whichever key signed the binding, so a rotation does not move a name's stored bytes to another quota share or give it a second one. Alternative: charge the signing key, which hands every rotation a fresh fair share.
43. `PublishResource` reads the succession log from the same place as `PublishName` (the `succession_log` field of the publication object, decision 38) and offers it to the local resolver before the resource store judges the record. A log for another name is refused before anything is stored (`record_rejected`). A valid log is kept even when the publication then fails, as in `publish_with_log`. A record the resource store's check refuses is answered `publish_failed`, the code that path already gave a record that does not verify; the name publication that follows answers `record_rejected` as before. Alternative: a separate log field in the command, which is a wire revision.
44. Owner renewal renews a rotated name's record only if the resolver already admits it, which for a rotated name means the node key signed it under the held log. A log that names the node key as current, with no record signed by it, causes nothing to be signed: anyone can write a log that rotates their own name to a key they do not hold. Alternative: sign a first record for any name whose log names the node key, which lets a stranger make the node sign for their name.
45. `NeedLog` on an announcement is followed by one fetch to the announcer, as an ordinary resolve request tracked as a single-peer pending lookup, rate bound as in 10.11. The record is not kept, no new payload is added, referrals in the answer are ignored, and an announcer without a recorded verified key is not asked. Alternative: the dedicated fetch message of 31, which can ask a third party and costs a payload variant and a wire revision; or retaining the refused record until the log arrives, which spends memory on a claim that is unsigned until the log is held.
46. A client that holds no log accepts no record of a rotated name: a record with a `spine.succession` claim is refused with `NeedSuccessionLog` by the agent client, the gateway and the CLI, and a record without one is judged by `verify` as before. The log is taken only from the caller (`..._with_log`, `--log`); the daemon's resolve answer (`NameResolution::Resolved`, a closed wire type) carries none, so a client that resolves a rotated name cannot fetch its resource until it is given the log by other means. Alternative: put the log in the resolve answer (a wire revision, or the `succession_log` field beside the record in `Resolved.record`, which a reader that does not know it ignores but which a closed type does not promise), so that every resolving client fetches rotated names unaided; or have the client trust the daemon's judgement, which makes the daemon the root of trust. Revised 2026-11-24 (decision 53): the daemon's resolve answer now carries the log, so a client needs no log of its own and the sentence above about the daemon no longer holds; the test `rotated_name_publishes_and_reads_a_resource_through_the_agent_client` now reads the resource with no log first.

Taken for the store's capacity rule and the publication path (2026-11-23):

47. `NameService::publish` converts a store `PutOutcome::Rejected` into `NameError::Capacity`, the lowest layer that knows the record is the node's own publication (`accept_announcement` keeps `Rejected` as a normal outcome, a declined announcement). `MeshNameResolver::publish` and `publish_local` therefore refuse before replicating, with the error `LocalResolver::publish` gives for the same case; no new error variant. `Superseded` is handled by decision 49. Alternative: convert in `MeshNameResolver`, which leaves `NameService::publish` returning a success for a record not held, for every other caller; or make a node's own publications exempt from eviction, which lets one publisher fill the store.
48. A full `RecordStore` drops the records expired at the caller's `now` before it applies the eviction rule, all of them rather than as many as needed, and drops a tombstone only when it has expired (3.7: after that the name is unknown again). `put` already took `now`, so no clock enters the store. Alternative: evict one expired record only, which leaves lapsed records held and counted longer; or leave removal to the periodic sweep, which refuses a live record while a store is full of lapsed ones until the sweep next runs.
49. `MeshNameResolver::publish` (and `publish_with_log`, which calls it) replicates nothing when the store answers `Superseded` for a record that is not the one already held: it returns `NameError::StalePublication` (inside `NameMeshError::Name`), the error `LocalResolver::publish` gives for the same input, before any lookup or copy is sent. `Superseded` is also the outcome for the *identical* record offered twice (the store's order is strict, so an equal record does not supersede), so the resolver tells the two apart by comparing with the held record (`NameService::held`): an idempotent re-publication of the current record still replicates and succeeds, which owner renewal and the daemon's start-up rely on. `publish_local` is unchanged and answers `Ok` for an outranked record: it replicates nothing, and start-up calls it for every persisted record with `?`, so an error there could stop the daemon starting. The daemon calls `LocalResolver::publish` first, so a stale record is normally refused before the mesh is asked; the error reaches the mesh path only when a peer's announcement left the mesh store with a newer record of the node's own name, and then the callers report it (`replication_error` in `publication_report`, a warning in renewal) while the local publication stands. Alternative: return `Ok` with a report of zero sends, which hides from the publisher that its record was not accepted and differs from `LocalResolver::publish`.

Taken for the mesh service's durable book (2026-11-23):

50. The mesh service's log book (logs and equivocation proofs only, never the replica records) is kept through an optional `LogBookStore` that spine-mesh defines and the daemon implements over the storage backend, in the namespaces `spine-mesh-successions-v1` and `spine-mesh-equivocations-v1`, which are not the local resolver's `spine-name-successions-v1` and `spine-name-equivocations-v1` even when both books share one backend file. The rows are the same (key: the 32-byte inception key; value: the serde JSON of 10.1) and so are the rules: the row is written before the log or proof is applied (a failed write refuses that offer, counts `log_store_failures`, changes nothing and does not stop the node), a proof is written and then the log row deleted, an eviction deletes the evicted row, and at load proofs are restored before logs, every row is verified from its inception key, a row that cannot be decoded or does not verify or does not fit `MAX_SUCCESSION_LOGS` and `MAX_EQUIVOCATION_PROOFS` is dropped, counted (`log_rows_dropped`) and deleted (a failed delete counts `log_store_failures` and leaves the row) without stopping the node, and a log row beside a proof is ignored and deleted. The namespaces are distinct because the two books differ in eviction (each protects the logs of the names its own store holds records of, and those sets differ) and in trust (the mesh book holds logs of strangers' names that peers chose to send, each verified but unrequested; the local book holds the node's own and those it chose to resolve): a shared namespace would let one book's eviction delete the other's row, and a flood of strangers' logs would count against the bounds at load that the node's own logs need. The daemon attaches the store only when `namespace.records_path` is set; without it the book is in memory as before. spine-mesh has no storage dependency, which is why this is a trait. Alternative: a `spine_storage` dependency in spine-mesh (a `Cargo.toml` change and a second place that knows the row format); or one shared namespace for both books, which saves two constants and gives up the isolation above; or persisting the replica records too, which is a larger change with its own expiry and capacity rules and is not done.

Taken for the proof gossip (2026-11-23):

51. An equivocation proof travels as its two logs, in the `ResolveResponse.logs` that already exist: for a name a node holds a proof of, `NameService::handle_request` answers a name request with `Equivocation::logs()` (the shared prefix with `first`, and the shared prefix with `second`; at most two logs, inside the K + 1 of decision 34) instead of the log it no longer holds (decision 29), beside no record. No message, field or encoding changes. The receiver is unchanged: it already takes the logs of a response that will be counted even when no record comes with it (decision 32), offers each to its book, and the second one conflicts with the first (or with the branch it held) and becomes the proof by the ordinary rule of 10.5, written through the `LogBookStore` before it is applied (decision 50). A node that learns a proof this way answers with it in turn, so it spreads by lookups and log fetches (decision 45: the fetch is an ordinary name request, so a peer asked for the log of an equivocated name receives both). Forgery: a proof needs two logs that both verify from the same inception key and neither is a prefix of the other; they share a prefix and then differ at one index, where both entries are signed by the key current there (10.5), so only a holder of that key (the inception key at index 1, the current key and the committed next key later, 10.9) can make a pair. A peer that sends logs for a name it does not control, a log that does not verify, an entry with another entry's or another name's signature, or the log of a name the answer is not about, creates no proof: each is refused before or by `LogBook::plan` and counted in `succession_logs_rejected` or `succession_logs_oversize`. What a holder of the key can do, fail the name closed, is what the key holder can do by sending both logs to any one verifier, which is the denial of service already stated in 10.4 and 10.9. Bounds: a response is built for one request, so nothing is amplified; a node sends no proof unasked and forwards none in answer to an announcement or a response, so there is nothing to loop; the answer is at most two logs of at most 64 entries (the prefix of a proof is at most 63 entries, and `logs()` is `None` for a hand-made proof whose prefix is 64, which a book never accepts from a peer) and building it checks no signature (the proof was verified when it entered the book). Limits, stated plainly. (a) There is no push. The only message that carries a log without being asked for is `NameAnnounce`, which needs a record that verifies, and a compromised name has none, so a node that forms a proof does not tell the K closest peers; a peer learns it when it asks (a lookup that reaches a holder, or a log fetch) or restarts with it persisted. (b) A node that holds a fresh record of the name under one branch answers lookups for it locally and does not ask, so it keeps serving that record until the record lapses (at most 7 days, 3.5) or a lookup or fetch of its own reaches a holder. (c) A lookup that completes on a record from one peer before the answer of a proof holder arrives still returns that record; the later logs are taken for the next lookup. (d) A node whose log table is full of names it holds records of refuses the first log (`SuccessionCapacity`) and so does not form the proof from this answer, and one whose proof table is full refuses the second (decision 28). Alternative: a push by a dedicated message, or a proof field in the announcement, which is a wire revision and a new message to bound and rate-limit; or answering with a proof object in a new field of the response, which needs a wire revision and a new check path where the existing one is already bounded and tested.

Taken for tombstones under pressure (2026-11-23):

52. The store's eviction no longer treats a tombstone like any record (revises decision 48's "like any record"; the lapsed-first sweep of 48 is unchanged and runs first). When a full store must evict: (1) records lapsed at the caller's `now` go, tombstones included; (2) for an arriving live record the victim is the furthest unexpired live record by the existing rule (the oldest-published when the store has no home key), and the arrival is `Rejected` if it is not nearer than that victim, whatever tombstones are held; a tombstone is chosen only when no live record is held at all, and then the oldest-published one; (3) an arriving tombstone of a new name is admitted by evicting the furthest live record whatever its distance (a revocation should be hard to lose; the share below bounds what that costs live records). Tombstones hold at most `capacity / TOMBSTONE_SHARE_DIVISOR` places (the divisor is 2, at least one place; `RecordStore::tombstone_limit`): a tombstone of a new name that would exceed it first drops the lapsed records and then evicts the oldest-published tombstone (ties: the smaller key, so the choice does not depend on arrival or map order), also when the store is not full, so live records are never refused for want of room that tombstones hold. A tombstone that replaces a record of its own name is an update: it evicts nothing for room, counts toward the share afterwards, and if that exceeds the share the oldest other tombstone goes, never the one just stored. The count is made by a scan when a tombstone is stored, so there is no second count to keep in step at insert, replace, sweep, remove and load; a store loaded over the share (the local resolver loads through `publish`, so it is the same path) is brought within it as tombstones arrive, in load order, deterministically, and until then simply holds what it was given. Both stores use this one `RecordStore::put`: the local resolver's (default capacity, no home) and the mesh service's (home key); the mesh's `NameService::publish` still maps `Rejected` to `Capacity` (decision 47), and `Rejected` for a live record happens exactly as before. What does not change, stated plainly: an evicted tombstone no longer blocks the older record it revoked, so the name can be resurrected by a replay of that record while it lives (at most 7 days, 3.5); the share and the eviction order make that harder, not impossible. Only a `retire` entry of a succession log is permanent, and only for verifiers that hold it (10.8). Alternative: never evict an unexpired tombstone, which lets a flood of revocations (each costs a keygen) fill the store and refuse every live record; or keep tombstones in a separate bounded table, which needs a second structure to persist, sweep and share the capacity of; or a protected set of the node's own names, which decision 47 considered and left out because one publisher could then fill the store. Revised 2026-12-08 (decision 54): a tombstone beyond the share is refused and counted instead of evicting the oldest tombstone, so the sentences above about evicting it, and the test `a_tombstone_evicted_over_the_share_stops_blocking_the_record_it_revoked`, no longer hold; the rest stands.

Taken for the log in the resolve answer (2026-11-24, stage 2 of the wire revision, `00-wire.md` 12.5):

53. The client wire carries the evidence for a name and the client verifies it. `NameResolution::Resolved` carries `log` (0 to 64 entries, always present) and three outcomes were added: `Retired{name, log}`, `Compromised{name, logs}` (the two logs of decision 51) and `Revoked{record, provenance, log}`. The log travels as the JSON form of 10.1 in a JSON-shaped array, the way the record does, because spine-protocol does not depend on spine-name; the wire layer checks only shape and size, and the client (spine-agent `names.rs`, `verify_resolution`) replays the log from the name's inception key and judges the record against the state it yields, which is decision 46's rule with the log taken from the node instead of from the caller. A caller that also has a log combines it with the node's by `LogBook::plan` (the longer valid extension wins; two that conflict are a compromise). The daemon answers from the local resolver (spine-core `name_outcome.rs`): `Retired` from `NameError::Retired` (the log is the held log), `Compromised` from `NameError::Equivocated` (the proof's `logs()`), `Revoked` from the tombstone (`LocalResolver::tombstone`, a read-only accessor added to spine-name because `resolve` returns the error without the record). A node that holds a record whose head claim reaches past its log answers `Unavailable` with a reason that names the log, not `Resolved` with a short log and not `NotFound`. Evidence that does not verify is a distinct client error, not `Unavailable`. A name that only the mesh service knows to be compromised stays `Unavailable` (the proof is not exposed by spine-mesh). The gateway serves a rotated name's resource by verifying the log the same way, and maps the three outcomes to `410`, `409` and `410` with the evidence; its upload is unchanged and still refuses a record with a head claim, because the upload carries no log. The CLI `fetch --log` is optional and combined with the node's. Alternative: have the daemon send a verdict (`resolved` only when it judged the record authorised, no log), which keeps the wire small and makes the daemon the root of trust for every client (decision 46's rejected alternative); or put the log in a separate command (`get_succession_log`), which costs a round trip and lets the answer and the log disagree between the two calls; or make `log` optional, which a client cannot tell from a node that did not include it (principle 5 of `00-wire-revision.md`).

Taken for replica persistence and tombstone retention (2026-12-08):

54. Replica records and tombstones are kept across a restart, and a held tombstone is kept for its lifetime. (a) The mesh service's store is backed by an optional `ReplicaStore` that spine-mesh defines and the daemon implements over the storage backend (`BackendReplicaStore`), in the namespace `spine-mesh-replicas-v1` (key: the 32-byte routing key; value: the record as JSON), on exactly when `namespace.records_path` is set. The node's own published records stay in `spine-name-publishers-v1` and are not written twice. (b) A row is judged at load as an announcement would be (decode, key, `validate`, not expired, authorised by the log held, `RecordStore::put`), the log book first; a row that fails is dropped, counted and deleted. (c) A storage fault is counted and the record stays in memory only; a store that cannot be read fails the join, as the log book does. (d) A tombstone that would take a place beyond `capacity / TOMBSTONE_SHARE_DIVISOR` is refused (`PutOutcome::Rejected`) and counted, instead of evicting the oldest-published tombstone (revises decision 52 on that one point); the retention bound is the tombstone's own expiry, `published_at + MAX_RECORD_TTL_SECS`, which the replay argument of 3.7 shows is long enough. (e) New counters, fixed labels: replica rows loaded, dropped, store failures, tombstones refused, tombstones evicted. (f) No message changed, so there is still no acknowledged replication and `ReplicationReport::is_durable` is still false. Alternative: evict the oldest tombstone as before, which loses the protection of an honest revocation to a flood of cheap ones; a separate bounded table for tombstones, which needs a second structure to persist and sweep; persisting the learned cache, which holds copies of peers' answers and is not what the node enforces from; moving the writes to a blocking thread, which the log book does not do either and which can be done in `NameService::persist_replica` if a disk makes it matter; or acknowledged replication, which needs a message change and is 8.5.


### 10.11 Wiring: what is built and what remains

Built (code: logbook.rs, store.rs, resolver.rs, spine-mesh naming.rs, naming_mesh.rs and mesh.rs, spine-core namespace.rs, spine-cli names.rs; tests: `src/spine-name/tests/succession_wiring.rs`, the `key succession` tests of naming.rs, naming_mesh.rs and mesh.rs, `name_rotate_and_retire_round_trip_offline` in spine-cli):

- [x] Storage. Each `RecordStore` holds a `LogBook`: per inception key the best verified log, replaced only by a valid strict extension (`LogBook::plan`, `apply`); an equal log or a prefix of the held one changes nothing and costs no signature check; an invalid log is refused (`InvalidSuccessionLog`). A valid log that conflicts with the held one becomes an `Equivocation` proof that replaces the log, is never cleared and fails the name closed (10.5). Bounds and eviction: decisions 27 and 28 (`MAX_SUCCESSION_LOGS` = 1024, `MAX_EQUIVOCATION_PROOFS` = 256). `LocalResolver` persists logs and proofs beside the records, in the namespaces `spine-name-successions-v1` and `spine-name-equivocations-v1` (key: the 32-byte inception key; value: the serde JSON of 10.1), writes before it applies, and at load restores proofs, then logs, then records, dropping every row that does not verify from its key.
- [x] Durable mesh book (decision 50; code: spine-mesh logbook_store.rs, `NameService::restore_log_book`, `MeshNameResolver::with_log_store`, spine-core namespace.rs `BackendLogBookStore`; tests: the `durable log book` tests of naming.rs and naming_mesh.rs, `the_mesh_log_book_uses_its_own_namespaces`, and the restart step of `rotated_name_resolves_on_another_node_with_its_log`). A node that learned a rotation, a retirement or an equivocation from a peer still holds it after a restart with the peer gone.
- [x] Admission. The call sites are listed in 3.5. Outcomes: `NameError::SupersededKey`, `Retired`, `Equivocated`, `NeedSuccessionLog` (the log must be obtained first: `LocalResolver::publish_with_log`, `offer_log`, or the log carried by an announcement or response) and `SuccessionRefused` for a malformed, stale or conflicting claim. `LocalResolver::resolve` and `MeshNameResolver::resolve` answer a retired name with `Retired` and a compromised one with `Equivocated`, from the store or the cache, never `NotFound`. A name with no log takes the path it always took: with an empty book `authorise` is `verify`, and `status_error` returns before any lookup.
- [x] Mesh carriage (decisions 31 to 34). A publisher that holds a non-empty log sends it in `AnnouncedRecord.log` with every copy of the record, and a responder adds to `ResolveResponse.logs` the queried name's log and one per provider that has one. Both fields are absent for names without a log, so the encodings of such messages, and the envelope signatures over them, are what they were. Receivers enforce the bounds before verifying (at most 64 entries, 64-byte signatures, at most K + 1 logs per response, only names the message is about) and count: `ResolverMetrics::succession_logs_adopted`, `succession_logs_oversize`, `succession_logs_rejected`, `equivocations_found`, `records_need_log`, `records_refused_by_succession`. The envelope signature covers the log.
- [x] Signing. `NameRecord::sign_current(key, state)` signs with the current key and sets the head claim; for an empty log it is `sign`. `renewed_current` is `renewed` for a rotated name. `SuccessionLog::rotated` and `retired` build and check the next entry. Owner renewal does not sign with a superseded key, and signs a rotated name with `renewed_current` when the node key is the name's current key (decisions 37 and 44; tests: `renewal_signs_a_rotated_name_when_the_node_key_is_its_current_key`, `renewal_refuses_a_rotated_name_instead_of_signing_with_a_superseded_key` in namespace.rs).
- [x] Daemon resource store (decisions 40 to 43). `ResourceStore::put_at` judges the binding record with `LocalResolver::authorise` (installed by main.rs through `with_record_authority`), so for a rotated name the current key stores and a superseded key is refused (`SupersededKey`), a retired or compromised name stores nothing, a record with a head claim beyond the held log is refused until the log is held (`NeedSuccessionLog`), and a name with no log is judged by `verify` as before. `PublishResource` takes `succession_log` from the publication object, offers it to the local resolver before the store judges the record, and replicates the record with the log. A blob already stored is not judged again (decision 41). Tests: the record authority tests of resources.rs, `the_resolver_judges_a_record_without_storing_it` in succession_wiring.rs, and the acceptance test `rotated_name_publishes_a_resource_with_its_log` in `src/spine-core/tests/agent_web.rs`, which sends the commands raw (the agent client now carries the log: the next item).
- [x] Client resource paths (decision 46; code: spine-agent resources.rs, spine-gateway names.rs, spine-cli names.rs). `publish_resource_with_log`, `read_resource_with_log` and `fetch_resource_with_log` judge the binding record against a caller-supplied log; `authorise_without_log` refuses a record with a head claim and leaves one without a claim on `verify`; the gateway resource routes use it; `spine name upload --log` and `fetch --log`. Tests: `agent_client_judges_records_with_and_without_the_log` and the acceptance test `rotated_name_publishes_and_reads_a_resource_through_the_agent_client` in `src/spine-core/tests/agent_web.rs` (no raw calls), the unit tests of resources.rs and the gateway names.rs, and `name_upload_and_fetch_take_a_succession_log` in spine-cli. Revised 2026-11-24 (decision 53): `read_resource_with_log` and `fetch_resource_with_log` take the log from the node's verified resolve answer when the caller has none (`names.rs` `verify_resolution`, `combine_logs`), so a client needs no log of its own; the gateway download verifies it the same way. Tests: `a_client_with_no_log_resolves_a_rotated_name_and_reads_its_resource`, `a_retired_name_answers_retired_with_a_log_the_client_verifies`, `an_equivocated_name_answers_compromised_with_two_logs` and `a_revoked_name_answers_revoked_with_its_tombstone` in `agent_web.rs`; the unit tests of `names.rs` (spine-agent) and `name_outcome.rs` (spine-core); the `name_results` vectors.
- [x] CLI, offline: `spine name rotate`, `spine name retire`, `spine name verify`; `--log` on `create`, `renew`, `revoke` and `publish` (decision 38).
- [x] Proof gossip, pull only (decision 51; code: `Equivocation::logs`, `LogBook::logs_to_send`, `NameService::handle_request`; tests: `a_proof_is_two_valid_logs_and_offering_them_to_an_empty_book_gives_the_same_proof` and `logs_that_are_not_both_signed_by_the_names_own_keys_make_no_proof` in succession_wiring.rs, the `an equivocation proof travels as two logs` tests of naming.rs, and `a_proof_reaches_a_node_that_held_one_branch_and_then_a_third_node` in naming_mesh.rs). A node that holds a proof for a name answers a name request with the proof's two logs and no record, and a receiver, which already took the logs of a response without a record, derives the proof, fails the name closed, refuses records under either branch and persists it. Nothing is sent unasked.
- [x] Fetch on `NeedLog` (decision 45). A mesh node that refuses an announced record with `NeedLog` sends one ordinary name resolve request for the name to the announcer, if the envelope verifies under a key recorded for it, and the answer's log (the existing `ResolveResponse.logs`) is adopted by the usual rules. Bounds: one fetch per name per 60 s, at most 64 names tracked for at most 300 s, at most 8 fetches per peer per 60 s, on the node's own clock. Counters: `log_fetches_sent`, `log_fetches_suppressed`, `logs_fetched`. No payload changed. The refused record is not kept.

Remains, in order:

1. The daemon, partly done 2026-11-23. `PublishName` takes `succession_log` from the publication object and publishes with it locally and to the mesh; at start-up the persisted log is offered to the mesh store before its record; a mesh resolution offers the returned log to the local resolver so the record can be cached. `PublishResource` takes the log the same way and its resource store judges the binding against the local resolver's book (decisions 40 to 43). Acceptance tests publish a rotated name, and a resource of one, through a running daemon (`rotated_name_publishes_with_its_log_and_survives_a_restart`, `rotated_name_resolves_on_another_node_with_its_log`, `rotated_name_publishes_a_resource_with_its_log`). Done 2026-11-24 (decision 53): a retired name, a compromised name and a revoked one are answered as `Retired`, `Compromised` and `Revoked` with their evidence. Not done: a name compromised only in the mesh service's book is still `Unavailable` with the reason (spine-mesh exposes no accessor to the proof).
2. The resource paths outside the daemon, partly done (decision 46). The agent client and the CLI carry and judge a caller-supplied log; the gateway refuses a record with a head claim and has no log. Done 2026-11-24 (decision 53): (a) a resolving client obtains the log from the resolve answer, so a rotated name's resource is fetched without an out-of-band log, through the agent client, the CLI and the gateway's download. Not done: (b) the gateway's upload takes no `succession_log` and holds no `LogBook`, so it can neither judge nor forward a rotated name's resource; (c) a client with no log still accepts a record with no claim that a superseded key signed (10.6). The daemon itself is done. What a daemon still does not do for stored bytes: `ReadResource` serves any held blob by id with no reference to a name, so bytes brought by a record that was later superseded stay readable by id until evicted (decision 41).
3. A fetch on `NeedLog` from peers other than the announcer, and from lookups: today only an announcement triggers a fetch, to its sender alone. A lookup whose peers all answer with a record ahead of their log ends not found; a verifier whose announcer holds no log learns it only from the next announcement or response of a holder.
4. Gossip of entries, and a push of proofs. A log moves only with a record or a lookup answer, so a verifier that lacks an entry is not found out quickly (10.8). A proof is now answered (decision 51) but not pushed: the node that forms it does not tell the K closest peers, because the only unsolicited log-carrying message, `NameAnnounce`, needs a verifying record and a compromised name has none, and a node holding a fresh record of the name under one branch does not ask, so it learns of the proof only when the record lapses or its own lookup or fetch reaches a holder. Closing this needs a message that carries a proof or logs without a record, a wire revision with its own rate bound.
5. Done 2026-11-23 for the book (decision 50, see Built): the mesh service's logs and equivocation proofs survive a restart, so a restarted node still refuses a superseded key, a retired name and a compromised one. What remains is the replica records themselves, which are in memory by design: a restarted node holds none until announcements, maintenance or lookups bring them again, and a replica of a rotated name is then admitted against the persisted log, with `NeedLog` only for a claim beyond it. Rows that fail to verify, are over a bound or cannot be decoded at load are dropped, counted (`log_rows_dropped`) and deleted from the store (done 2026-11-23: `LogBookStore::remove_proof` and `remove_log`, and the daemon's store deletes the rows it cannot decode), so a restart does not count them again; a delete that fails is logged and counted in `log_store_failures` and the row stays until a later start. Both counters are rendered by `/metrics`. Not done: a row that cannot be decoded is deleted whatever the reason, so a row written by a newer format is lost on a downgrade; the local resolver's own book (`spine-name-successions-v1`) is not touched by this.
6. Owner renewal, partly done 2026-11-23: a rotated name is renewed when the node key is its current key (decision 37). Not done: renewal of a name whose current key is any other key (the daemon loads one key, `namespace.key_path`, and has no per-name key), so a name created under the node key and then rotated is still only reported; and daemon commands to rotate and to retire (the CLI commands are offline).
7. Done 2026-11-24 (decision 53, `00-wire.md` 12.5) and completed 2026-12-16 (Stage 7): `NameResolution` carries the log and the retired, compromised and revoked outcomes; `MeshNameResolver::logs_to_send` and `equivocation` now expose mesh-book equivocation proofs, `resolve_over_mesh` adopts them so compromised names answer `Compromised` rather than `Unavailable`, `PublishName` mirrors retirement/equivocation logs into the mesh book on refusal, stale cache hits revalidate over the mesh before falling back, `delete_resource` authorises the rotated current key (refusing superseded, retired, and compromised keys), the gateway's `/v1/resources` upload accepts an optional `succession_log`, outbound mesh announcements check `validate_not_postdated`, and `spine-name::attestation::LabelAttestation` (`spine/label-attestation/v1\0`) provides signed human-meaningful labels outside the name verification trust path. Remaining: `find_providers` and `crawl_names` carry no logs (addressed in Stage 10).
8. Node identity: the node key is also a DHT position (8.1). Rotating the key of a name does not change the node identity of an agent; that link is separate work.
9. No vectors cover the carriage: the JSON forms are not canonical and nothing new is signed (the entry and record layouts are those of 10.2 and 3.3).

### 10.12 Vectors

Section 6 lists the `succession_*` sections of `02-names.vectors.json`: `succession_keys`, `succession_logs` (empty log, one, two and three rotations, rotate then retire, retire at once, a log of exactly 64 entries, and two forks), `invalid_succession_logs` (every refusal of 10.3 with its reason, each field tampered after signing, and a truncated signature), `succession_equivocation` and `succession_records` (every outcome of 10.6, including a record by a superseded key with a full lifetime, a claim beyond the held log and a retired name). Python builds them from this section; the Rust test pins the layout (signed bytes and hash of each entry) and the outcome of every case.
