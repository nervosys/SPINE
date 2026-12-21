# Seed node runbook

A seed is an ordinary `spine-core` node whose address other nodes list as a first contact for the `spine://` namespace. A Kademlia-style node cannot find its first neighbour by routing, so that first contact has to come from configuration (`NamespaceConfig` in `src/spine-core/src/config.rs`). This runbook states what the code does for a node used that way. It adds no behaviour of its own. Start-up, shutdown, backup and upgrade are in [native operations](NATIVE_OPERATIONS.md); this file links to them rather than repeating them.

Nothing here was run by its author. Statements come from the source named beside them, from `docs/spec/`, and from `HANDOFF.md`.

## Configure a seed node

A seed needs the namespace on, a stable mesh key, a durable record file and an advertised address:

```toml
[server]
host = "203.0.113.4"          # the mesh listener binds this host too, see "What to expose"
port = 8080
metrics_port = 9090

[namespace]
enabled = true
port = 9440                    # mesh listener
key_path = "spine-node.key"    # the default
records_path = "spine-names.sqlite"   # the default
advertise = ["203.0.113.4:9440"]
seeds = []                     # empty for the first seed
```

- `namespace.advertise` is what the node offers to peers as its contact address. Empty means the address the listener actually bound (`join_with_application` in `src/spine-core/src/namespace.rs`), which is wrong for a wildcard bind or a node behind NAT. Set it on a seed.
- `SPINE_SEEDS` and `SPINE_ADVERTISE` (comma- or whitespace-separated) override `namespace.seeds` and `namespace.advertise`. A non-empty `SPINE_SEEDS` also sets `namespace.enabled = true`.
- A node with `namespace.enabled = false` (the default) does not join at all.

## Configure nodes that use seeds

- `namespace.seeds`: up to 128 addresses, as `host:port` or as a `spine://host:<host>:<port>/` name. Each is dialed once, at start; the node starts even if none answers.
- `namespace.dns_seeds`: up to 16 `host:port` names, resolved at start with 4 in flight, 5 seconds each, at most 16 addresses per name, and only until the combined list reaches 128 (`bootstrap_addresses`). DNS supplies addresses and never identities; a DNS-found seed has no pinned key.
- `namespace.seed_keys`: a table from a seed's address, spelled as in `seeds`, to its Ed25519 public key (64 hex characters). A seed with an entry must prove exactly that key on every dial. A key that is not 64 hex characters, not in canonical form, or whose address is not in `seeds` is a start-up error (`seed_pins`).
- A seed without an entry is trusted on first contact: its key is recorded and then required for the rest of the process. The record is in memory, so after a restart the first contact is trusted again. Pin every seed you can.

To read a seed's public key: `spine authority pubkey --signing-key spine-node.key` on the seed, or `spine name --addr HOST:PORT status`. Hand it to clients over a channel you trust, not over the mesh.

## What to expose and what not to

| Listener | Default port | Seed role | Protection |
| --- | --- | --- | --- |
| Mesh (`namespace.port`) | 9440 | Must be reachable by peers | The `spine-session` hybrid signed handshake (`spine-mesh-noise-v2\0`: X25519 + ML-KEM-768 + Ed25519, AES-256-GCM with `2^20`-frame HKDF rekeying); symbolically verified in Tamarin Prover 1.12.0 (`8/8` lemmas), awaiting independent external cryptographic review (`HANDSHAKE-REVIEW.md`) |
| Native TCP (`server.port`) | 8080 | Not needed by peers | TLS if enabled; otherwise none. With `[authority] mode = "off"` any client that reaches it has operator-level access to all 21 commands |
| Native WebSocket | 8081 (`port + ws_port_offset`) | Not needed | As above |
| Native QUIC | 8082 | Only in a `--features quic` build | Presents configured server-auth TLS cert chain (`tls.enabled && !tls.mutual_tls`); refuses `mutual_tls` |
| Metrics, `/health`, `/ready`, `/dashboard` | 9090 (`metrics_port`) | Internal monitoring only | None: no authentication of its own, and not mediated by authority mode `required` |
| Cluster listener | `port + cluster.port_offset` | Only in a `research` build | None; do not run a `research` build as a seed |

There is no setting for a separate mesh bind address: the mesh listener binds `server.host` on `namespace.port`, the same host as the native listener. A seed reachable from the Internet therefore has the native port on that address too, and it has to be closed at the network edge. The metrics listener binds `server.metrics_host`, which is loopback unless set, so a default seed does not expose it; if you set `metrics_host` to a non-loopback address (which needs `allow_unauthenticated_remote = true`), close that port at the edge as well. The repository has no firewall configuration.

## TLS and bind rules

A `server.host` that is not loopback is refused at start unless `tls.mutual_tls` is on (with `tls.enabled` and a CA file) or `server.allow_unauthenticated_remote = true` (`SpineConfig::validate`). Mutual TLS protects the native port only: clients then need certificates. `allow_unauthenticated_remote` states that the network is trusted, which is not true of the Internet, so use it only with the native port, and the metrics port if `metrics_host` is not loopback, closed externally. A `research` build refuses a non-loopback host unless `allow_unauthenticated_remote = true`, because mutual TLS does not cover its cluster listener. `[tls]` does not apply to the mesh listener, which has its own handshake. In mode `required` the mesh name protocol is still not mediated.

## Identity key handling

- The key is the file at `namespace.key_path` (default `spine-node.key`): 64 hex characters, created on first start (mode 0600 on Unix; on Windows set an ACL on the directory) and never overwritten. A readable-by-others key draws a warning.
- The key is the node's position in the keyspace. Losing or replacing it moves the node to a different position and orphans records published under the old identity (`NamespaceConfig::key_path`). Every client that pinned the old key refuses the new one.
- Back the key up as a secret, apart from the data directory backups that other people can read. Do not put it in logs or tickets.
- Changing a seed's key means changing every pinning client's `seed_keys` entry first, over a channel you trust.

## Start, stop, upgrade, back up, restore

Follow [native operations](NATIVE_OPERATIONS.md): [monitor and stop](NATIVE_OPERATIONS.md#monitor-and-stop) (Ctrl+C refuses new sessions, persists sessions and drains for up to `shutdown_timeout_secs`; `/health` and `/ready` report 503 while draining), [back up and recover](NATIVE_OPERATIONS.md#back-up-and-recover) (stop the node, copy the whole state directory, or export an AES-256-GCM authenticated backup via `spine_core::backup::export_encrypted_backup`; replicated records and tombstones persist in `spine-mesh-replicas-v1` when `records_path` is set, while learned contacts and resolution caches are rebuilt after restart) and its upgrade paragraph (back up first; upgrade all nodes and clients together; mixed old and new versions are not supported). Restore into an empty directory with the same configuration and key, then confirm the public key with `spine name status`.

## What to monitor

`/ready` and `/health` are on `metrics_port` ([reference](NATIVE_OPERATIONS.md#metrics-and-readiness-reference)).

- `/ready` returns 503 for `draining`, `session_capacity`, `connection_capacity`, `persistence_failing` and `storage_unavailable`. It stays 200 with a `warnings` entry for `namespace_no_peers` (no seeds configured, no peers), `namespace_seeds_unreachable` (seeds were dialed and none answered), and when optional HTTP probe environment variables (`SPINE_MODEL_PROBE_URL` / `SPINE_BRIDGE_PROBE_URL`) are configured and failing, `model_backend_degraded` / `bridge_degraded`. A first seed with `seeds = []` and no peers reports `namespace_no_peers` by design; on a node that has seeds configured, `namespace_seeds_unreachable` is the one to look at.
- Gauges: `spine_namespace_enabled`, `spine_namespace_peers` (alert where it is 0 and peers are expected), `spine_namespace_records_held`, `spine_namespace_pending_lookups`, `spine_mesh_pending_calls`, `spine_resource_store_bytes`, `spine_resource_store_blobs`, `spine_resource_store_publishers`, `spine_resource_store_top_publisher_bytes`, `spine_resource_store_limit_bytes`, `spine_resource_store_available`, `spine_persistence_failing`, `spine_draining`.
- Counters: `spine_namespace_seeds_total{outcome="reached|failed"}` (seeds dialed at join), `spine_namespace_announcements_accepted_total`, `_rejected_total`, `_declined_total`, `spine_namespace_requests_answered_total`, `spine_namespace_lookups_started_total`, `_resolved_total`, `_timed_out_total`, `spine_namespace_replicas_sent_total`, `_failed_total`, `spine_namespace_records_expired_total`, `spine_namespace_envelopes_unauthenticated_total`, `spine_namespace_agent_id_mismatches_total`, `spine_namespace_equivocations_total`, `spine_namespace_records_refused_total{reason="need_log|succession"}`, `spine_namespace_owner_renewals_total{outcome=...}` (only records signed by this node's own key are renewed, and only with `renew_owned_records = true`).
- Counters reset on restart; names and labels are fixed, with no peer, key or address labels.

## Capacity bounds in code

| Bound | Value | Source |
| --- | --- | --- |
| Records held by the name store | 10,000, evicting by distance from the node's keyspace position; tombstones at most half | `spine_name::DEFAULT_CAPACITY`, `TOMBSTONE_SHARE_DIVISOR` |
| Keyspace peers remembered | 1,024 | `spine_mesh::naming::MAX_PEERS` |
| Transport contact and identity registries | 1,024 each | `spine_mesh::mesh_tcp::MAX_KNOWN_PEERS` |
| Mesh TCP connections | `namespace.connection_limit`, default 64 each for inbound and outbound, 1 to 1,024 | `config.rs` |
| Inbound mesh queue | 64 envelopes | `mesh_tcp::INBOUND_QUEUE` |
| Mesh frame | 4 MiB and 262,144 JSON items | `mesh_tcp::MAX_FRAME_BYTES`, `MAX_ENVELOPE_ITEMS` |
| Record lifetime | at most 7 days; `published_at` at most 300 s ahead | `spine_name::record` |
| Record contents | at most 16 endpoints, 64 links, 64 capability terms, 64 metadata entries, 1,024 bytes per string | `spine_name::record` |
| Resource store | 256 MiB accounted (bytes plus 1,024 per blob); a holder of 64 MiB or more can evict only its own blobs; 8 MiB per resource | `core::resources`, `spine_protocol::resource` |
| Re-offer pass | `maintain_batch` records (64) every `maintain_secs` (3,600) | `config.rs` |
| Native connections | `server.max_connections` 256, `max_connections_per_ip` 50, `max_sessions` 1,000 | `config.rs` |

Publisher keys cost nothing to create, so the quotas bound a key, not a party (`HANDOFF.md`).

## Failure modes

- No seed answers at start: the node starts, logs `no seed answered; serving local names only, not routing`, and reports the `namespace_seeds_unreachable` warning. It is not marked unready.
- Peers disappear later: a readiness warning at most (`namespace_no_peers` or the metric `spine_namespace_peers` at 0). The node keeps serving the records it holds.
- A seed proves a different key than pinned: the dial fails with `NameMeshError::PinMismatch` and is logged. A seed with no pin that changes key is refused for the rest of the process after first contact.
- The record or session snapshot cannot be written: `/ready` returns 503 with `persistence_failing`; it clears on the next success.
- The resource store cannot be read: 503 with `storage_unavailable`.
- Restart: learned contacts, caches and replica records held for others are lost and rebuilt; records this node published are in SQLite (`records_path`). An evicted tombstone allows resurrection, and a node that is behind holds a shorter succession log than exists (`HANDOFF.md`, layer 2).
- Wrong clock: record freshness and grant windows are judged on the node's clock; a node whose clock is wrong refuses or admits the wrong records.

## Availability requirements

What the repository can promise: the bounds and behaviours above, as written in the source. What it cannot:

- No production uptime SLA or cross-Internet latency figure is promised. A local sustained-load and abrupt crash/restart harness (`src/spine-core/tests/operability.rs`) verifies 120 concurrent native operations across 4 clients, `/ready` and `/metrics` invariants, and SQLite durability across SIGKILL/restart.
- Replica durability is not promised. `ReplicationReport::is_durable()` always returns `false`: the mesh has no storage acknowledgement, so a directed send is not a stored copy. Periodic maintenance re-offers records; it cannot promise remote disk durability. A record survives only while its owner re-publishes it before its expiry (at most 7 days) or some node still holds it.
- Redundancy is operator work: more than one seed, on separate hosts and networks, listed by clients, each with its own key. The repository gives no deployment tooling for that.
- The mesh handshake (`spine-mesh-noise-v2\0`, hybrid X25519 + ML-KEM-768, not the Noise XX pattern) has had no independent cryptographic review (`HANDSHAKE-REVIEW.md`), `HELLO_ACK` is unsigned, and first contact with an unpinned seed is trust on first use.
- Operating a public seed service (addresses, DNS, capacity, abuse handling, on-call) is outside the repository's completion criteria (`COMPLETION_PLAN.md`, Stage 11).
