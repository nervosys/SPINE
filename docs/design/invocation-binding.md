# Binding every invocation to its transport: a proposal

Date: 2026-12-20. Status: the owner chose Option A as proposed on 2026-12-20. Sections 3 and 4 are implemented for the client to daemon path (`b2a39ea`, `c275cc4`); section 5 (mesh tasks) is not, and its correction says why. The answers taken to the questions of section 6 are recorded there. Every one of them is "Provisional: the owner's to overturn."

This document proposes how an invocation (`03-authority.md`, Invocation) can be tied to the channel it is sent on, so that a node in authority mode `required` runs a command only when the party that signed the invocation is an endpoint of the channel the node received it on. It describes the code at the commit this file was written on and cites it by file and symbol.

## 1. What the code does today

**The field.** An invocation carries `session`, 32 bytes, described as the "binding to the layer-1 session it is sent on" (`src/spine-authority/src/invocation.rs`). The verifier supplies the value it expects and step 9 refuses a mismatch. `03-authority.md` P16 records that the value is opaque and that "Layer 1 may define a handshake hash or channel id; the field type may change."

**The value on the client to daemon path.** `session` is the connection's `HELLO_ACK.binding` (`00-wire.md` 6.3; `spine-agent` `authority.rs` `Credentials::invocation`; `spine-core` `main.rs`, the `binding` of a job). The node draws it from the operating system's random source for every connection. `HELLO_ACK` is unsigned.

**The value on the mesh task path.** `session` is `mesh_task_session_binding(caller, recipient)` (`src/spine-protocol/src/tasks.rs`): a hash of a domain text and the two public keys. It is the same for every connection between the same two peers. The nonce ledger, not this value, is what refuses a replay.

**Where a transport value exists.** A 32-byte RFC 5705 exporter with label `EXPORTER-spine-wire-v1` is computed on TLS, on WebSocket over TLS and on QUIC accepts (`spine-core` `main.rs` `tls_server_channel_binding`, `serve_native_with_channel`; `spine-agent` `lib.rs` `tls_channel_binding`). It is held by the connection (`Connection::set_channel_binding`) and used in exactly one place: the optional `IDENTIFY` frame signs it and the server compares it (`identify.rs` `verify_with_channel`). On plain TCP and plain WebSocket the value is empty.

**What follows.** `00-wire.md` 6.6 already states it: "Invocations and receipts are therefore not channel-bound." A party between the client and the node that forwards `HELLO` and `HELLO_ACK` unchanged sees the same `binding` as the client, so an invocation the client signs is accepted on the connection that party holds to the node. That party cannot change the command (the invocation signs its hash) and cannot reuse the invocation (the nonce). It does read the command and the result, and it chooses what the client is told, except for what a signed receipt covers.

## 2. Goal and limits

**Goal.** In mode `required`, an invocation is accepted only on the channel whose secret the signer's end holds. A node that receives a correctly signed invocation through a party that terminated the channel refuses it at step 9.

**Not goals.**

- Confidentiality of the command against a party the client connected to by mistake. That is server authentication (a pinned key or a certificate), which this proposal does not change. Binding makes the node refuse; it does not stop the client from having sent the bytes.
- Signing `HELLO_ACK`. The owner's decision of 2026-12-18 stands: it stays unsigned until the external cryptographic review. Nothing below depends on it.
- A change to the invocation's encoding. The field stays 32 opaque bytes, so `03-authority.vectors.json` keeps its layout.

## 3. Options

### Option A: derive `session` from the handshake and the channel (recommended)

Define the value both ends compute as

```
session = SHA-256("spine-wire-session-v2" || 0x00 || T || u8(len(channel)) || channel)
```

where `T` is the transcript digest that already exists (`identify.rs` `Transcript::digest`: the hash of the `HELLO` and `HELLO_ACK` bodies, so it contains `binding`) and `channel` is the connection's transport value, at most 32 bytes, empty where the transport has none. The construction mirrors `identify.rs` `signed_message`, which already length-prefixes `channel` in the same way.

- The client signs this value into every invocation. The node computes it once per connection and passes it to the gate where it passes `binding` today.
- A party that terminated the channel holds a different `channel` on each side, so the value the client signed is not the value the node expects. Step 9 refuses, with the existing code `authority_step_9`.
- It works for any number of invokers on one connection and needs no `IDENTIFY`.
- The receipt keeps `transcript` as it is. Adding the session value to the receipt is a separate question (section 6).

Cost: the definition of one field changes in `00-wire.md` 6.3 and 12, and in `03-authority.md` (Session binding, P16). The wire vectors for `AUTH_REQUEST` and the checker `scripts/wire_v1.py` change. Every client must be able to compute the exporter of its own transport.

### Option B: require `IDENTIFY`, and require the invoker to be the identified key

`IDENTIFY` already signs the transcript and `channel`. If a node in `required` refused `AUTH_REQUEST` on a connection with no accepted `IDENTIFY`, and refused an invoker other than the identified key, the invocation would be bound through two links: invocation to `binding`, and `binding` to `channel` by the `IDENTIFY` signature.

- No field changes meaning. The code is half present.
- One connection serves one invoker. A client that holds delegations under several keys needs one connection per key.
- The binding of an invocation is indirect, which is harder to state and to model than one signed value.

### Option C: add a `channel` member to the invocation

A new member in the signed body. It changes the layer 3 encoding and all of its vectors, and says nothing that Option A does not say with the existing field. Not recommended.

### Recommendation

Option A. It is one definition, it binds each invocation directly, and P16 already reserves the field for this. Provisional: the owner's to overturn.

Because the project does not preserve an install base, the recommendation is to replace the definition outright and not to negotiate between the old and the new value. A peer that computes the old value is refused at step 9, which is the fail-closed outcome.

## 4. Transports with no channel value

Option A gives no protection where `channel` is empty, because both sides of a forwarding party then compute the same value. Three cases need a rule.

| Transport | `channel` today | Proposed rule in `required` |
| --- | --- | --- |
| TLS, WebSocket over TLS, QUIC | 32-byte exporter | Accept. |
| Plain TCP or plain WebSocket on a loopback address | empty | Accept. The channel does not leave the host. |
| Plain TCP or plain WebSocket on any other address | empty | Refuse `AUTH_REQUEST` unless the operator sets a configuration key that allows it (name to be chosen, default refuse). |
| TLS terminated by a proxy in front of the node | empty at the node | Same as the row above: the node cannot tell this from plain TCP. |

A failed exporter call currently yields an empty value (`00-wire.md` 6.6, "If the export call fails, the expected value is empty"). Under this proposal a TLS or QUIC connection whose export fails should be closed, not treated as unbound.

The proxy case has no fix inside this proposal. A value that survives a terminating proxy has to come from a handshake that runs end to end inside the proxied stream. The repository has one: `spine-session` exposes `Session::export_keying_material`. Running the layer 1 session on the client to daemon path and taking `channel` from it would make the binding independent of TLS. That is a larger change and waits on the external review of that handshake; it is recorded here as the direction, not proposed.

## 5. The mesh task path

The mesh already runs the `spine-session` handshake, and the handshake already takes the QUIC exporter as its prologue (`mesh_quic.rs`, `EXPORTER-spine-mesh-v2`). The proposal for mesh tasks is to replace the static value with one taken from that session:

```
session = Session::export_keying_material("spine-mesh-task-session-v2", caller || recipient, 32 bytes)
```

Both ends hold the session, so both compute it. It differs for every handshake, so an invocation is good on one mesh session only. This needs the task handler (`spine-core` `tasks.rs`, `MeshApplication::handle`) to be given the session's value; today it is given the caller's key only, so `spine-mesh` `naming_mesh.rs` would pass one more argument.

> Correction, 2026-12-20, written after reading the receive path: the last sentence above understates the change, and this section is not implemented. A mesh task call is an application message inside a signed `MeshEnvelope`. The resolver hands envelopes to a `NameTransport` (`naming_mesh.rs`), a trait that takes and yields envelopes and says nothing about the connection they travel on; its implementations include pooled TCP and QUIC connections, an in-process transport and relay-only transports. The dispatcher that calls `MeshApplication::handle` therefore has no session to read, the caller does not know at signing time which pooled connection will carry the envelope, and a relayed envelope has no end-to-end session at all. Binding a task invocation to a session needs the transport trait to carry a per-connection value with each envelope in both directions, and a rule for relayed envelopes. That is a design question of its own, not a step of this change.
>
> What a mesh task call has today: the envelope is signed by the caller and its signature is checked before the handler runs; the envelope is admitted once per signer, id and timestamp (`rpc_replay`); the invocation names the caller and this node and is refused on a second use by the nonce ledger. What it lacks is a tie to one connection.

## 6. Questions for the owner

1. Option A, B or C.
2. Replace the definition outright, or negotiate it with a `HELLO` extension.
3. The rule for plain transports off loopback in `required`: refuse by default with an operator key, as proposed, or accept.
4. Whether the receipt should carry the new session value in addition to `transcript`, so a receipt names the channel as well as the handshake. It changes the receipt's encoding and vectors.
5. Whether the mesh task change of section 5 goes in the same step or later.
6. Whether TLS 1.2 stays permitted where an exporter is taken. RFC 5705 exporters under TLS 1.2 need the extended master secret to be bound to the handshake; the simplest rule is TLS 1.3 only.

Answers taken on 2026-12-20, each the recommendation of this document: (1) Option A. (2) Replaced outright, no negotiation. (3) Refuse by default; the key is `authority.allow_unbound_transport`. (4) The receipt is unchanged. (5) The mesh task change is not taken: see the correction in section 5. (6) TLS 1.3 only on the daemon's TLS listener and the Rust SDK's TLS client.

Known limit of what was first implemented: `AgentClient::connect_ws` used a WebSocket client built on the platform's TLS library, which exposes no exporter, so an authorized request over `wss://` to a daemon with TLS on was refused at step 9. Fixed on 2026-12-20: the SDK now makes the TLS 1.3 session itself with rustls, sets its exporter as the connection's channel, and runs the WebSocket upgrade over that stream (`AgentClient::connect_ws`, and `connect_ws_tls` for a CA file or a client certificate). The mesh WebSocket transport in `spine-mesh` is unchanged and still uses the platform's TLS library.

## 7. Work if Option A is accepted

In order, each step compiling and testing on its own:

1. `spine-protocol`: a function for the session value next to `Transcript::digest`, with a unit test and a fixed vector; `Connection` exposes it.
2. `spine-core`: the job carries the session value in place of `binding` for the gate; `delete_resource` keeps `binding` (its proof is a separate message, `00-wire.md` 12.2) unless the owner wants it changed too.
3. `spine-agent`: `Credentials::invocation` callers pass the session value; `connect_ws` over TLS and a QUIC client compute the exporter, which they do not today (`00-wire.md` 6.6, "Which clients compute it").
4. The rule of section 4 in `serve_native_with_channel`, with its configuration key and tests for each row of the table.
5. `00-wire.md`, `03-authority.md`, `00-wire.vectors.json`, `scripts/wire_v1.py`, and the SDK bindings that build invocations.
6. Section 5, if taken.

What this proposal has not checked: whether `spine-go`, `spine-python` and `spine-ffi` can reach a TLS exporter through the FFI as built; `00-wire.md` records that they have no TLS entry point today, so under the rule of section 4 they would work on loopback only until one is added.
