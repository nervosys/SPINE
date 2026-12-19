# Stub and simulation marker review

Date: 2026-12-07. Based on commit `6626afc` (`completion/agent-web`). Plan item:
Stage 12, "review the stub and simulation markers that remain in stack crates
and confirm each is real, test-only, or returns an explicit unsupported error".

Scope: the root workspace crates under `src/`, `.rs` files, outside `tests/`,
`benches/`, `examples/` and `#[cfg(test)]` modules. `research/` is excluded.
Search terms, case-insensitive: `stub`, `simulat`, `placeholder`, `todo!`,
`unimplemented!`, `TODO`, `FIXME`, `mock`, `fake`, `dummy`, `not implemented`,
`for now`; then `in a real`, `real implementation`, `hard-coded`, `no-op`,
`not yet`. Hits inside test modules (`MockRemote`, `stub` listeners,
"simulated mesh") are test-only and not listed.

Classes: (a) real code, misleading comment; (b) test-only or real, nothing to
do; (c) explicit unsupported error; (d) pretends to work.

No `todo!()`, `unimplemented!()`, `TODO` or `FIXME` exists outside tests.

## Class (d): pretends to work. Not changed; owner decision

| Location | What it pretends | Who calls it | Why not changed |
| --- | --- | --- | --- |
| `spine-core/src/ct.rs` `CtPolicy::verify_scts` | Reported `valid: true` for an SCT whose log is trusted, whose timestamp is sane and whose version is 0, without verifying the signature. Changed 2026-12-07: it now fails closed | Only `check_certificate` in the same file. The module is `#[allow(dead_code)] mod ct;` in `main.rs`: the daemon never calls it (searched `src/`, `research/`, examples and benches) | Changed, no signature code written: `verify_scts` reports every SCT `valid: false`, with the structural error if one fails and otherwise "SCT signature verification is not implemented"; the structural checks moved to the private `check_sct_structure`, which keeps its test. Under `Enforced`, `check_certificate` therefore refuses any certificate with SCTs. Delete the module or implement RFC 6962 verification (reviewed) before anything calls it |
| `spine-core/src/main.rs:2192` (feature `research` only) | A distributed-search reply gives every match `"relevance": 0.95` and a canned snippet | The research cluster handler, answering `SearchRequested` | `research` build only, not in the stack build; the value is a constant, not a score |
| `spine-compiler/src/lib.rs` `eval_expr`, `HlsExpr::Property` (was at line 1349) | Evaluated `a.b` to the string `{obj.b}` | Only `expr_to_json` and `eval_expr_to_string`, which nothing called (`#![allow(dead_code)]` at the top of the crate hid it). `compile_expr` compiles a property access to the host call `get` | Removed: `eval_expr`, `eval_binop`, `values_equal`, `eval_expr_to_string`, `value_to_string`, `infer_type`, `expr_to_json` and `value_to_json`, all private, whose only callers were each other (`eval_binop` was reached only from `eval_expr`; constant folding has its own code). The crate-wide `allow(dead_code)` stays: a text search finds no other unused private function, but unused fields and variants cannot be ruled out without the compiler, and removing it unseen risks a `-D warnings` failure in CI |
| `spine-transport/src/pool.rs` `ConnectionPool::health_check` (was at line 258) | Marked every unexpired, not-idle connection healthy without probing it | No caller outside `pool.rs` (searched the root workspace, `research/`, examples and benches) | Changed: it no longer sets `healthy`; it drops expired, idle and self-reported-unhealthy connections (the backend's `is_healthy()`, no probe) and the module doc says so. `acquire` still never creates a connection, by design: the pool holds only connections handed to `add`, and the module doc says a pool that cannot create connections is not usable on its own; no caller exists, so nothing else changed. Tests added for both |

## Everything else

| Location | Marker | Class | Action |
| --- | --- | --- | --- |
| `spine-core/src/main.rs:1306` | "Allowed by default for now" | (a) | Comment reworded: the four capabilities are allowed with no further check; mode `required` refused them earlier |
| `spine-core/src/main.rs:2165`, `2212`, `2222` (feature `research`) | "In a real implementation / app", "For now" | (b) | Research cluster handler; the first two are no-op events (logged only). The third stores synced knowledge in a shared session and is bounded; nothing to do |
| `spine-core/src/ct.rs:67` | "placeholder SPKIs ... removed" | (b) | History note; the default policy loads no logs |
| `spine-core/src/ct.rs:383` | "For now, we verify structural validity" | (d) | See above |
| `spine-transport/src/pool.rs:193` `acquire` | "For now, we return an error" | (c) | Always returns `TransportError::ConnectionClosed` after the permit; it never invents a connection. Comment corrected: the pool creates none |
| `spine-transport/src/uring.rs:1`, `376`, `379`, `399`, `438`, `445` and `lib.rs:15` | "stub", "placeholder", "not implemented" | (c) | Documented as not implemented; waiting on the queue returns `ErrorKind::Unsupported` (`uring.rs:440-445`) |
| `spine-transport/src/rdma.rs:382`, `498`, `669` | "typed stub", "typed placeholder", "placeholders" | (c) | Feature `rdma` only; off Linux every entry point returns `RdmaError::HardwareUnavailable` (doc at `rdma.rs:382`) |
| `spine-protocol/src/connection.rs:785`, `841` | "the selected version is not implemented" | (c) | A `CLOSE` text for a version this node does not speak |
| `spine-gateway/src/credentials.rs:40`, `main.rs:1094` | "Per-caller authority is not implemented" | (c) | A stated limit: the gateway uses its one configured chain and says so |
| `spine-compiler/src/lib.rs:261`, `522`, `740`, `928`, `968`, `978`, `1065`, `1287`, `1290` | "Placeholder" jump targets | (b) | Real back-patching of jump targets once the destination is known; not a stub |
| `spine-compiler/src/lib.rs:1350` | "Simple property access for now" | (d), dead code | See above; comment corrected |
| `spine-compiler/src/lib.rs:2151` | "for now let's just use empty" | (b) | The inliner is given an empty function map, so a recursive call is not inlined; output is correct, only less optimised |
| `spine-wasm/src/lib.rs:2382` `bin_op` | "Simple evaluation for now" | (a) | Real, defined semantics (arithmetic, comparison; wrong operand types give null or false). Comment reworded |
| `spine-wasm/src/lib.rs:2580` `define_text_from_stack` | "for now we'll just create a text element" | (a) | A text node is an element tagged `text` with a `content` attribute, by design. Comment reworded |
| `spine-parser/src/lib.rs:336` | `.attr("placeholder")` | (b) | The HTML attribute name, not a marker |
| `spine-grpc/build.rs:1`, `src/lib.rs:53` | "stubs" | (b) | tonic-generated client and server code |
| `spine-grpc/src/model.rs:4` | "plugs in a real model" | (b) | A trait seam with real implementations; no canned answer |
| `spine-cache/src/lib.rs:351` `NoopRemoteCache` | "No-op remote cache (disables L3)" | (b) | An explicit, named choice that disables the remote tier; not a fallback |
| `spine-cli/src/commands/connect.rs:164`, `207` | "Command not yet supported in TLS / WebSocket mode" | (c) | Prints an explicit refusal |
| `spine-core` `knowledge.rs`, `resources.rs`, `main.rs:245`; `spine-storage` `delete` | "No-op" | (b) | Idempotent deletes, documented |
| `spine-mesh`, `spine-session`, `spine-protocol/body.rs` ("not yet known/answered/valid") | "not yet" | (b) | Ordinary state descriptions |

## Changes made with this review

Comment and doc-comment edits only, in `spine-core` (`main.rs`, `ct.rs`),
`spine-transport` (`pool.rs`), `spine-compiler` and `spine-wasm`. No code
changed, so no test is added. A class (d) path was turned into an unsupported
error only if the change was small and no test relied on the old behaviour;
none met both when this was first written: `verify_scts` had a test that
asserted `valid: true` (since changed to fail closed, 2026-12-07), and the
others are dead or research-only code whose removal is a larger change.

Nothing here was built or run by its author; CI is the first build.
