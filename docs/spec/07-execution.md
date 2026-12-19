# SPINE Layer 7: Execution

Status: **normative (Stage 10, provisional — the owner's to overturn)**.

## 1. Scope

Layer 7 defines confined, metered, deterministic execution of untrusted
`SpineBinary` programs inside the WebAssembly sandbox (`spine-wasm`) exposed as
both a native tool (`"spine.wasm/execute"`) and a mesh task target.

## 2. Capability-Confined & Deterministic WASM Execution (P86, provisional)

- `WasmRuntime::execute_confined(&self, binary, allowed_capabilities, deterministic)`
  (`src/spine-wasm/src/lib.rs`) enforces:
  1. **Pre-compile capability confinement**: every capability declared in
     `binary.capabilities` must appear in `allowed_capabilities`; otherwise
     execution is refused with `capability_denied` before WAT compilation.
  2. **Resource metering**: guest memory, host value sizes/depths, element/event
     counts, Wasmtime fuel budget, and epoch-interruption wall-clock deadlines
     all apply unconditionally.
  3. **Post-execution action confinement**: every emitted `WasmAction`
     (`Navigate` -> `"network"`, `Search` -> `"search"`,
     `StoreKnowledge`/`QueryKnowledge` -> `"storage"`, `Reason` -> `"reason"`)
     must be granted in `allowed_capabilities`.
  4. **Deterministic output mode**: when `deterministic == true`,
     `WasmExecutionResult::deterministic_copy` zeroes non-deterministic
     wall-clock timings (`compile_time_us = 0`, `execution_time_us = 0`) while
     retaining exact elements, events, actions, return value, memory size, and
     instruction counts.

## 3. Native Tool & Task Integration (P87, provisional)

- `spine-core::tools` exposes `"spine.wasm/execute"` in `tools::capabilities()`
  (`effect: read`, `idempotent: true`, `estimated_cost: 5`) accepting
  `{ binary, allowed_capabilities?, deterministic? }`.
- `allowed_capabilities` defaults to `[]` (zero host capabilities) and
  `deterministic` defaults to `true`.
- `BrowserCommand::ToolCall` executes `"spine.wasm/execute"` on the daemon's
  shared `Arc<WasmRuntime>` via `tools::invoke_with_wasm`, honouring dry-run
  previews (`dry_run: true`) and bounded idempotency replay.

## 4. Deterministic Trace Replay Verification (P88, provisional)

- `ReplayVerifier::verify_deterministic_execution(&self, replay)`
  (`src/spine-protocol/src/replay.rs`) compares two recorded `TraceLog`s entry
  by entry across directions and canonical CBOR encodings (`spine_cbor::to_vec`),
  ignoring wall-clock timestamps and durations, and fails with the exact entry
  index on any divergence.
