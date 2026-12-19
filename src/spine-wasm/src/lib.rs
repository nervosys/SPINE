// Allow dead code for WASM runtime API surface
#![allow(dead_code)]

// =============================================================================
// SPINE WASM - WebAssembly Runtime for HLB Execution
// =============================================================================
//
// This module compiles SPINE Binary (HLB) instructions to WebAssembly
// for near-native execution speed. It provides:
//
// 1. HLB → WAT (WebAssembly Text) transpilation
// 2. WAT → WASM compilation via wasmtime
// 3. Sandboxed execution with memory isolation
// 4. Host function bindings for DOM operations
//
// =============================================================================

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use spine_protocol::{Instruction, SpineBinary};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use wasmtime::*;

// =============================================================================
// WASM RUNTIME TYPES
// =============================================================================

/// Result of WASM execution
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmExecutionResult {
    /// Elements created during execution
    pub elements: Vec<WasmElement>,
    /// Events emitted
    pub events: Vec<WasmEvent>,
    /// Latent vectors streamed. The daemon's `execute_binary` reply carries
    /// their count (`latent_streams_count`) and not the vectors, so a result
    /// read from that reply has none.
    #[serde(default)]
    pub latent_streams: Vec<Vec<f32>>,
    /// Agentic actions requested
    pub actions: Vec<WasmAction>,
    /// Execution statistics
    pub stats: WasmStats,
    /// The program's result: the value of a top-level `return EXPR`, or null
    /// when the program ends without one or with a bare `return`. It is taken
    /// when the top level returns, before `render` runs, so `render` cannot
    /// change it.
    #[serde(default)]
    pub value: serde_json::Value,
}

impl WasmExecutionResult {
    /// Return a copy with non-deterministic wall-clock timings (`compile_time_us`
    /// and `execution_time_us`) zeroed so identical inputs produce bit-identical
    /// canonical encodings for deterministic replay verification (`docs/spec/07-execution.md`).
    pub fn deterministic_copy(&self) -> Self {
        let mut copy = self.clone();
        copy.stats.compile_time_us = 0;
        copy.stats.execution_time_us = 0;
        copy
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum WasmAction {
    Navigate(String),
    Search(String),
    StoreKnowledge {
        key: String,
        value: serde_json::Value,
        tags: Vec<String>,
    },
    QueryKnowledge {
        query: String,
        tags: Vec<String>,
        limit: usize,
    },
    Reason(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmElement {
    pub id: u32,
    pub tag: String,
    pub attributes: HashMap<String, String>,
    pub parent_id: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmEvent {
    pub name: String,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WasmStats {
    pub compile_time_us: u64,
    pub execution_time_us: u64,
    pub wasm_size_bytes: usize,
    /// Size of the guest's linear memory at the end of the run, read from
    /// the instance (one 64 KiB page for generated programs). It does not
    /// include host-side values; those are bounded by `MAX_LIVE_BYTES`.
    pub memory_used_bytes: usize,
    /// Number of bytecode instructions the guest ran, counted per basic
    /// block (a block adds its length when it is entered, and every jump,
    /// call and return ends a block, so a run that leaves through a top-level
    /// `return` counts it). A straight-line program runs each instruction once
    /// and reports its length; a loop reports more than the length and a
    /// skipped branch fewer. It counts the program's own instructions only,
    /// not the launcher's calls to an event handler or `render`, and it
    /// saturates at `i32::MAX`. Host calls and wasm instructions are not
    /// counted. A failed run returns an error, not stats.
    pub instructions_executed: usize,
}

// =============================================================================
// HOST STATE - Shared between WASM and host
// =============================================================================

/// Maximum number of instructions in one program. Checked before any
/// WAT is built, so an oversized program is refused before the compiler
/// spends time or memory on it. It is the same limit `spine-protocol` applies
/// while it decodes a command, so a program that arrives over the wire is
/// refused before it is built in memory; this check covers a program built in
/// process.
pub const MAX_INSTRUCTIONS: usize = spine_protocol::MAX_PROGRAM_INSTRUCTIONS;

/// Maximum depth of the host value stack.
pub const MAX_STACK_DEPTH: usize = 1024;

/// Maximum depth of the call stack of `CallTarget`: a call that would be the
/// 257th nested one stops the run with a `MAX_CALL_DEPTH` error. Provisional.
pub const MAX_CALL_DEPTH: usize = 256;

/// Maximum number of basic blocks of a program with control flow. Each block
/// is one more nested `block` in the generated function, and how deep a nest
/// `wat` and wasmtime accept has not been measured, so the limit is a guess
/// that is kept low on purpose. Provisional: raise it once it is measured.
pub const MAX_BASIC_BLOCKS: usize = 4_096;

/// Maximum size, in estimated bytes, of one host value (a string's
/// length, or the recursive sum for an array or object). Also bounds a
/// string produced by `Concat` or `Add`.
pub const MAX_VALUE_BYTES: usize = 64 * 1024;

/// Maximum nesting depth of one host value (arrays and objects built by
/// `list`/`object`, or parsed from a payload).
pub const MAX_VALUE_DEPTH: usize = 64;

/// Maximum total estimated bytes of live host values: the value stack,
/// the variables, and every element, event, action and latent vector
/// produced so far.
pub const MAX_LIVE_BYTES: usize = 1024 * 1024;

/// Maximum number of elements one execution may create.
pub const MAX_ELEMENTS: usize = 4096;

/// First run-time element id the host hands out when the id a program asked
/// for is already taken (see [`HostState::issue_element_id`]). It is far above
/// the compile-time ids of any program the compiler can emit and above the
/// `len + 1000` ids of top-level text, but that is only to keep the ids easy to
/// tell apart: uniqueness does not rest on the range, it rests on the
/// `used_ids` check.
const FRESH_ELEMENT_ID_BASE: u32 = 1 << 30;

/// Maximum number of events one execution may emit.
pub const MAX_EVENTS: usize = 4096;

/// Maximum number of actions (navigate, search, store, query, reason)
/// one execution may request.
pub const MAX_ACTIONS: usize = 64;

/// Maximum `num_args` of a `Call` instruction.
pub const MAX_CALL_ARGS: usize = 32;

/// Maximum number of latent vectors one execution may stream.
pub const MAX_LATENT_STREAMS: usize = 256;

/// Maximum dimensions of one streamed latent vector.
pub const MAX_LATENT_DIMS: usize = 16_384;

/// Maximum bytes of string data a program may carry. The guest's linear
/// memory is one 64 KiB page, so data past this cannot be instantiated
/// anyway; refusing it up front avoids building and parsing the WAT.
pub const MAX_STRING_DATA_BYTES: usize = 64 * 1024;

/// What the HLS compiler puts before the name of an event handler in
/// `exported_functions`: `on:NAME` is the entry of a trampoline that takes the
/// event payload as its one argument, whatever the handler's own parameter
/// count. `WasmRuntime::execute_event` calls only such entries.
pub const EVENT_ENTRY_PREFIX: &str = "on:";

/// Longest event handler name `execute_event` looks up, in bytes. A handler
/// is the name of an HLS function, so this is far above any real one; it
/// keeps an absurd name from being searched for or echoed back.
pub const MAX_EVENT_HANDLER_NAME_BYTES: usize = 256;

/// Whether `name` has the shape of an HLS identifier (letters, digits and
/// `_`, as the compiler's lexer takes them) and is at most
/// [`MAX_EVENT_HANDLER_NAME_BYTES`] long. A name with a separator, a space, a
/// control character or the `on:` prefix of the export itself has no such
/// shape, so it can never be spliced into the export name to reach another.
fn is_handler_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_EVENT_HANDLER_NAME_BYTES
        && name.chars().all(|c| c.is_alphanumeric() || c == '_')
}

/// `name` as it is shown in a refusal: escaped, and cut to 64 characters.
fn shown_handler_name(name: &str) -> String {
    let mut shown: String = name.chars().take(64).flat_map(char::escape_debug).collect();
    if name.chars().nth(64).is_some() {
        shown.push_str("...");
    }
    shown
}

/// Whether `entry` is a trampoline as the HLS compiler writes it for the
/// handler function at `target`: `[Pop,] CallTarget(target), Pop, Return`
/// (the `Pop` first only for a handler without a parameter). Anything else
/// exported under `on:NAME` is not an event entry.
fn is_event_trampoline(instructions: &[Instruction], entry: usize, target: usize) -> bool {
    let call = if matches!(instructions.get(entry), Some(Instruction::Pop)) {
        entry + 1
    } else {
        entry
    };
    matches!(instructions.get(call), Some(Instruction::CallTarget(t)) if *t == target)
        && target < instructions.len()
        && matches!(instructions.get(call + 1), Some(Instruction::Pop))
        && matches!(instructions.get(call + 2), Some(Instruction::Return))
}

/// Fuel charged for every host call, on top of the guest instructions
/// wasmtime already meters. Host calls also pay one unit per byte they
/// read or scan.
pub const HOST_CALL_FUEL: u64 = 64;

/// Wall-clock time one `execute()` may spend running the guest, measured
/// from the moment the guest starts. It is checked at every host call, and
/// by epoch interruption at every function entry and loop header.
///
/// Fuel bounds the work, not the time: it counts instructions and bytes, so
/// a run that is within its fuel can still be slow on a loaded machine, and
/// the daemon runs programs on blocking threads that cannot be cancelled. A
/// run past this deadline is stopped at its next check with an error that
/// names the deadline. The epoch check has the granularity of
/// [`EPOCH_TICK`].
///
/// Not covered: building the WAT, parsing it and compiling the module happen
/// before the guest starts, and are bounded by [`MAX_INSTRUCTIONS`] and
/// [`MAX_STRING_DATA_BYTES`], not by this deadline. A single host call is not
/// interrupted either; each is bounded by the byte and value budgets above.
/// Use [`WasmRuntime::with_deadline`] for another value.
pub const DEFAULT_EXECUTION_DEADLINE: Duration = Duration::from_secs(2);

/// Period of the epoch ticker: the runtime advances the engine's epoch this
/// often, and a run's epoch deadline is counted in these ticks, so the epoch
/// check can fire up to one tick late (and, because the tick in progress when
/// the guest starts counts, one tick early; the deadline is rounded up and
/// one tick is added to cover that).
pub const EPOCH_TICK: Duration = Duration::from_millis(100);

/// Rough per-node overhead used when estimating the size of a value.
const VALUE_OVERHEAD: usize = 16;

/// Rough per-record overhead for elements, events and actions.
const RECORD_OVERHEAD: usize = 32;

/// Estimated size of a JSON value in bytes, or `None` when it nests
/// deeper than [`MAX_VALUE_DEPTH`].
fn value_size(v: &serde_json::Value, depth: usize) -> Option<usize> {
    if depth > MAX_VALUE_DEPTH {
        return None;
    }
    match v {
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            Some(VALUE_OVERHEAD)
        }
        serde_json::Value::String(s) => Some(VALUE_OVERHEAD + s.len()),
        serde_json::Value::Array(a) => {
            let mut total = VALUE_OVERHEAD;
            for item in a {
                total = total.saturating_add(value_size(item, depth + 1)?);
            }
            Some(total)
        }
        serde_json::Value::Object(m) => {
            let mut total = VALUE_OVERHEAD;
            for (k, item) in m {
                total = total.saturating_add(k.len().saturating_add(value_size(item, depth + 1)?));
            }
            Some(total)
        }
    }
}

/// Whether a value counts as true when a program branches on it
/// (`JumpIf`, `JumpIfNot`). The one definition: false are JSON `false`,
/// `null`, the number `0` and the empty string; every other value is true,
/// including an empty array or object. An empty stack is false too (see
/// `HostState::pop_truthy`).
pub fn is_truthy(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Null => false,
        serde_json::Value::Bool(b) => *b,
        serde_json::Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        serde_json::Value::String(s) => !s.is_empty(),
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => true,
    }
}

/// How two JSON numbers compare, or `None` when either is not a number.
fn number_order(left: &serde_json::Value, right: &serde_json::Value) -> Option<std::cmp::Ordering> {
    match (left, right) {
        (serde_json::Value::Number(l), serde_json::Value::Number(r)) => {
            l.as_f64()?.partial_cmp(&r.as_f64()?)
        }
        _ => None,
    }
}

/// Bytes in one wasm linear-memory page.
const WASM_PAGE_BYTES: usize = 65_536;

/// Resource limits wasmtime enforces on the guest itself: linear memory
/// is capped at `DEFAULT_MAX_MEMORY_PAGES` pages, with one instance, one
/// memory and one table at most. A failed `memory.grow` returns -1 in the
/// guest.
fn guest_limits() -> StoreLimits {
    StoreLimitsBuilder::new()
        .memory_size(DEFAULT_MAX_MEMORY_PAGES * WASM_PAGE_BYTES)
        .instances(1)
        .memories(1)
        .tables(1)
        .build()
}

/// A `fmt::Write` sink that only counts, and fails once the count passes
/// [`MAX_VALUE_BYTES`], so the length of a rendering is known before the
/// string is built.
struct CountingWriter(usize);

impl std::fmt::Write for CountingWriter {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        self.0 = self.0.saturating_add(s.len());
        if self.0 > MAX_VALUE_BYTES {
            Err(std::fmt::Error)
        } else {
            Ok(())
        }
    }
}

/// Length of `value_text(left)` followed by `value_text(right)`, or `None`
/// when it exceeds [`MAX_VALUE_BYTES`]. Each side is a value of at most that
/// size, so the texts are built before the joined string is.
fn concat_len(left: &serde_json::Value, right: &serde_json::Value) -> Option<usize> {
    let mut w = CountingWriter(0);
    std::fmt::write(
        &mut w,
        format_args!("{}{}", value_text(left), value_text(right)),
    )
    .ok()?;
    Some(w.0)
}

#[derive(Default)]
struct HostState {
    elements: Vec<WasmElement>,
    events: Vec<WasmEvent>,
    latent_streams: Vec<Vec<f32>>,
    actions: Vec<WasmAction>,
    instruction_count: usize,
    current_latent: Vec<f32>,

    // New stack-based state
    value_stack: Vec<serde_json::Value>,
    variables: HashMap<String, serde_json::Value>,
    element_stack: Vec<u32>,
    /// Element ids, per run. A `text` or `element` in a function body or a
    /// loop is compiled once, with one compile-time id, and defined once per
    /// run of that code. The rule: the first definition made with a
    /// compile-time id keeps that id as its run-time id (a program that
    /// defines each element once gets exactly the ids it names); a later
    /// definition with the same id gets a fresh, unused run-time id, and from
    /// then on every id-taking host call (`AddChild`, `SetAttribute*`) given
    /// the compile-time id acts on the most recent definition made with it.
    /// This maps a compile-time id to the run-time id of that definition.
    element_ids: HashMap<u32, u32>,
    /// Every element id in use in this run. A run-time id is never issued
    /// twice: a requested id that is in here (a repeat, or a compile-time id
    /// that an earlier fresh id or top-level text id already took) is
    /// replaced by a fresh one, so ids stay unique whatever the program names.
    /// At most [`MAX_ELEMENTS`] entries.
    used_ids: HashSet<u32>,
    /// Fresh ids probed so far, counted from [`FRESH_ELEMENT_ID_BASE`].
    fresh_issued: u32,
    /// Block numbers `Return` goes back to, innermost last; at most
    /// [`MAX_CALL_DEPTH`] long.
    return_stack: Vec<i32>,
    /// The local variables of each active function call, innermost last: one
    /// frame is pushed by every `CallTarget` (with the return address) and
    /// popped by the `Return` that goes back, so it is never deeper than
    /// [`MAX_CALL_DEPTH`]. `variables` holds the globals only.
    local_frames: Vec<HashMap<String, serde_json::Value>>,

    /// Estimated bytes of live host values, checked against
    /// [`MAX_LIVE_BYTES`].
    live_bytes: usize,
    /// The first host budget that was exceeded, if any. Host functions
    /// return an error (a wasmtime trap) when a budget is exceeded; this
    /// keeps the message so `execute` can report the budget by name
    /// instead of the generic trap text.
    violation: Option<String>,

    /// The program's result, set when the top level returns (null until then).
    result: serde_json::Value,

    /// The payload of the event `execute_event` runs a handler for, pushed on
    /// the value stack (and charged like any value) by `push_event_payload`
    /// when the launcher calls the handler. `None` for a plain `execute`.
    event_payload: Option<serde_json::Value>,
}

impl HostState {
    /// Record a budget violation and return it as an error.
    fn violate(&mut self, budget: &str, detail: String) -> anyhow::Error {
        let msg = format!("host budget exceeded: {budget} ({detail})");
        if self.violation.is_none() {
            self.violation = Some(msg.clone());
        }
        anyhow::anyhow!(msg)
    }

    /// Count `n` more live bytes, refusing past [`MAX_LIVE_BYTES`].
    fn charge(&mut self, n: usize) -> Result<()> {
        let total = self.live_bytes.saturating_add(n);
        if total > MAX_LIVE_BYTES {
            return Err(self.violate(
                "MAX_LIVE_BYTES",
                format!("{total} bytes of live values, limit {MAX_LIVE_BYTES}"),
            ));
        }
        self.live_bytes = total;
        Ok(())
    }

    /// Stop counting `n` live bytes.
    fn release(&mut self, n: usize) {
        self.live_bytes = self.live_bytes.saturating_sub(n);
    }

    /// Estimated size of `v`, refusing a value over [`MAX_VALUE_BYTES`]
    /// or nested past [`MAX_VALUE_DEPTH`].
    fn sized(&mut self, v: &serde_json::Value) -> Result<usize> {
        match value_size(v, 0) {
            Some(n) if n <= MAX_VALUE_BYTES => Ok(n),
            Some(n) => Err(self.violate(
                "MAX_VALUE_BYTES",
                format!("value of {n} bytes, limit {MAX_VALUE_BYTES}"),
            )),
            None => Err(self.violate(
                "MAX_VALUE_DEPTH",
                format!("value nested deeper than {MAX_VALUE_DEPTH}"),
            )),
        }
    }

    /// Refuse a string longer than [`MAX_VALUE_BYTES`].
    fn check_str(&mut self, s: &str) -> Result<()> {
        if s.len() > MAX_VALUE_BYTES {
            return Err(self.violate(
                "MAX_VALUE_BYTES",
                format!("string of {} bytes, limit {MAX_VALUE_BYTES}", s.len()),
            ));
        }
        Ok(())
    }

    /// Push a value, enforcing depth, per-value and total budgets.
    fn push_val(&mut self, v: serde_json::Value) -> Result<()> {
        if self.value_stack.len() >= MAX_STACK_DEPTH {
            return Err(self.violate(
                "MAX_STACK_DEPTH",
                format!("value stack deeper than {MAX_STACK_DEPTH}"),
            ));
        }
        let size = self.sized(&v)?;
        self.charge(size)?;
        self.value_stack.push(v);
        Ok(())
    }

    /// Pop a value and stop counting its bytes.
    fn pop_val(&mut self) -> Option<serde_json::Value> {
        let v = self.value_stack.pop()?;
        self.release(value_size(&v, 0).unwrap_or(0));
        Some(v)
    }

    /// Pop the top value and say whether it is true ([`is_truthy`]); an empty
    /// stack is false.
    fn pop_truthy(&mut self) -> bool {
        self.pop_val().is_some_and(|v| is_truthy(&v))
    }

    /// Remember where a `Return` goes, refusing a call nested past
    /// [`MAX_CALL_DEPTH`].
    fn push_return(&mut self, block: i32) -> Result<()> {
        if self.return_stack.len() >= MAX_CALL_DEPTH {
            return Err(self.violate(
                "MAX_CALL_DEPTH",
                format!("calls nested deeper than {MAX_CALL_DEPTH}"),
            ));
        }
        self.return_stack.push(block);
        self.local_frames.push(HashMap::new());
        Ok(())
    }

    /// A `Return` with no caller ends the top level: its value is the top of
    /// the value stack (null when the stack is empty, as for a bare `return`).
    /// It is kept for the result, counted as a live value, and taken before
    /// `render` runs, so nothing `render` leaves on the stack can replace it.
    fn take_result(&mut self) -> Result<()> {
        let v = self.pop_val().unwrap_or(serde_json::Value::Null);
        let size = self.sized(&v)?;
        self.charge(size)?;
        self.result = v;
        Ok(())
    }

    /// Where a `Return` goes, or -1 when there is no caller. The locals of the
    /// call that ends are dropped and their bytes released.
    fn pop_return(&mut self) -> i32 {
        let Some(block) = self.return_stack.pop() else {
            return -1;
        };
        if let Some(frame) = self.local_frames.pop() {
            let freed: usize = frame
                .iter()
                .map(|(name, val)| name.len() + RECORD_OVERHEAD + value_size(val, 0).unwrap_or(0))
                .sum();
            self.release(freed);
        }
        block
    }

    /// The error for a local variable instruction with no call active. It is
    /// recorded like a budget violation so that `execute` reports its text.
    fn no_frame(&mut self, name: &str) -> anyhow::Error {
        let msg = format!("local variable '{name}' used outside a function call");
        if self.violation.is_none() {
            self.violation = Some(msg.clone());
        }
        anyhow::anyhow!(msg)
    }

    /// The value of a local of the running call (null when unassigned).
    fn get_local(&mut self, name: &str) -> Result<serde_json::Value> {
        match self.local_frames.last() {
            Some(frame) => Ok(frame.get(name).cloned().unwrap_or(serde_json::Value::Null)),
            None => Err(self.no_frame(name)),
        }
    }

    /// Bind a local of the running call, charging the new value and releasing
    /// the old one, as [`HostState::set_var`] does for a global.
    fn set_local(&mut self, name: String, val: serde_json::Value) -> Result<()> {
        if self.local_frames.is_empty() {
            return Err(self.no_frame(&name));
        }
        let size = self.sized(&val)?;
        let is_new = self
            .local_frames
            .last()
            .is_some_and(|frame| !frame.contains_key(&name));
        let name_cost = if is_new {
            name.len() + RECORD_OVERHEAD
        } else {
            0
        };
        self.charge(size + name_cost)?;
        let old = self
            .local_frames
            .last_mut()
            .and_then(|frame| frame.insert(name, val));
        if let Some(old) = old {
            self.release(value_size(&old, 0).unwrap_or(0));
        }
        Ok(())
    }

    /// Pop a value and take it as a string if it is one.
    fn pop_str(&mut self) -> Option<String> {
        self.pop_val().and_then(|v| match v {
            serde_json::Value::String(s) => Some(s),
            _ => None,
        })
    }

    /// Bind a variable, charging the new value and releasing the old one.
    fn set_var(&mut self, name: String, val: serde_json::Value) -> Result<()> {
        let size = self.sized(&val)?;
        let name_cost = if self.variables.contains_key(&name) {
            0
        } else {
            name.len() + RECORD_OVERHEAD
        };
        self.charge(size + name_cost)?;
        if let Some(old) = self.variables.insert(name, val) {
            self.release(value_size(&old, 0).unwrap_or(0));
        }
        Ok(())
    }

    /// The run-time id of the most recent definition made with the
    /// compile-time id `id`; an id nothing was defined with stands for itself.
    fn resolve_element_id(&self, id: u32) -> u32 {
        self.element_ids.get(&id).copied().unwrap_or(id)
    }

    /// An element id that no element of this run has. `wanted` is returned
    /// when it is free and this is its first definition (`defined_before`
    /// false); otherwise the next unused id from [`FRESH_ELEMENT_ID_BASE`]
    /// up. The `used_ids` check is what makes the result unique: it does not
    /// matter which ids the program names, which ids top-level text took
    /// (`len + 1000`), or where the fresh range starts. The probe ends,
    /// because at most [`MAX_ELEMENTS`] ids are ever in use.
    fn issue_element_id(&mut self, wanted: u32, defined_before: bool) -> u32 {
        if !defined_before && !self.used_ids.contains(&wanted) {
            return wanted;
        }
        loop {
            let candidate = FRESH_ELEMENT_ID_BASE.wrapping_add(self.fresh_issued);
            self.fresh_issued = self.fresh_issued.wrapping_add(1);
            if !self.used_ids.contains(&candidate) {
                return candidate;
            }
        }
    }

    /// Define an element for the compile-time id `compile_id` (see
    /// `element_ids` for the rule) and make it the one that id stands for.
    fn define_element_for(&mut self, compile_id: u32, tag: String) -> Result<()> {
        let defined_before = self.element_ids.contains_key(&compile_id);
        let id = self.issue_element_id(compile_id, defined_before);
        self.add_element(WasmElement {
            id,
            tag,
            attributes: HashMap::new(),
            parent_id: None,
        })?;
        self.element_ids.insert(compile_id, id);
        Ok(())
    }

    /// Set an attribute on the element the compile-time id `id` stands for
    /// (its most recent definition), if there is one.
    fn set_element_attribute(&mut self, id: u32, key: String, val: String) -> Result<()> {
        self.check_str(&key)?;
        self.check_str(&val)?;
        let id = self.resolve_element_id(id);
        if let Some(i) = self.elements.iter().position(|e| e.id == id) {
            self.charge(RECORD_OVERHEAD + key.len() + val.len())?;
            let key_len = key.len();
            if let Some(old) = self.elements[i].attributes.insert(key, val) {
                self.release(RECORD_OVERHEAD + key_len + old.len());
            }
        }
        Ok(())
    }

    fn add_element(&mut self, e: WasmElement) -> Result<()> {
        if self.elements.len() >= MAX_ELEMENTS {
            return Err(self.violate("MAX_ELEMENTS", format!("more than {MAX_ELEMENTS} elements")));
        }
        self.check_str(&e.tag)?;
        let mut cost = RECORD_OVERHEAD + e.tag.len();
        for (k, v) in &e.attributes {
            self.check_str(v)?;
            cost += RECORD_OVERHEAD + k.len() + v.len();
        }
        self.charge(cost)?;
        self.used_ids.insert(e.id);
        self.elements.push(e);
        Ok(())
    }

    fn add_event(&mut self, e: WasmEvent) -> Result<()> {
        if self.events.len() >= MAX_EVENTS {
            return Err(self.violate("MAX_EVENTS", format!("more than {MAX_EVENTS} events")));
        }
        self.check_str(&e.name)?;
        let payload = self.sized(&e.payload)?;
        self.charge(RECORD_OVERHEAD + e.name.len() + payload)?;
        self.events.push(e);
        Ok(())
    }

    fn add_action(&mut self, a: WasmAction) -> Result<()> {
        if self.actions.len() >= MAX_ACTIONS {
            return Err(self.violate("MAX_ACTIONS", format!("more than {MAX_ACTIONS} actions")));
        }
        let cost = match &a {
            WasmAction::Navigate(s) | WasmAction::Search(s) | WasmAction::Reason(s) => {
                self.check_str(s)?;
                s.len()
            }
            WasmAction::StoreKnowledge { key, value, tags } => {
                self.check_str(key)?;
                let v = self.sized(value)?;
                key.len() + v + tags.iter().map(|t| t.len() + 24).sum::<usize>()
            }
            WasmAction::QueryKnowledge { query, tags, .. } => {
                self.check_str(query)?;
                query.len() + tags.iter().map(|t| t.len() + 24).sum::<usize>()
            }
        };
        self.charge(RECORD_OVERHEAD + cost)?;
        self.actions.push(a);
        Ok(())
    }

    /// Run the host built-in `name` on `args` (first argument first) and give
    /// its one result; the caller pushes it. The arguments were popped by the
    /// caller, so a built-in never touches the value stack itself.
    ///
    /// | name                | arguments           | result                                   | effect |
    /// | ------------------- | ------------------- | ---------------------------------------- | ------ |
    /// | `len(x)`            | 1                   | a string's length in characters, a list's length, an object's key count (a number); null for anything else | none |
    /// | `str(x)`            | 1                   | a string unchanged; a number as text, an integral one without `.0` (`5`, not `5.0`); `true`, `false`, `null`; a list or object as JSON | none |
    /// | `num(x)`            | 1                   | a number unchanged; a string that parses as a finite number (no trimming) as that number; null otherwise | none |
    /// | `print(x)`          | 1                   | null                                     | logged at debug level |
    /// | `list(a, b, ...)`   | any number          | the list of its arguments                | none |
    /// | `object(k1, v1, ...)` | an even number    | the object of its pairs (a later pair with the same key wins); null if a key is not a string or the count is odd | none |
    /// | `get(c, k)`         | 2                   | `c[k]`: an object with a string key gives the value; a list with a non-negative whole number in range gives the item; a string with such a number gives the one character (by Unicode scalar value); null for a missing key, a bad or out-of-range index, or any other combination | none |
    /// | `emit(name)`, `emit(name, payload)` | 1 or 2 | null                              | an event; `name` must be a string, and the payload is null when absent |
    /// | `reason(query)`     | 1                   | null                                     | a `Reason` action; `query` must be a string |
    /// | `remember(key, value)` | 2                | null                                     | a `StoreKnowledge` action tagged `hls`; `key` must be a string |
    /// | `query_memory(query)` | 1                 | null                                     | a `QueryKnowledge` action (no tags, limit 5); `query` must be a string |
    /// | `$concat(a, b)`     | 2                   | the items of list `a` then those of list `b` as one list; null if either is not a list | none |
    /// | `$merge(a, b)`      | 2                   | the pairs of object `a` with those of object `b` added, `b` winning on a repeated key; null if either is not an object | none |
    /// | any other name      | any                 | null                                     | none (the arguments are dropped) |
    ///
    /// `$concat` and `$merge` are the compiler's: the name starts with `$`, so
    /// no identifier of a program is one, and the compiler uses them to join
    /// the chunks of a list or object literal longer than [`MAX_CALL_ARGS`].
    ///
    /// A known name with another number of arguments, or an argument of the
    /// wrong type where the table says it must be a string, gives null and no
    /// effect; it is not a trap. Only a host budget (`MAX_EVENTS`,
    /// `MAX_ACTIONS`, value size) ends the run.
    fn call_builtin(
        &mut self,
        name: &str,
        args: Vec<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        use serde_json::Value;
        match name {
            "list" => return Ok(Value::Array(args)),
            "object" => {
                if args.len() % 2 == 1 {
                    return Ok(Value::Null);
                }
                let mut map = serde_json::Map::new();
                let mut items = args.into_iter();
                while let (Some(key), Some(val)) = (items.next(), items.next()) {
                    match key {
                        Value::String(k) => {
                            map.insert(k, val);
                        }
                        _ => return Ok(Value::Null),
                    }
                }
                return Ok(Value::Object(map));
            }
            // The two built-ins the compiler uses to build a list or object
            // literal larger than one call can carry (see the table above).
            // Each result is sized by the caller's `push_val`, and each input
            // was a live value of at most `MAX_VALUE_BYTES`, so the result
            // is at most twice that before it is refused.
            "$concat" => {
                let mut items = args.into_iter();
                return Ok(match (items.next(), items.next(), items.next()) {
                    (Some(Value::Array(mut left)), Some(Value::Array(right)), None) => {
                        left.extend(right);
                        Value::Array(left)
                    }
                    _ => Value::Null,
                });
            }
            "$merge" => {
                let mut items = args.into_iter();
                return Ok(match (items.next(), items.next(), items.next()) {
                    (Some(Value::Object(mut left)), Some(Value::Object(right)), None) => {
                        for (key, val) in right {
                            left.insert(key, val);
                        }
                        Value::Object(left)
                    }
                    _ => Value::Null,
                });
            }
            _ => {}
        }
        let res = match (name, args.as_slice()) {
            ("get", [container, key]) => get_member(container, key),
            ("len", [v]) => match v {
                Value::String(s) => serde_json::json!(s.chars().count() as f64),
                Value::Array(a) => serde_json::json!(a.len() as f64),
                Value::Object(m) => serde_json::json!(m.len() as f64),
                _ => Value::Null,
            },
            ("str", [v]) => Value::String(value_text(v)),
            ("num", [v]) => match v {
                Value::Number(_) => v.clone(),
                Value::String(s) => s
                    .parse::<f64>()
                    .ok()
                    .filter(|n| n.is_finite())
                    .map_or(Value::Null, |n| serde_json::json!(n)),
                _ => Value::Null,
            },
            ("print", [v]) => {
                // Guest-controlled text goes to the log at debug level, not
                // to the daemon's stdout.
                log::debug!("[HLS PRINT] {}", v);
                Value::Null
            }
            ("emit", [Value::String(event_name)]) => {
                self.add_event(WasmEvent {
                    name: event_name.clone(),
                    payload: Value::Null,
                })?;
                Value::Null
            }
            ("emit", [Value::String(event_name), payload]) => {
                self.add_event(WasmEvent {
                    name: event_name.clone(),
                    payload: payload.clone(),
                })?;
                Value::Null
            }
            ("reason", [Value::String(query)]) => {
                self.add_action(WasmAction::Reason(query.clone()))?;
                Value::Null
            }
            ("remember", [Value::String(key), value]) => {
                self.add_action(WasmAction::StoreKnowledge {
                    key: key.clone(),
                    value: value.clone(),
                    tags: vec!["hls".to_string()],
                })?;
                Value::Null
            }
            ("query_memory", [Value::String(query)]) => {
                self.add_action(WasmAction::QueryKnowledge {
                    query: query.clone(),
                    tags: vec![],
                    limit: 5,
                })?;
                Value::Null
            }
            _ => Value::Null,
        };
        Ok(res)
    }
}

/// `container[key]` for the `get` built-in. Never fails: anything that is not
/// a lookup it knows gives null.
fn get_member(container: &serde_json::Value, key: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    // A non-negative whole number as an index.
    let index = |key: &Value| -> Option<usize> {
        let f = key.as_f64()?;
        if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f < 9_007_199_254_740_992.0 {
            Some(f as usize)
        } else {
            None
        }
    };
    match (container, key) {
        (Value::Object(m), Value::String(k)) => m.get(k).cloned().unwrap_or(Value::Null),
        (Value::Array(a), Value::Number(_)) => index(key)
            .and_then(|i| a.get(i))
            .cloned()
            .unwrap_or(Value::Null),
        (Value::String(s), Value::Number(_)) => index(key)
            .and_then(|i| s.chars().nth(i))
            .map_or(Value::Null, |c| Value::String(c.to_string())),
        _ => Value::Null,
    }
}

/// The text `str` gives for a value: a string as it is, a number the way
/// Rust prints it (an integral `f64` without `.0`), anything else as JSON
/// (`true`, `false`, `null`, a list, an object).
fn value_text(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else {
                n.as_f64().map_or_else(|| n.to_string(), |f| f.to_string())
            }
        }
        other => other.to_string(),
    }
}

/// The wasmtime store's data: the host state the host functions work on,
/// and the resource limits wasmtime enforces on the guest itself (linear
/// memory growth, instances, tables).
struct StoreData {
    host: Arc<Mutex<HostState>>,
    limits: StoreLimits,
    /// When the guest must stop, and the allowance it was given (for the
    /// message). `None` until the guest starts, and for a store built
    /// without one.
    deadline: Option<(Instant, Duration)>,
}

/// Lock the host state of a call.
fn host<'a>(caller: &'a Caller<'_, StoreData>) -> std::sync::MutexGuard<'a, HostState> {
    caller
        .data()
        .host
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The detail of the `deadline` budget violation, shared by the host-call
/// check and the epoch trap so a caller sees one kind of deadline error.
fn deadline_detail(allowed: Duration) -> String {
    format!("execution ran past its {allowed:?} wall-clock deadline")
}

/// Number of epoch ticks for a run allowed `deadline`: rounded up, plus one
/// for the tick in progress when the guest starts. A deadline too large to
/// count, and a zero one (which is enforced at host calls only, as before),
/// get a number of ticks no run reaches.
fn epoch_ticks(deadline: Duration) -> u64 {
    const NEVER: u64 = 1 << 40;
    if deadline.is_zero() {
        return NEVER;
    }
    let tick = EPOCH_TICK.as_nanos();
    let ticks = deadline.as_nanos().div_ceil(tick).saturating_add(1);
    u64::try_from(ticks).unwrap_or(NEVER).min(NEVER)
}

/// Charge `units` of fuel for host work. Guest instructions are metered
/// by wasmtime; this makes host calls (and the bytes they read, scan or
/// build) draw on the same budget, so total work is bounded by fuel.
///
/// This is also where the wall-clock deadline is enforced between loop
/// headers: every host function calls it first, and the generated guest does
/// its work only through host calls, so a check here sees every step that has
/// an effect. A program with a jump runs in a `$dispatch` loop, which can
/// repeat without a host call (`Jump(0)`); wasmtime's epoch interruption (see
/// [`EPOCH_TICK`]) covers that: it checks at function entry and at the
/// `$dispatch` loop header, which every jump goes through, and fuel is spent
/// by each trip round the loop. A straight-line stretch between two host
/// calls is checked by neither.
fn charge_fuel(caller: &mut Caller<'_, StoreData>, units: u64) -> Result<()> {
    let past = caller
        .data()
        .deadline
        .filter(|(at, _)| Instant::now() >= *at);
    if let Some((_, allowed)) = past {
        let err = host(caller).violate("deadline", deadline_detail(allowed));
        // Nothing further is to run, whatever the guest does with the error.
        caller.set_fuel(0)?;
        return Err(err);
    }
    let left = caller.get_fuel()?;
    if left < units {
        let err = host(caller).violate(
            "fuel",
            format!("host work needs {units} units, {left} left"),
        );
        caller.set_fuel(0)?;
        return Err(err);
    }
    caller.set_fuel(left - units)
}

/// Read `len` bytes of guest memory at `ptr`, refusing negative or
/// oversized ranges before allocating.
fn read_guest(caller: &mut Caller<'_, StoreData>, ptr: i32, len: i32) -> Result<Vec<u8>> {
    if ptr < 0 || len < 0 {
        anyhow::bail!("guest memory range out of bounds");
    }
    let len = len as usize;
    if len > MAX_VALUE_BYTES {
        return Err(host(caller).violate(
            "MAX_VALUE_BYTES",
            format!("guest read of {len} bytes, limit {MAX_VALUE_BYTES}"),
        ));
    }
    charge_fuel(caller, len as u64)?;
    let memory = caller
        .get_export("memory")
        .and_then(|e| e.into_memory())
        .context("guest memory export missing")?;
    let mut buf = vec![0u8; len];
    memory
        .read(&*caller, ptr as usize, &mut buf)
        .map_err(|e| anyhow::anyhow!("guest memory read out of bounds: {e}"))?;
    Ok(buf)
}

/// Read a (lossy UTF-8) string from guest memory.
fn read_guest_string(caller: &mut Caller<'_, StoreData>, ptr: i32, len: i32) -> Result<String> {
    let buf = read_guest(caller, ptr, len)?;
    Ok(String::from_utf8_lossy(&buf).to_string())
}

// =============================================================================
// HLB TO WAT COMPILER
// =============================================================================

/// How a program with control flow is cut into basic blocks.
///
/// A leader (the first instruction of a block) is instruction 0, every jump or
/// call target, and every instruction after a jump, a conditional jump, a
/// `CallTarget` or a `Return`. A target equal to the number of instructions is
/// the end of the program, not a block.
///
/// A program that exports `render` (or is run for an event) gets one block
/// more than it has leaders, at the end: the launcher of the handler and of
/// `render` (see `ControlPlan::launches`). The end of the program (falling off
/// it, a jump or call to its end, or a `Return` with no caller) goes there
/// instead of leaving.
struct ControlPlan {
    /// Number of instructions of the program.
    len: usize,
    /// The blocks the launcher calls once each, in order, after the top level
    /// finishes: the event handler's entry (for `execute_event`), then the
    /// `render` export. The last block is a launcher that counts the calls
    /// already made in `$stage`, pushes the next entry's return address (the
    /// launcher itself, or "exit" after the last) and goes to the entry. The
    /// counter keeps each to one run whatever it does. Empty for a program
    /// with neither.
    launches: Vec<usize>,
    /// `leader[i]`: instruction `i` starts a block (`len + 1` entries).
    leader: Vec<bool>,
    /// `block_of[i]`: number of the block that instruction `i` is in, or for
    /// `i == len` the number of blocks, which `$pc` takes to leave the loop.
    block_of: Vec<usize>,
    /// Number of blocks.
    blocks: usize,
}

impl ControlPlan {
    /// The plan for `instructions`, or `None` for a program with no jump,
    /// call or return and no entry to launch. `handler` (the entry of an
    /// event handler, run before `render`) and `render` are the entries the
    /// launcher calls. Refuses a target (an entry too) past the end of the
    /// program and a program of more than [`MAX_BASIC_BLOCKS`] blocks. An
    /// entry starts a block, so it is a leader whatever the instruction
    /// before it is.
    fn new(
        instructions: &[Instruction],
        handler: Option<usize>,
        render: Option<usize>,
    ) -> Result<Option<Self>> {
        let len = instructions.len();
        let mut leader = vec![false; len + 1];
        let mut has_control = false;
        let mut entries: Vec<usize> = Vec::new();
        for (what, entry) in [("event handler", handler), ("render", render)] {
            let Some(entry) = entry else { continue };
            // The entry is a number the sender chose, like a jump target; the
            // end of the program is not a function.
            if entry >= len {
                anyhow::bail!(
                    "{} entry {} is past the end of the program ({} instructions)",
                    what,
                    entry,
                    len
                );
            }
            leader[entry] = true;
            has_control = true;
            entries.push(entry);
        }
        for (index, instruction) in instructions.iter().enumerate() {
            match instruction {
                Instruction::Jump(target)
                | Instruction::JumpIf(target)
                | Instruction::JumpIfNot(target)
                | Instruction::CallTarget(target) => {
                    // A target is a number the sender chose: it is checked
                    // before it is used to index anything.
                    if *target > len {
                        anyhow::bail!(
                            "instruction {} jumps to {}, past the end of the program ({} instructions)",
                            index,
                            target,
                            len
                        );
                    }
                    leader[*target] = true;
                    leader[index + 1] = true;
                    has_control = true;
                }
                Instruction::Return => {
                    leader[index + 1] = true;
                    has_control = true;
                }
                _ => {}
            }
        }
        if !has_control {
            return Ok(None);
        }
        leader[0] = true;

        let mut block_of = vec![0usize; len + 1];
        let mut blocks = 0usize;
        for (index, is_leader) in leader.iter().enumerate().take(len) {
            if *is_leader {
                blocks += 1;
            }
            block_of[index] = blocks - 1;
        }
        block_of[len] = blocks;
        // The launcher is a block too.
        let total = blocks + usize::from(!entries.is_empty());
        if total > MAX_BASIC_BLOCKS {
            anyhow::bail!(
                "program has {} basic blocks, exceeds MAX_BASIC_BLOCKS ({})",
                total,
                MAX_BASIC_BLOCKS
            );
        }
        Ok(Some(Self {
            len,
            launches: entries.iter().map(|&entry| block_of[entry]).collect(),
            leader,
            block_of,
            blocks,
        }))
    }

    /// Number of instructions of the block that starts at `start`.
    fn block_len(&self, start: usize) -> usize {
        let mut end = start + 1;
        while end < self.len && !self.leader[end] {
            end += 1;
        }
        end - start
    }

    /// WAT that continues at instruction `target` (at most `len`). The end of
    /// the program is the launcher, which is block number `blocks`, or the
    /// exit when there is nothing to launch.
    fn goto(&self, target: usize) -> String {
        if target >= self.len && !self.launches.is_empty() {
            format!("(local.set $pc (i32.const {})) (br $dispatch)", self.blocks)
        } else if target >= self.len {
            "(br $exit)".to_string()
        } else {
            format!(
                "(local.set $pc (i32.const {})) (br $dispatch)",
                self.block_of[target]
            )
        }
    }

    /// The local, the `$exit` block, the `$dispatch` loop, one nested `block`
    /// per basic block, and the `br_table` on `$pc` at the innermost.
    ///
    /// The code of block `k` is written after the `end` of `$blk{k}`, so a
    /// `br` to `$blk{k}` lands on the start of block `k`, and a block that
    /// does not branch falls through into the next. A `$pc` past the last
    /// block takes the default label and leaves: that is the number of blocks
    /// without a launcher, and one more with it (the launcher is the last
    /// block, and that `$pc` is the return address that makes the last
    /// launched entry end the program).
    fn write_prologue(&self, wat: &mut String) {
        let labels = self.blocks + usize::from(!self.launches.is_empty());
        wat.push_str("    (local $pc i32)\n");
        wat.push_str("    (local $steps i32)\n");
        if !self.launches.is_empty() {
            wat.push_str("    (local $stage i32)\n");
        }
        wat.push_str("    block $exit\n");
        wat.push_str("    loop $dispatch\n");
        for block in (0..labels).rev() {
            wat.push_str(&format!("    block $blk{}\n", block));
        }
        wat.push_str("    local.get $pc\n");
        wat.push_str("    br_table");
        for block in 0..labels {
            wat.push_str(&format!(" $blk{}", block));
        }
        wat.push_str(" $exit\n");
    }
}

/// Compiles HLB instructions to WebAssembly Text format
pub struct HlbToWatCompiler;

impl HlbToWatCompiler {
    /// Compile HLB binary to WAT (WebAssembly Text).
    ///
    /// Refuses a program of more than [`MAX_INSTRUCTIONS`] instructions,
    /// or one whose string data does not fit [`MAX_STRING_DATA_BYTES`], a
    /// jump or call target past the end of the program, and a program of more
    /// than [`MAX_BASIC_BLOCKS`] basic blocks.
    ///
    /// A program with a `Jump`, `JumpIf`, `JumpIfNot`, `CallTarget` or `Return`
    /// is compiled to a `$dispatch` loop over its basic blocks (see
    /// `ControlPlan`); a target equal to the number of instructions ends the
    /// program. `Call` (a built-in by name) is a host call, not control flow.
    ///
    /// When `exported_functions` has `render`, the program runs `render` once
    /// when the top level ends (it falls off the end, jumps there, or runs a
    /// `Return` with no caller): as a call, so its `Return` ends the program.
    /// The entry must be an instruction of the program; one past the end is
    /// refused like a jump target. `render_start` is not read. A `render` that
    /// takes parameters is refused by the HLS compiler, not here: a hand-built
    /// one gets no arguments.
    ///
    /// No string of the program is written into the text outside a data
    /// segment, where `escape_wat_string` escapes it. A comment that carried
    /// a tag or a name ended at the first newline in it, and what followed
    /// was parsed as instructions of the guest.
    pub fn compile(binary: &SpineBinary) -> Result<String> {
        Self::compile_launching(binary, None)
    }

    /// As [`HlbToWatCompiler::compile`], and when `handler` is the entry of
    /// an event handler (an instruction of the program), the launcher calls it
    /// once after the top level and before `render`, with the event payload
    /// (`push_event_payload`) on the value stack as its one argument. It is
    /// refused like a jump target when it is past the end of the program. It is
    /// an entry the caller took from `exported_functions`, never a number the
    /// guest or the payload can choose.
    fn compile_launching(binary: &SpineBinary, handler: Option<usize>) -> Result<String> {
        if binary.instructions.len() > MAX_INSTRUCTIONS {
            anyhow::bail!(
                "program has {} instructions, exceeds MAX_INSTRUCTIONS ({})",
                binary.instructions.len(),
                MAX_INSTRUCTIONS
            );
        }
        let mut wat = String::new();

        // Module header
        wat.push_str("(module\n");

        // Import host functions
        wat.push_str("  ;; Host function imports\n");
        wat.push_str(
            "  (import \"env\" \"define_element\" (func $define_element (param i32 i32 i32)))\n",
        );
        wat.push_str("  (import \"env\" \"set_attribute\" (func $set_attribute (param i32 i32 i32 i32 i32)))\n");
        wat.push_str("  (import \"env\" \"add_child\" (func $add_child (param i32 i32)))\n");
        wat.push_str(
            "  (import \"env\" \"emit_event\" (func $emit_event (param i32 i32 i32 i32)))\n",
        );
        wat.push_str(
            "  (import \"env\" \"stream_latent\" (func $stream_latent (param i32 i32)))\n",
        );
        wat.push_str("  (import \"env\" \"morph_protocol\" (func $morph_protocol (param i64)))\n");
        wat.push_str("  (import \"env\" \"inject_decoy\" (func $inject_decoy (param i32 i32)))\n");
        wat.push_str(
            "  (import \"env\" \"declare_state\" (func $declare_state (param i32 i32 i32 i32)))\n",
        );
        wat.push_str(
            "  (import \"env\" \"update_state\" (func $update_state (param i32 i32 i32 i32)))\n",
        );

        // New stack-based host functions
        wat.push_str("  (import \"env\" \"push_value\" (func $push_value (param i32 i32)))\n");
        wat.push_str("  (import \"env\" \"pop_value\" (func $pop_value))\n");
        wat.push_str("  (import \"env\" \"load_var\" (func $load_var (param i32 i32)))\n");
        wat.push_str("  (import \"env\" \"store_var\" (func $store_var (param i32 i32)))\n");
        wat.push_str("  (import \"env\" \"load_local\" (func $load_local (param i32 i32)))\n");
        wat.push_str("  (import \"env\" \"store_local\" (func $store_local (param i32 i32)))\n");
        wat.push_str("  (import \"env\" \"bin_op\" (func $bin_op (param i32)))\n");
        wat.push_str("  (import \"env\" \"unary_op\" (func $unary_op (param i32)))\n");
        wat.push_str("  (import \"env\" \"call_func\" (func $call_func (param i32 i32 i32)))\n");
        wat.push_str("  (import \"env\" \"push_event_payload\" (func $push_event_payload))\n");

        // Control flow. `pop_truthy` takes the top of the host value stack as
        // a condition; `push_return` / `pop_return` are the call stack of
        // `CallTarget` / `Return`, kept by the host so that its depth is
        // bounded by `MAX_CALL_DEPTH` and the guest has no state to corrupt.
        wat.push_str("  (import \"env\" \"pop_truthy\" (func $pop_truthy (result i32)))\n");
        wat.push_str("  (import \"env\" \"push_return\" (func $push_return (param i32)))\n");
        wat.push_str("  (import \"env\" \"pop_return\" (func $pop_return (result i32)))\n");

        // New stack-based DOM host functions
        wat.push_str("  (import \"env\" \"define_element_from_stack\" (func $define_element_from_stack (param i32)))\n");
        wat.push_str("  (import \"env\" \"set_attribute_from_stack\" (func $set_attribute_from_stack (param i32 i32 i32)))\n");
        wat.push_str("  (import \"env\" \"emit_event_from_stack\" (func $emit_event_from_stack (param i32 i32)))\n");
        wat.push_str(
            "  (import \"env\" \"define_text_from_stack\" (func $define_text_from_stack))\n",
        );
        wat.push_str("  (import \"env\" \"declare_state_from_stack\" (func $declare_state_from_stack (param i32 i32)))\n");
        wat.push_str("  (import \"env\" \"update_state_from_stack\" (func $update_state_from_stack (param i32 i32)))\n");
        wat.push_str("  (import \"env\" \"navigate_from_stack\" (func $navigate_from_stack))\n");
        wat.push_str("  (import \"env\" \"search_from_stack\" (func $search_from_stack))\n");
        wat.push_str("  (import \"env\" \"store_knowledge_from_stack\" (func $store_knowledge_from_stack (param i32 i32)))\n");
        wat.push_str("  (import \"env\" \"query_knowledge_from_stack\" (func $query_knowledge_from_stack (param i32 i32 i32)))\n");
        wat.push('\n');

        // Memory for string data
        wat.push_str("  ;; Linear memory for string storage\n");
        wat.push_str("  (memory (export \"memory\") 1)\n");
        wat.push('\n');

        // Build data section with all strings
        let mut data_offset = 0u32;
        let mut string_offsets: HashMap<String, (u32, u32)> = HashMap::new();
        let mut data_section = String::new();

        for instruction in &binary.instructions {
            match instruction {
                Instruction::DefineElement { tag, .. } if !string_offsets.contains_key(tag) => {
                    let len = tag.len() as u32;
                    string_offsets.insert(tag.clone(), (data_offset, len));
                    data_section.push_str(&format!(
                        "  (data (i32.const {}) \"{}\")\n",
                        data_offset,
                        escape_wat_string(tag)
                    ));
                    data_offset += len + 1; // +1 for null terminator space
                }
                Instruction::SetAttribute { key, value, .. } => {
                    for s in [key, value] {
                        if !string_offsets.contains_key(s) {
                            let len = s.len() as u32;
                            string_offsets.insert(s.clone(), (data_offset, len));
                            data_section.push_str(&format!(
                                "  (data (i32.const {}) \"{}\")\n",
                                data_offset,
                                escape_wat_string(s)
                            ));
                            data_offset += len + 1;
                        }
                    }
                }
                Instruction::EmitEvent { name, payload } => {
                    if !string_offsets.contains_key(name) {
                        let len = name.len() as u32;
                        string_offsets.insert(name.clone(), (data_offset, len));
                        data_section.push_str(&format!(
                            "  (data (i32.const {}) \"{}\")\n",
                            data_offset,
                            escape_wat_string(name)
                        ));
                        data_offset += len + 1;
                    }
                    let payload_str = payload.to_string();
                    if !string_offsets.contains_key(&payload_str) {
                        let len = payload_str.len() as u32;
                        string_offsets.insert(payload_str.clone(), (data_offset, len));
                        data_section.push_str(&format!(
                            "  (data (i32.const {}) \"{}\")\n",
                            data_offset,
                            escape_wat_string(&payload_str)
                        ));
                        data_offset += len + 1;
                    }
                }
                Instruction::DeclareState { name, initial_json } => {
                    for s in [name, &initial_json.to_string()] {
                        if !string_offsets.contains_key(s) {
                            let len = s.len() as u32;
                            string_offsets.insert(s.clone(), (data_offset, len));
                            data_section.push_str(&format!(
                                "  (data (i32.const {}) \"{}\")\n",
                                data_offset,
                                escape_wat_string(s)
                            ));
                            data_offset += len + 1;
                        }
                    }
                }
                Instruction::UpdateState { name, value_json } => {
                    for s in [name, &value_json.to_string()] {
                        if !string_offsets.contains_key(s) {
                            let len = s.len() as u32;
                            string_offsets.insert(s.clone(), (data_offset, len));
                            data_section.push_str(&format!(
                                "  (data (i32.const {}) \"{}\")\n",
                                data_offset,
                                escape_wat_string(s)
                            ));
                            data_offset += len + 1;
                        }
                    }
                }
                Instruction::Push(val) => {
                    let s = val.to_string();
                    if !string_offsets.contains_key(&s) {
                        let len = s.len() as u32;
                        string_offsets.insert(s.clone(), (data_offset, len));
                        data_section.push_str(&format!(
                            "  (data (i32.const {}) \"{}\")\n",
                            data_offset,
                            escape_wat_string(&s)
                        ));
                        data_offset += len + 1;
                    }
                }
                Instruction::Load(name)
                | Instruction::Store(name)
                | Instruction::LoadLocal(name)
                | Instruction::StoreLocal(name)
                    if !string_offsets.contains_key(name) =>
                {
                    let len = name.len() as u32;
                    string_offsets.insert(name.clone(), (data_offset, len));
                    data_section.push_str(&format!(
                        "  (data (i32.const {}) \"{}\")\n",
                        data_offset,
                        escape_wat_string(name)
                    ));
                    data_offset += len + 1;
                }
                Instruction::Call { name, .. } if !string_offsets.contains_key(name) => {
                    let len = name.len() as u32;
                    string_offsets.insert(name.clone(), (data_offset, len));
                    data_section.push_str(&format!(
                        "  (data (i32.const {}) \"{}\")\n",
                        data_offset,
                        escape_wat_string(name)
                    ));
                    data_offset += len + 1;
                }
                Instruction::SetAttributeFromStack { key, .. }
                    if !string_offsets.contains_key(key) =>
                {
                    let len = key.len() as u32;
                    string_offsets.insert(key.clone(), (data_offset, len));
                    data_section.push_str(&format!(
                        "  (data (i32.const {}) \"{}\")\n",
                        data_offset,
                        escape_wat_string(key)
                    ));
                    data_offset += len + 1;
                }
                Instruction::EmitEventFromStack { name } if !string_offsets.contains_key(name) => {
                    let len = name.len() as u32;
                    string_offsets.insert(name.clone(), (data_offset, len));
                    data_section.push_str(&format!(
                        "  (data (i32.const {}) \"{}\")\n",
                        data_offset,
                        escape_wat_string(name)
                    ));
                    data_offset += len + 1;
                }
                Instruction::DeclareStateFromStack { name }
                | Instruction::UpdateStateFromStack { name }
                    if !string_offsets.contains_key(name) =>
                {
                    let len = name.len() as u32;
                    string_offsets.insert(name.clone(), (data_offset, len));
                    data_section.push_str(&format!(
                        "  (data (i32.const {}) \"{}\")\n",
                        data_offset,
                        escape_wat_string(name)
                    ));
                    data_offset += len + 1;
                }
                // The tag list is string data like any other: it is registered
                // here, before the data section is written into the module.
                Instruction::StoreKnowledgeFromStack { tags }
                | Instruction::QueryKnowledgeFromStack { tags, .. } => {
                    let tags_json = serde_json::json!(tags).to_string();
                    if !string_offsets.contains_key(&tags_json) {
                        let len = tags_json.len() as u32;
                        string_offsets.insert(tags_json.clone(), (data_offset, len));
                        data_section.push_str(&format!(
                            "  (data (i32.const {}) \"{}\")\n",
                            data_offset,
                            escape_wat_string(&tags_json)
                        ));
                        data_offset += len + 1;
                    }
                }
                _ => {}
            }
        }

        if data_offset as usize > MAX_STRING_DATA_BYTES {
            anyhow::bail!(
                "program string data is {} bytes, exceeds MAX_STRING_DATA_BYTES ({})",
                data_offset,
                MAX_STRING_DATA_BYTES
            );
        }

        wat.push_str("  ;; String data\n");
        wat.push_str(&data_section);
        wat.push('\n');

        // Main execution function
        wat.push_str("  ;; Main HLB execution function\n");
        wat.push_str("  (func (export \"execute\") (result i32)\n");

        // A program with a jump, a call or a return is run by a program-counter
        // dispatch loop; one without is the straight-line body it always was.
        // `exported_functions["render"]` is the signal for running `render`,
        // not `render_start`: the compiler also sets that for an `App`
        // function and leaves it 0 with neither, so 0 cannot say "none".
        let render = binary.exported_functions.get("render").copied();
        let plan = ControlPlan::new(&binary.instructions, handler, render)?;
        if let Some(plan) = &plan {
            plan.write_prologue(&mut wat);
        }

        // Generate instructions
        for (index, instruction) in binary.instructions.iter().enumerate() {
            // The first instruction of a basic block follows the `end` of the
            // `block` that a `br_table` arm leaves.
            if let Some(p) = plan.as_ref().filter(|p| p.leader[index]) {
                wat.push_str("    end\n");
                // Entering a block runs all of it: a jump, call or return is
                // the last instruction of its block. The count saturates.
                wat.push_str(&format!(
                    "    (local.set $steps (i32.add (local.get $steps) (i32.const {})))\n",
                    p.block_len(index)
                ));
                wat.push_str(
                    "    (if (i32.lt_s (local.get $steps) (i32.const 0)) (then (local.set $steps (i32.const 2147483647))))\n",
                );
            }
            match instruction {
                Instruction::DefineElement { id, tag } => {
                    let (offset, len) = string_offsets
                        .get(tag)
                        .context("missing string offset for tag")?;
                    wat.push_str(&format!("    ;; DefineElement id={}\n", id));
                    wat.push_str(&format!(
                        "    (call $define_element (i32.const {}) (i32.const {}) (i32.const {}))\n",
                        id, offset, len
                    ));
                }

                Instruction::SetAttribute { id, key, value } => {
                    let (key_offset, key_len) = string_offsets
                        .get(key)
                        .context("missing string offset for attribute key")?;
                    let (val_offset, val_len) = string_offsets
                        .get(value)
                        .context("missing string offset for attribute value")?;
                    wat.push_str(&format!("    ;; SetAttribute id={}\n", id));
                    wat.push_str(&format!(
                        "    (call $set_attribute (i32.const {}) (i32.const {}) (i32.const {}) (i32.const {}) (i32.const {}))\n",
                        id, key_offset, key_len, val_offset, val_len
                    ));
                }

                Instruction::AddChild {
                    parent_id,
                    child_id,
                } => {
                    wat.push_str(&format!(
                        "    ;; AddChild parent={} child={}\n",
                        parent_id, child_id
                    ));
                    wat.push_str(&format!(
                        "    (call $add_child (i32.const {}) (i32.const {}))\n",
                        parent_id, child_id
                    ));
                }

                Instruction::EmitEvent { name, payload } => {
                    let (name_offset, name_len) = string_offsets
                        .get(name)
                        .context("missing string offset for event name")?;
                    let payload_str = payload.to_string();
                    let (payload_offset, payload_len) = string_offsets
                        .get(&payload_str)
                        .context("missing string offset for event payload")?;
                    wat.push_str("    ;; EmitEvent\n");
                    wat.push_str(&format!(
                        "    (call $emit_event (i32.const {}) (i32.const {}) (i32.const {}) (i32.const {}))\n",
                        name_offset, name_len, payload_offset, payload_len
                    ));
                }

                Instruction::StreamLatent { vector } => {
                    // Store vector in memory and call host
                    let vec_offset = data_offset;
                    let vec_len = vector.len() as u32;
                    wat.push_str(&format!("    ;; StreamLatent {} dimensions\n", vec_len));
                    wat.push_str(&format!(
                        "    (call $stream_latent (i32.const {}) (i32.const {}))\n",
                        vec_offset, vec_len
                    ));
                }

                Instruction::MorphProtocol { seed } => {
                    wat.push_str(&format!("    ;; MorphProtocol seed={}\n", seed));
                    wat.push_str(&format!(
                        "    (call $morph_protocol (i64.const {}))\n",
                        seed
                    ));
                }

                Instruction::DeclareState { name, initial_json } => {
                    let (name_offset, name_len) = string_offsets
                        .get(name)
                        .context("missing string offset for state name")?;
                    let initial_str = initial_json.to_string();
                    let (val_offset, val_len) = string_offsets
                        .get(&initial_str)
                        .context("missing string offset for state initial value")?;
                    wat.push_str("    ;; DeclareState\n");
                    wat.push_str(&format!(
                        "    (call $declare_state (i32.const {}) (i32.const {}) (i32.const {}) (i32.const {}))\n",
                        name_offset, name_len, val_offset, val_len
                    ));
                }

                Instruction::UpdateState { name, value_json } => {
                    let (name_offset, name_len) = string_offsets
                        .get(name)
                        .context("missing string offset for update state name")?;
                    let value_str = value_json.to_string();
                    let (val_offset, val_len) = string_offsets
                        .get(&value_str)
                        .context("missing string offset for update state value")?;
                    wat.push_str("    ;; UpdateState\n");
                    wat.push_str(&format!(
                        "    (call $update_state (i32.const {}) (i32.const {}) (i32.const {}) (i32.const {}))\n",
                        name_offset, name_len, val_offset, val_len
                    ));
                }

                Instruction::Decoy { noise } => {
                    let noise_len = noise.len() as u32;
                    wat.push_str(&format!("    ;; Decoy {} dimensions\n", noise_len));
                    wat.push_str(&format!(
                        "    (call $inject_decoy (i32.const 0) (i32.const {}))\n",
                        noise_len
                    ));
                }

                // --- Control Flow & Stack Operations ---
                Instruction::Push(val) => {
                    let val_str = val.to_string();
                    let (offset, len) = string_offsets
                        .get(&val_str)
                        .context("missing string offset for push value")?;
                    wat.push_str(&format!(
                        "    (call $push_value (i32.const {}) (i32.const {}))\n",
                        offset, len
                    ));
                }
                Instruction::Pop => {
                    wat.push_str("    (call $pop_value)\n");
                }
                Instruction::Load(name) => {
                    let (offset, len) = string_offsets
                        .get(name)
                        .context("missing string offset for load variable")?;
                    wat.push_str(&format!(
                        "    (call $load_var (i32.const {}) (i32.const {}))\n",
                        offset, len
                    ));
                }
                Instruction::Store(name) => {
                    let (offset, len) = string_offsets
                        .get(name)
                        .context("missing string offset for store variable")?;
                    wat.push_str(&format!(
                        "    (call $store_var (i32.const {}) (i32.const {}))\n",
                        offset, len
                    ));
                }
                Instruction::LoadLocal(name) => {
                    let (offset, len) = string_offsets
                        .get(name)
                        .context("missing string offset for load local variable")?;
                    wat.push_str(&format!(
                        "    (call $load_local (i32.const {}) (i32.const {}))\n",
                        offset, len
                    ));
                }
                Instruction::StoreLocal(name) => {
                    let (offset, len) = string_offsets
                        .get(name)
                        .context("missing string offset for store local variable")?;
                    wat.push_str(&format!(
                        "    (call $store_local (i32.const {}) (i32.const {}))\n",
                        offset, len
                    ));
                }
                Instruction::BinOp(op) => {
                    wat.push_str(&format!("    (call $bin_op (i32.const {}))\n", *op as i32));
                }
                Instruction::UnaryOp(op) => {
                    wat.push_str(&format!(
                        "    (call $unary_op (i32.const {}))\n",
                        *op as i32
                    ));
                }
                Instruction::Jump(target) => {
                    let plan = plan.as_ref().context("jump without a control-flow plan")?;
                    wat.push_str(&format!("    ;; Jump to {}\n", target));
                    wat.push_str(&format!("    {}\n", plan.goto(*target)));
                }
                Instruction::JumpIf(target) => {
                    let plan = plan.as_ref().context("jump without a control-flow plan")?;
                    wat.push_str(&format!("    ;; JumpIf to {}\n", target));
                    wat.push_str(&format!(
                        "    (if (call $pop_truthy) (then {}))\n",
                        plan.goto(*target)
                    ));
                }
                Instruction::JumpIfNot(target) => {
                    let plan = plan.as_ref().context("jump without a control-flow plan")?;
                    wat.push_str(&format!("    ;; JumpIfNot to {}\n", target));
                    wat.push_str(&format!(
                        "    (if (i32.eqz (call $pop_truthy)) (then {}))\n",
                        plan.goto(*target)
                    ));
                }
                Instruction::Call { name, num_args } => {
                    let (offset, len) = string_offsets
                        .get(name)
                        .context("missing string offset for call function name")?;
                    wat.push_str(&format!(
                        "    (call $call_func (i32.const {}) (i32.const {}) (i32.const {}))\n",
                        offset, len, num_args
                    ));
                }
                Instruction::CallTarget(target) => {
                    let plan = plan.as_ref().context("call without a control-flow plan")?;
                    wat.push_str(&format!("    ;; CallTarget {}\n", target));
                    if *target < plan.len {
                        // Return to the block after this instruction (the
                        // number of blocks, which leaves the loop, if none).
                        wat.push_str(&format!(
                            "    (call $push_return (i32.const {}))\n",
                            plan.block_of[index + 1]
                        ));
                    }
                    wat.push_str(&format!("    {}\n", plan.goto(*target)));
                }
                Instruction::Return => {
                    // To the caller; with no caller, the end of the program,
                    // which is the launcher when there is anything to launch.
                    // Whatever is on the value stack stays there.
                    let no_caller = match plan.as_ref() {
                        Some(p) if !p.launches.is_empty() => {
                            format!("(local.set $pc (i32.const {}))", p.blocks)
                        }
                        _ => "(br $exit)".to_string(),
                    };
                    wat.push_str("    ;; Return\n");
                    wat.push_str("    (local.set $pc (call $pop_return))\n");
                    wat.push_str(&format!(
                        "    (if (i32.lt_s (local.get $pc) (i32.const 0)) (then {}))\n",
                        no_caller
                    ));
                    wat.push_str("    (br $dispatch)\n");
                }

                // --- Stack-based DOM Operations ---
                Instruction::DefineElementFromStack { id } => {
                    wat.push_str(&format!(
                        "    (call $define_element_from_stack (i32.const {}))\n",
                        id
                    ));
                }
                Instruction::SetAttributeFromStack { id, key } => {
                    let (offset, len) = string_offsets
                        .get(key)
                        .context("missing string offset for stack attribute key")?;
                    wat.push_str(&format!("    (call $set_attribute_from_stack (i32.const {}) (i32.const {}) (i32.const {}))\n", id, offset, len));
                }
                Instruction::AddChildFromStack {
                    parent_id,
                    child_id,
                } => {
                    wat.push_str(&format!(
                        "    (call $add_child (i32.const {}) (i32.const {}))\n",
                        parent_id, child_id
                    ));
                }
                Instruction::EmitEventFromStack { name } => {
                    let (offset, len) = string_offsets
                        .get(name)
                        .context("missing string offset for stack event name")?;
                    wat.push_str(&format!(
                        "    (call $emit_event_from_stack (i32.const {}) (i32.const {}))\n",
                        offset, len
                    ));
                }
                Instruction::DefineTextFromStack => {
                    wat.push_str("    (call $define_text_from_stack)\n");
                }
                Instruction::DeclareStateFromStack { name } => {
                    let (offset, len) = string_offsets
                        .get(name)
                        .context("missing string offset for declare state name")?;
                    wat.push_str(&format!(
                        "    (call $declare_state_from_stack (i32.const {}) (i32.const {}))\n",
                        offset, len
                    ));
                }
                Instruction::UpdateStateFromStack { name } => {
                    let (offset, len) = string_offsets
                        .get(name)
                        .context("missing string offset for update state from stack name")?;
                    wat.push_str(&format!(
                        "    (call $update_state_from_stack (i32.const {}) (i32.const {}))\n",
                        offset, len
                    ));
                }
                Instruction::NavigateFromStack => {
                    wat.push_str("    (call $navigate_from_stack)\n");
                }
                Instruction::SearchFromStack => {
                    wat.push_str("    (call $search_from_stack)\n");
                }
                Instruction::StoreKnowledgeFromStack { tags } => {
                    let tags_json = serde_json::json!(tags).to_string();
                    if !string_offsets.contains_key(&tags_json) {
                        let len = tags_json.len() as u32;
                        string_offsets.insert(tags_json.clone(), (data_offset, len));
                        data_section.push_str(&format!(
                            "  (data (i32.const {}) \"{}\")\n",
                            data_offset,
                            escape_wat_string(&tags_json)
                        ));
                        data_offset += len + 1;
                    }
                    let (offset, len) = string_offsets
                        .get(&tags_json)
                        .context("missing string offset for store knowledge tags")?;
                    wat.push_str(&format!(
                        "    (call $store_knowledge_from_stack (i32.const {}) (i32.const {}))\n",
                        offset, len
                    ));
                }
                Instruction::QueryKnowledgeFromStack { tags, limit } => {
                    let tags_json = serde_json::json!(tags).to_string();
                    if !string_offsets.contains_key(&tags_json) {
                        let len = tags_json.len() as u32;
                        string_offsets.insert(tags_json.clone(), (data_offset, len));
                        data_section.push_str(&format!(
                            "  (data (i32.const {}) \"{}\")\n",
                            data_offset,
                            escape_wat_string(&tags_json)
                        ));
                        data_offset += len + 1;
                    }
                    let (offset, len) = string_offsets
                        .get(&tags_json)
                        .context("missing string offset for query knowledge tags")?;
                    wat.push_str(&format!("    (call $query_knowledge_from_stack (i32.const {}) (i32.const {}) (i32.const {}))\n", offset, len, limit));
                }
            }
        }

        if let Some(plan) = plan.as_ref().filter(|p| !p.launches.is_empty()) {
            // The launcher block, after the last instruction. Each entry runs
            // once, in order, as a call: `$stage` counts the calls made. A
            // call that is not the last returns to the launcher (block number
            // `blocks`); the last returns to the exit (one past the last
            // block). The event handler, when there is one, is first and gets
            // the payload as its argument.
            let blocks = plan.blocks;
            let count = plan.launches.len();
            wat.push_str("    end\n");
            wat.push_str("    ;; run the handler and render once each, then exit\n");
            wat.push_str(&format!(
                "    (if (i32.ge_u (local.get $stage) (i32.const {})) (then (br $exit)))\n",
                count
            ));
            for (stage, entry) in plan.launches.iter().enumerate() {
                let is_last = stage + 1 == count;
                let is_handler = handler.is_some() && stage == 0;
                wat.push_str(&format!(
                    "    (if (i32.eq (local.get $stage) (i32.const {})) (then\n",
                    stage
                ));
                wat.push_str(&format!(
                    "      (local.set $stage (i32.const {}))\n",
                    stage + 1
                ));
                if is_handler {
                    wat.push_str("      (call $push_event_payload)\n");
                }
                wat.push_str(&format!(
                    "      (call $push_return (i32.const {}))\n",
                    if is_last { blocks + 1 } else { blocks }
                ));
                wat.push_str(&format!("      (local.set $pc (i32.const {}))\n", entry));
                wat.push_str("      (br $dispatch)))\n");
            }
        }

        if plan.is_some() {
            // The last block falls out of the loop, and `$exit` ends the program.
            wat.push_str("    end ;; $dispatch\n");
            wat.push_str("    end ;; $exit\n");
        }

        // Return number of instructions executed: the program's length when
        // it is straight-line, else the count of the blocks that ran.
        if plan.is_some() {
            wat.push_str("    (local.get $steps)\n");
        } else {
            wat.push_str(&format!("    (i32.const {})\n", binary.instructions.len()));
        }
        wat.push_str("  )\n");
        wat.push_str(")\n");

        Ok(wat)
    }
}

fn escape_wat_string(s: &str) -> String {
    let mut result = String::new();
    for c in s.chars() {
        match c {
            '"' => result.push_str("\\\""),
            '\\' => result.push_str("\\\\"),
            '\n' => result.push_str("\\n"),
            '\r' => result.push_str("\\r"),
            '\t' => result.push_str("\\t"),
            c if c.is_ascii_control() => {
                result.push_str(&format!("\\{:02x}", c as u8));
            }
            _ => result.push(c),
        }
    }
    result
}

// =============================================================================
// WASM RUNTIME
// =============================================================================

/// WebAssembly runtime for executing HLB programs
pub struct WasmRuntime {
    engine: Engine,
    /// Dropping this stops the epoch ticker thread (its receiver sees the
    /// channel disconnect). `None` only while the runtime is being dropped.
    ticker_stop: Option<std::sync::mpsc::Sender<()>>,
    /// The epoch ticker thread, joined on drop.
    ticker: Option<std::thread::JoinHandle<()>>,
    /// Fuel units allocated to each `execute()` call. See
    /// [`DEFAULT_FUEL_BUDGET`] for the rationale.
    fuel_budget: u64,
    /// Wall-clock allowance of each `execute()` call. See
    /// [`DEFAULT_EXECUTION_DEADLINE`].
    deadline: Duration,
}

/// Per-execution fuel budget for untrusted HLS code. wasmtime charges
/// roughly one fuel unit per bytecode instruction, so 1B units bounds
/// a single `execute()` call to ~seconds of CPU on modern hardware
/// before it gets trapped. Bound is enforced even when the host
/// function side does no work — a tight `loop {}` inside HLS traps.
///
/// This is the **production default**. Trusted callers that need to
/// run long-running compute should construct `WasmRuntime` via
/// [`WasmRuntime::with_fuel`] with a higher (or `u64::MAX`) value.
pub const DEFAULT_FUEL_BUDGET: u64 = 1_000_000_000;

/// Hard cap on the number of linear-memory pages a single HLS program
/// can grow to. wasmtime pages are 64 KiB, so 256 pages = 16 MiB —
/// enough for non-trivial DOM trees, small enough that a hostile
/// program cannot exhaust host RAM before the fuel budget kicks in.
pub const DEFAULT_MAX_MEMORY_PAGES: usize = 256;

impl WasmRuntime {
    /// Create a new WASM runtime with the production-default sandbox
    /// limits: 1B fuel units per `execute()`, 16 MiB memory cap.
    pub fn new() -> Result<Self> {
        Self::with_fuel(DEFAULT_FUEL_BUDGET)
    }

    /// Create a new WASM runtime with a custom fuel budget. Use
    /// `u64::MAX` to opt out of metering entirely (NOT recommended for
    /// untrusted code).
    pub fn with_fuel(fuel_budget: u64) -> Result<Self> {
        let mut config = Config::new();
        config.wasm_bulk_memory(true);
        config.wasm_multi_value(true);
        // Sandbox controls — close the CPU-DoS vector for /api/sessions/
        // {id}/execute. consume_fuel is the wasmtime-recommended way to
        // bound an untrusted program's CPU. Epoch interruption adds the
        // wall-clock deadline for code that loops without a host call:
        // wasmtime checks the epoch at function entry and loop headers. A
        // program with a jump loops in the `$dispatch` loop, so the epoch is
        // what stops `Jump(0)`; a loop that makes host calls is also stopped
        // by the check in `charge_fuel` (see `DEFAULT_EXECUTION_DEADLINE`).
        config.consume_fuel(true);
        config.epoch_interruption(true);

        let engine = Engine::new(&config)?;

        // The ticker owns a clone of the engine (a handle to the same
        // engine) and ends when `ticker_stop` is dropped with the runtime.
        let (ticker_stop, stop_rx) = std::sync::mpsc::channel::<()>();
        let ticker_engine = engine.clone();
        let ticker = std::thread::Builder::new()
            .name("spine-wasm-epoch".to_string())
            .spawn(move || {
                // A timeout is a tick; a message or a disconnect is a stop.
                while let Err(std::sync::mpsc::RecvTimeoutError::Timeout) =
                    stop_rx.recv_timeout(EPOCH_TICK)
                {
                    ticker_engine.increment_epoch();
                }
            })
            .context("failed to start the epoch ticker thread")?;

        Ok(Self {
            engine,
            ticker_stop: Some(ticker_stop),
            ticker: Some(ticker),
            fuel_budget,
            deadline: DEFAULT_EXECUTION_DEADLINE,
        })
    }

    /// Use `deadline` as the wall-clock allowance of each `execute()` call
    /// instead of [`DEFAULT_EXECUTION_DEADLINE`]. A zero deadline refuses any
    /// program that makes a host call.
    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    /// Execute an HLB binary using WebAssembly.
    ///
    /// Work is bounded three ways: [`MAX_INSTRUCTIONS`] before anything
    /// is compiled, guest fuel plus per-call host fuel while it runs, and
    /// the host budgets ([`MAX_STACK_DEPTH`], [`MAX_VALUE_BYTES`],
    /// [`MAX_LIVE_BYTES`], [`MAX_ELEMENTS`], [`MAX_EVENTS`],
    /// [`MAX_ACTIONS`], [`MAX_CALL_ARGS`]). A program that exceeds one is
    /// stopped and an error naming the budget is returned.
    ///
    /// The guest also has a wall-clock deadline ([`DEFAULT_EXECUTION_DEADLINE`],
    /// or the one given to [`WasmRuntime::with_deadline`]), counted from the
    /// moment it starts and checked at each host call and, by epoch
    /// interruption, at each function entry and loop header (to within
    /// [`EPOCH_TICK`]); past it the run is stopped with a
    /// `host budget exceeded: deadline` error. One host call is not
    /// interrupted. Compiling (WAT build, parse, Cranelift) comes before the
    /// guest starts and is not covered by it; [`MAX_INSTRUCTIONS`] and
    /// [`MAX_STRING_DATA_BYTES`] bound it.
    pub fn execute(&self, binary: &SpineBinary) -> Result<WasmExecutionResult> {
        let compile_start = std::time::Instant::now();

        // Compile HLB to WAT (refuses an oversized program first)
        let wat = HlbToWatCompiler::compile(binary)?;

        // Parse WAT to WASM binary
        let wasm_bytes = wat::parse_str(&wat).context("Failed to parse WAT")?;

        self.run_wasm(&wasm_bytes, compile_start, None)
    }

    /// Run the program's top level as [`WasmRuntime::execute`] does, then call
    /// the event handler `handler` once with `payload` as its one argument,
    /// then run `render` once if it is exported. The handler's return value
    /// is discarded; the result `value` is the top-level `return`'s. As with
    /// `render`, the handler still runs after a top-level `return`.
    ///
    /// `handler` is the name an element's `on:EVENT` attribute carries. It
    /// must be a function the compiler marked as a handler (it exports an
    /// entry for it under `on:NAME` that takes the payload whatever the
    /// handler's own parameter count is); `render`, a name with no such entry
    /// and any other function are refused with `unknown event handler`
    /// before anything runs. A name that is not an identifier of at most
    /// [`MAX_EVENT_HANDLER_NAME_BYTES`] bytes (so none with `:` or the `on:`
    /// prefix) is refused the same way, without being looked up. The entry
    /// found must be the trampoline of the function exported under the
    /// handler's own name (`[Pop,] CallTarget, Pop, Return`), or the run is
    /// refused; a payload over [`MAX_VALUE_BYTES`] or [`MAX_VALUE_DEPTH`] is
    /// refused up front. So the entry called is always one the program
    /// exported for this, never an arbitrary instruction.
    ///
    /// Every budget of `execute` (fuel, deadline, call depth, live bytes, the
    /// payload's size as a value) covers the whole run. Nothing persists
    /// between runs: a handler's changes to globals are seen by `render` in
    /// this run only.
    pub fn execute_event(
        &self,
        binary: &SpineBinary,
        handler: &str,
        payload: serde_json::Value,
    ) -> Result<WasmExecutionResult> {
        let compile_start = std::time::Instant::now();

        // The name is checked before it is put into the export name, and
        // the payload before anything runs, so a refusal has no effect.
        let entry = if handler == "render" || !is_handler_name(handler) {
            None
        } else {
            binary
                .exported_functions
                .get(&format!("{EVENT_ENTRY_PREFIX}{handler}"))
                .copied()
        };
        let Some(entry) = entry else {
            anyhow::bail!("unknown event handler '{}'", shown_handler_name(handler));
        };
        // The entry must be the trampoline of the function exported under
        // the handler's own name, not any instruction a sender numbered.
        let target = binary.exported_functions.get(handler).copied();
        if target.is_none_or(|t| !is_event_trampoline(&binary.instructions, entry, t)) {
            anyhow::bail!(
                "event handler entry {entry} of '{}' is not a handler trampoline",
                shown_handler_name(handler)
            );
        }
        match value_size(&payload, 0) {
            Some(n) if n <= MAX_VALUE_BYTES => {}
            Some(n) => anyhow::bail!(
                "host budget exceeded: MAX_VALUE_BYTES (event payload of {n} bytes, limit {MAX_VALUE_BYTES})"
            ),
            None => anyhow::bail!(
                "host budget exceeded: MAX_VALUE_DEPTH (event payload nested deeper than {MAX_VALUE_DEPTH})"
            ),
        }

        let wat = HlbToWatCompiler::compile_launching(binary, Some(entry))?;
        let wasm_bytes = wat::parse_str(&wat).context("Failed to parse WAT")?;
        self.run_wasm(&wasm_bytes, compile_start, Some(payload))
    }

    /// Execute `binary` under strict capability confinement and optional
    /// deterministic output mode (`docs/spec/07-execution.md`, Stage 10).
    ///
    /// Before compiling, every capability declared in `binary.capabilities` must
    /// be listed in `allowed_capabilities`. After execution, every requested
    /// [`WasmAction`] is likewise checked against `allowed_capabilities` so no
    /// undeclared side effect can escape. When `deterministic` is true, wall-clock
    /// timings in [`WasmStats`] are zeroed so replays are bit-identical.
    pub fn execute_confined(
        &self,
        binary: &SpineBinary,
        allowed_capabilities: &[String],
        deterministic: bool,
    ) -> Result<WasmExecutionResult> {
        let allowed: HashSet<&str> = allowed_capabilities.iter().map(String::as_str).collect();
        for cap in &binary.capabilities {
            if !allowed.contains(cap.as_str()) {
                anyhow::bail!("capability confinement denied: `{cap}` is not granted");
            }
        }
        let result = self.execute(binary)?;
        for action in &result.actions {
            let needed = match action {
                WasmAction::Navigate(_) => "network",
                WasmAction::Search(_) => "search",
                WasmAction::StoreKnowledge { .. } | WasmAction::QueryKnowledge { .. } => "storage",
                WasmAction::Reason(_) => "reason",
            };
            if !allowed.contains(needed) {
                anyhow::bail!(
                    "capability confinement denied: action requires ungranted capability `{needed}`"
                );
            }
        }
        if deterministic {
            Ok(result.deterministic_copy())
        } else {
            Ok(result)
        }
    }

    /// Everything after the WAT is parsed: compile the module, set up the
    /// store with its limits, fuel and deadlines, and run the guest. Shared
    /// by `execute` and the test-only raw-WAT entry point so both go through
    /// the same setup. `payload` is the event payload of `execute_event`.
    fn run_wasm(
        &self,
        wasm_bytes: &[u8],
        compile_start: Instant,
        payload: Option<serde_json::Value>,
    ) -> Result<WasmExecutionResult> {
        let wasm_size = wasm_bytes.len();

        // Compile WASM module
        let module =
            Module::new(&self.engine, wasm_bytes).context("Failed to compile WASM module")?;

        let compile_time = compile_start.elapsed();

        // Create store with host state and the guest resource limits
        let host_state = Arc::new(Mutex::new(HostState {
            event_payload: payload,
            ..HostState::default()
        }));
        let limits = guest_limits();
        let mut store = Store::new(
            &self.engine,
            StoreData {
                host: host_state.clone(),
                limits,
                deadline: None,
            },
        );
        store.limiter(|data| &mut data.limits);
        // Charge the per-execution fuel budget. wasmtime traps with
        // `wasmtime::Trap::OutOfFuel` once the program consumes this
        // many bytecode units — bounds a tight loop inside HLS to a
        // sub-second of CPU. `set_fuel` only succeeds when `consume_fuel`
        // was enabled on the engine config (see `WasmRuntime::new`).
        store
            .set_fuel(self.fuel_budget)
            .context("failed to set fuel budget on WASM store")?;

        // Create linker with host functions
        let mut linker = Linker::new(&self.engine);

        // Define host functions
        Self::define_host_functions(&mut linker)?;

        // Instantiate module
        let instance = linker
            .instantiate(&mut store, &module)
            .context("Failed to instantiate WASM module")?;

        // Get execute function
        let execute_fn = instance
            .get_typed_func::<(), i32>(&mut store, "execute")
            .context("Failed to get execute function")?;

        // The deadline runs from here, not from the start of `execute`:
        // compiling is bounded by the instruction cap. A deadline too far
        // out to represent is no deadline.
        let exec_start = Instant::now();
        store.data_mut().deadline = exec_start
            .checked_add(self.deadline)
            .map(|at| (at, self.deadline));
        // The epoch deadline counts ticks from the engine's current epoch.
        // The behaviour at it is a trap (`Trap::Interrupt`); say so.
        store.set_epoch_deadline(epoch_ticks(self.deadline));
        store.epoch_deadline_trap();
        let call = execute_fn.call(&mut store, ());
        let exec_time = exec_start.elapsed();
        let instruction_count = match call {
            Ok(n) => n,
            Err(e) => {
                // A host budget trap reaches here as a generic wasm
                // trap; report the budget by name instead.
                let violation = host_state
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .violation
                    .clone();
                if let Some(msg) = violation {
                    anyhow::bail!("{msg}");
                }
                // The epoch deadline fired inside the guest (a loop with no
                // host call): report the same error as the host-call check.
                if e.downcast_ref::<Trap>() == Some(&Trap::Interrupt) {
                    let err = host_state
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .violate("deadline", deadline_detail(self.deadline));
                    return Err(err);
                }
                return Err(e.context("WASM execution failed"));
            }
        };

        // Real linear-memory size of the guest.
        let memory_used_bytes = instance
            .get_memory(&mut store, "memory")
            .map(|m| m.data_size(&store))
            .unwrap_or(0);

        // Extract results from host state
        let state = host_state.lock().unwrap_or_else(|p| p.into_inner());

        Ok(WasmExecutionResult {
            elements: state.elements.clone(),
            events: state.events.clone(),
            latent_streams: state.latent_streams.clone(),
            actions: state.actions.clone(),
            stats: WasmStats {
                compile_time_us: compile_time.as_micros() as u64,
                execution_time_us: exec_time.as_micros() as u64,
                wasm_size_bytes: wasm_size,
                memory_used_bytes,
                instructions_executed: instruction_count as usize,
            },
            value: state.result.clone(),
        })
    }

    /// Run a hand-written WAT module through the same path as `execute`
    /// after compilation. The generated guest has no loop, so tests that
    /// need one (the epoch deadline) use this.
    #[cfg(test)]
    fn execute_wat(&self, wat: &str) -> Result<WasmExecutionResult> {
        let wasm_bytes = wat::parse_str(wat).context("Failed to parse WAT")?;
        self.run_wasm(&wasm_bytes, Instant::now(), None)
    }

    /// Register the `env.*` host functions. Every one is fallible: a
    /// returned error traps the guest, which is how a host budget stops a
    /// program. Each charges [`HOST_CALL_FUEL`] plus the bytes it
    /// touches, and checks its budget before it allocates.
    fn define_host_functions(linker: &mut Linker<StoreData>) -> Result<()> {
        // define_element(id: i32, tag_ptr: i32, tag_len: i32)
        linker.func_wrap(
            "env",
            "define_element",
            |mut caller: Caller<'_, StoreData>,
             id: i32,
             tag_ptr: i32,
             tag_len: i32|
             -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let tag = read_guest_string(&mut caller, tag_ptr, tag_len)?;
                let mut state = host(&caller);
                state.define_element_for(id as u32, tag)?;
                state.instruction_count += 1;
                Ok(())
            },
        )?;

        // set_attribute(id: i32, key_ptr: i32, key_len: i32, val_ptr: i32, val_len: i32)
        linker.func_wrap(
            "env",
            "set_attribute",
            |mut caller: Caller<'_, StoreData>,
             id: i32,
             key_ptr: i32,
             key_len: i32,
             val_ptr: i32,
             val_len: i32|
             -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let key = read_guest_string(&mut caller, key_ptr, key_len)?;
                let value = read_guest_string(&mut caller, val_ptr, val_len)?;
                let scanned = host(&caller).elements.len() as u64;
                charge_fuel(&mut caller, scanned)?;
                let mut state = host(&caller);
                state.set_element_attribute(id as u32, key, value)?;
                state.instruction_count += 1;
                Ok(())
            },
        )?;

        // add_child(parent_id: i32, child_id: i32)
        linker.func_wrap(
            "env",
            "add_child",
            |mut caller: Caller<'_, StoreData>, parent_id: i32, child_id: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let scanned = host(&caller).elements.len() as u64;
                charge_fuel(&mut caller, scanned)?;
                let mut state = host(&caller);
                // Both ids are compile-time ids: each stands for its most
                // recent definition (see `HostState::element_ids`).
                let parent = state.resolve_element_id(parent_id as u32);
                let child = state.resolve_element_id(child_id as u32);
                if let Some(el) = state.elements.iter_mut().find(|e| e.id == child) {
                    el.parent_id = Some(parent);
                }
                state.instruction_count += 1;
                Ok(())
            },
        )?;

        // emit_event(name_ptr: i32, name_len: i32, payload_ptr: i32, payload_len: i32)
        linker.func_wrap(
            "env",
            "emit_event",
            |mut caller: Caller<'_, StoreData>,
             name_ptr: i32,
             name_len: i32,
             payload_ptr: i32,
             payload_len: i32|
             -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let name = read_guest_string(&mut caller, name_ptr, name_len)?;
                let payload_str = read_guest_string(&mut caller, payload_ptr, payload_len)?;
                let payload: serde_json::Value = serde_json::from_str(&payload_str)
                    .unwrap_or(serde_json::Value::String(payload_str));
                let mut state = host(&caller);
                state.add_event(WasmEvent { name, payload })?;
                state.instruction_count += 1;
                Ok(())
            },
        )?;

        // push_value(ptr: i32, len: i32)
        linker.func_wrap(
            "env",
            "push_value",
            |mut caller: Caller<'_, StoreData>, ptr: i32, len: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let s = read_guest_string(&mut caller, ptr, len)?;
                let val: serde_json::Value =
                    serde_json::from_str(&s).unwrap_or(serde_json::Value::String(s));
                host(&caller).push_val(val)
            },
        )?;

        // pop_value()
        linker.func_wrap(
            "env",
            "pop_value",
            |mut caller: Caller<'_, StoreData>| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                host(&caller).pop_val();
                Ok(())
            },
        )?;

        // load_var(ptr: i32, len: i32)
        linker.func_wrap(
            "env",
            "load_var",
            |mut caller: Caller<'_, StoreData>, ptr: i32, len: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let name = read_guest_string(&mut caller, ptr, len)?;
                let mut state = host(&caller);
                let val = state
                    .variables
                    .get(&name)
                    .cloned()
                    .unwrap_or(serde_json::Value::Null);
                state.push_val(val)
            },
        )?;

        // store_var(ptr: i32, len: i32)
        linker.func_wrap(
            "env",
            "store_var",
            |mut caller: Caller<'_, StoreData>, ptr: i32, len: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let name = read_guest_string(&mut caller, ptr, len)?;
                let mut state = host(&caller);
                if let Some(val) = state.pop_val() {
                    state.set_var(name, val)?;
                }
                Ok(())
            },
        )?;

        // load_local(ptr: i32, len: i32)
        linker.func_wrap(
            "env",
            "load_local",
            |mut caller: Caller<'_, StoreData>, ptr: i32, len: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let name = read_guest_string(&mut caller, ptr, len)?;
                let mut state = host(&caller);
                let val = state.get_local(&name)?;
                state.push_val(val)
            },
        )?;

        // store_local(ptr: i32, len: i32)
        linker.func_wrap(
            "env",
            "store_local",
            |mut caller: Caller<'_, StoreData>, ptr: i32, len: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let name = read_guest_string(&mut caller, ptr, len)?;
                let mut state = host(&caller);
                if let Some(val) = state.pop_val() {
                    state.set_local(name, val)?;
                }
                Ok(())
            },
        )?;

        // bin_op(op_code: i32)
        linker.func_wrap(
            "env",
            "bin_op",
            |mut caller: Caller<'_, StoreData>, op_code: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let mut state = host(&caller);
                let right = state.pop_val().unwrap_or(serde_json::Value::Null);
                let left = state.pop_val().unwrap_or(serde_json::Value::Null);

                // Arithmetic and comparison on JSON values; operands of a
                // type the operation does not take give null (or false).
                let res = match op_code {
                    0 => {
                        // Add
                        match (left, right) {
                            (serde_json::Value::Number(l), serde_json::Value::Number(r)) => {
                                serde_json::json!(
                                    l.as_f64().unwrap_or(0.0) + r.as_f64().unwrap_or(0.0)
                                )
                            }
                            (serde_json::Value::String(l), serde_json::Value::String(r)) => {
                                // Size is checked before the string is built.
                                let total = l.len().saturating_add(r.len());
                                if total > MAX_VALUE_BYTES {
                                    return Err(state.violate(
                                        "MAX_VALUE_BYTES",
                                        format!("string of {total} bytes, limit {MAX_VALUE_BYTES}"),
                                    ));
                                }
                                let mut s = String::with_capacity(total);
                                s.push_str(&l);
                                s.push_str(&r);
                                serde_json::Value::String(s)
                            }
                            _ => serde_json::Value::Null,
                        }
                    }
                    1 => {
                        // Sub
                        match (left, right) {
                            (serde_json::Value::Number(l), serde_json::Value::Number(r)) => {
                                serde_json::json!(
                                    l.as_f64().unwrap_or(0.0) - r.as_f64().unwrap_or(0.0)
                                )
                            }
                            _ => serde_json::Value::Null,
                        }
                    }
                    2 => {
                        // Mul
                        match (left, right) {
                            (serde_json::Value::Number(l), serde_json::Value::Number(r)) => {
                                serde_json::json!(
                                    l.as_f64().unwrap_or(0.0) * r.as_f64().unwrap_or(0.0)
                                )
                            }
                            _ => serde_json::Value::Null,
                        }
                    }
                    3 => {
                        // Div
                        match (left, right) {
                            (serde_json::Value::Number(l), serde_json::Value::Number(r)) => {
                                let r_val = r.as_f64().unwrap_or(0.0);
                                if r_val != 0.0 {
                                    serde_json::json!(l.as_f64().unwrap_or(0.0) / r_val)
                                } else {
                                    serde_json::Value::Null
                                }
                            }
                            _ => serde_json::Value::Null,
                        }
                    }
                    4 => {
                        // Mod: Rust's `%` on f64, as the compiler's constant
                        // folder does (the result has the sign of the left
                        // operand). A zero divisor gives null, as for Div.
                        match (left, right) {
                            (serde_json::Value::Number(l), serde_json::Value::Number(r)) => {
                                let r_val = r.as_f64().unwrap_or(0.0);
                                if r_val != 0.0 {
                                    serde_json::json!(l.as_f64().unwrap_or(0.0) % r_val)
                                } else {
                                    serde_json::Value::Null
                                }
                            }
                            _ => serde_json::Value::Null,
                        }
                    }
                    // Lt, Le, Gt, Ge: numbers only; anything else is false.
                    7 => serde_json::Value::Bool(
                        number_order(&left, &right).is_some_and(|o| o.is_lt()),
                    ),
                    8 => serde_json::Value::Bool(
                        number_order(&left, &right).is_some_and(|o| o.is_le()),
                    ),
                    9 => serde_json::Value::Bool(
                        number_order(&left, &right).is_some_and(|o| o.is_gt()),
                    ),
                    10 => serde_json::Value::Bool(
                        number_order(&left, &right).is_some_and(|o| o.is_ge()),
                    ),
                    5 => {
                        // Eq
                        serde_json::Value::Bool(left == right)
                    }
                    6 => {
                        // Ne
                        serde_json::Value::Bool(left != right)
                    }
                    11 => {
                        // And
                        match (left, right) {
                            (serde_json::Value::Bool(l), serde_json::Value::Bool(r)) => {
                                serde_json::Value::Bool(l && r)
                            }
                            _ => serde_json::Value::Bool(false),
                        }
                    }
                    12 => {
                        // Or
                        match (left, right) {
                            (serde_json::Value::Bool(l), serde_json::Value::Bool(r)) => {
                                serde_json::Value::Bool(l || r)
                            }
                            _ => serde_json::Value::Bool(false),
                        }
                    }
                    13 => {
                        // Concat. The rendered length is counted first so
                        // a doubling program is refused before it
                        // allocates.
                        match concat_len(&left, &right) {
                            Some(_) => serde_json::Value::String(format!(
                                "{}{}",
                                value_text(&left),
                                value_text(&right)
                            )),
                            None => {
                                return Err(state.violate(
                                    "MAX_VALUE_BYTES",
                                    format!("concatenation over {MAX_VALUE_BYTES} bytes"),
                                ));
                            }
                        }
                    }
                    _ => serde_json::Value::Null,
                };
                state.push_val(res)
            },
        )?;

        // define_element_from_stack(id: i32)
        linker.func_wrap(
            "env",
            "define_element_from_stack",
            |mut caller: Caller<'_, StoreData>, id: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let mut state = host(&caller);
                let tag = state.pop_str().unwrap_or_else(|| "div".to_string());
                state.define_element_for(id as u32, tag)
            },
        )?;

        // set_attribute_from_stack(id: i32, key_ptr: i32, key_len: i32)
        linker.func_wrap(
            "env",
            "set_attribute_from_stack",
            |mut caller: Caller<'_, StoreData>,
             id: i32,
             key_ptr: i32,
             key_len: i32|
             -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let key = read_guest_string(&mut caller, key_ptr, key_len)?;
                let scanned = host(&caller).elements.len() as u64;
                charge_fuel(&mut caller, scanned)?;
                let mut state = host(&caller);
                // A string is the attribute as it is; `to_string` on a JSON
                // string would wrap it in quotes (`"box"`). Anything else is
                // its JSON text.
                let val = state
                    .pop_val()
                    .map(|v| match v {
                        serde_json::Value::String(s) => s,
                        other => other.to_string(),
                    })
                    .unwrap_or_default();
                state.set_element_attribute(id as u32, key, val)
            },
        )?;

        // define_text_from_stack()
        linker.func_wrap(
            "env",
            "define_text_from_stack",
            |mut caller: Caller<'_, StoreData>| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let mut state = host(&caller);
                let text = state
                    .pop_val()
                    .map(|v| {
                        v.as_str()
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| v.to_string())
                    })
                    .unwrap_or_default();

                // A text node is an element with the tag "text" and its text in
                // the `content` attribute. Its id is
                // `len + 1000` when that is free, else a fresh id; nothing
                // refers to a text node by id, so it has no compile-time id.
                let wanted = state.elements.len() as u32 + 1000;
                let id = state.issue_element_id(wanted, false);
                state.add_element(WasmElement {
                    id,
                    tag: "text".to_string(),
                    attributes: [("content".to_string(), text)].into_iter().collect(),
                    parent_id: None,
                })
            },
        )?;

        // declare_state_from_stack(name_ptr: i32, name_len: i32)
        linker.func_wrap(
            "env",
            "declare_state_from_stack",
            |mut caller: Caller<'_, StoreData>, name_ptr: i32, name_len: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let name = read_guest_string(&mut caller, name_ptr, name_len)?;
                let mut state = host(&caller);
                if let Some(val) = state.pop_val() {
                    state.set_var(name, val)?;
                }
                Ok(())
            },
        )?;

        // update_state_from_stack(name_ptr: i32, name_len: i32)
        linker.func_wrap(
            "env",
            "update_state_from_stack",
            |mut caller: Caller<'_, StoreData>, name_ptr: i32, name_len: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let name = read_guest_string(&mut caller, name_ptr, name_len)?;
                let mut state = host(&caller);
                if let Some(val) = state.pop_val() {
                    state.set_var(name, val)?;
                }
                Ok(())
            },
        )?;

        // navigate_from_stack()
        linker.func_wrap(
            "env",
            "navigate_from_stack",
            |mut caller: Caller<'_, StoreData>| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let mut state = host(&caller);
                if let Some(url) = state.pop_str() {
                    state.add_action(WasmAction::Navigate(url))?;
                }
                Ok(())
            },
        )?;

        // search_from_stack()
        linker.func_wrap(
            "env",
            "search_from_stack",
            |mut caller: Caller<'_, StoreData>| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let mut state = host(&caller);
                if let Some(query) = state.pop_str() {
                    state.add_action(WasmAction::Search(query))?;
                }
                Ok(())
            },
        )?;

        // store_knowledge_from_stack(tags_ptr: i32, tags_len: i32)
        linker.func_wrap(
            "env",
            "store_knowledge_from_stack",
            |mut caller: Caller<'_, StoreData>, tags_ptr: i32, tags_len: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let tags_str = read_guest_string(&mut caller, tags_ptr, tags_len)?;
                let tags: Vec<String> = serde_json::from_str(&tags_str).unwrap_or_default();

                let mut state = host(&caller);
                let value = state.pop_val().unwrap_or(serde_json::Value::Null);
                let key = state.pop_str().unwrap_or_default();
                state.add_action(WasmAction::StoreKnowledge { key, value, tags })
            },
        )?;

        // query_knowledge_from_stack(tags_ptr: i32, tags_len: i32, limit: i32)
        linker.func_wrap(
            "env",
            "query_knowledge_from_stack",
            |mut caller: Caller<'_, StoreData>,
             tags_ptr: i32,
             tags_len: i32,
             limit: i32|
             -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let tags_str = read_guest_string(&mut caller, tags_ptr, tags_len)?;
                let tags: Vec<String> = serde_json::from_str(&tags_str).unwrap_or_default();

                let mut state = host(&caller);
                let query = state.pop_str().unwrap_or_default();
                state.add_action(WasmAction::QueryKnowledge {
                    query,
                    tags,
                    limit: limit.max(0) as usize,
                })
            },
        )?;

        // call_func(name_ptr: i32, name_len: i32, num_args: i32)
        linker.func_wrap(
            "env",
            "call_func",
            |mut caller: Caller<'_, StoreData>,
             name_ptr: i32,
             name_len: i32,
             num_args: i32|
             -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let name = read_guest_string(&mut caller, name_ptr, name_len)?;

                // The count is checked before anything is popped or
                // allocated: it is a guest-supplied i32.
                if num_args < 0 || num_args as usize > MAX_CALL_ARGS {
                    return Err(host(&caller).violate(
                        "MAX_CALL_ARGS",
                        format!("num_args {num_args}, limit {MAX_CALL_ARGS}"),
                    ));
                }
                charge_fuel(&mut caller, num_args as u64)?;

                // The arguments are popped once, here, into `args` in call
                // order (first argument first); a missing one is null. The
                // built-in then works from `args` alone and the call pushes
                // exactly one result.
                let mut state = host(&caller);
                let mut args = Vec::with_capacity(num_args as usize);
                for _ in 0..num_args {
                    args.push(state.pop_val().unwrap_or(serde_json::Value::Null));
                }
                args.reverse();

                let res = state.call_builtin(&name, args)?;
                state.push_val(res)
            },
        )?;

        // emit_event_from_stack(name_ptr: i32, name_len: i32)
        linker.func_wrap(
            "env",
            "emit_event_from_stack",
            |mut caller: Caller<'_, StoreData>, name_ptr: i32, name_len: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let name = read_guest_string(&mut caller, name_ptr, name_len)?;
                let mut state = host(&caller);
                let payload = state.pop_val().unwrap_or(serde_json::Value::Null);
                state.add_event(WasmEvent { name, payload })
            },
        )?;

        // unary_op(op_code: i32)
        linker.func_wrap(
            "env",
            "unary_op",
            |mut caller: Caller<'_, StoreData>, op_code: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let mut state = host(&caller);
                let val = state.pop_val().unwrap_or(serde_json::Value::Null);

                let res = match op_code {
                    0 => {
                        // Not
                        match val {
                            serde_json::Value::Bool(b) => serde_json::Value::Bool(!b),
                            _ => serde_json::Value::Bool(false),
                        }
                    }
                    1 => {
                        // Neg
                        match val {
                            serde_json::Value::Number(n) => {
                                serde_json::json!(-n.as_f64().unwrap_or(0.0))
                            }
                            _ => serde_json::Value::Null,
                        }
                    }
                    _ => serde_json::Value::Null,
                };
                state.push_val(res)
            },
        )?;

        // pop_truthy() -> i32: the condition of JumpIf / JumpIfNot
        linker.func_wrap(
            "env",
            "pop_truthy",
            |mut caller: Caller<'_, StoreData>| -> Result<i32> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let truthy = host(&caller).pop_truthy();
                Ok(i32::from(truthy))
            },
        )?;

        // push_return(block: i32): a CallTarget
        linker.func_wrap(
            "env",
            "push_return",
            |mut caller: Caller<'_, StoreData>, block: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                host(&caller).push_return(block)
            },
        )?;

        // pop_return() -> i32: a Return; -1 when there is no caller
        linker.func_wrap(
            "env",
            "pop_return",
            |mut caller: Caller<'_, StoreData>| -> Result<i32> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let mut state = host(&caller);
                let block = state.pop_return();
                if block < 0 {
                    state.take_result()?;
                }
                Ok(block)
            },
        )?;

        // push_event_payload(): the launcher, before it calls an event handler
        linker.func_wrap(
            "env",
            "push_event_payload",
            |mut caller: Caller<'_, StoreData>| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let mut state = host(&caller);
                let payload = state
                    .event_payload
                    .take()
                    .unwrap_or(serde_json::Value::Null);
                state.push_val(payload)
            },
        )?;

        // stream_latent(ptr: i32, len: i32)
        linker.func_wrap(
            "env",
            "stream_latent",
            |mut caller: Caller<'_, StoreData>, _ptr: i32, len: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                // `len` is a dimension count the guest supplies: check it
                // before the vector is allocated.
                if len < 0 || len as usize > MAX_LATENT_DIMS {
                    return Err(host(&caller).violate(
                        "MAX_LATENT_DIMS",
                        format!("latent vector of {len} dimensions, limit {MAX_LATENT_DIMS}"),
                    ));
                }
                charge_fuel(&mut caller, len as u64)?;
                let mut state = host(&caller);
                if state.latent_streams.len() >= MAX_LATENT_STREAMS {
                    return Err(state.violate(
                        "MAX_LATENT_STREAMS",
                        format!("more than {MAX_LATENT_STREAMS} latent vectors"),
                    ));
                }
                state.charge(RECORD_OVERHEAD + len as usize * std::mem::size_of::<f32>())?;
                state.latent_streams.push(vec![0.0f32; len as usize]);
                state.instruction_count += 1;
                Ok(())
            },
        )?;

        // morph_protocol(seed: i64)
        linker.func_wrap(
            "env",
            "morph_protocol",
            |mut caller: Caller<'_, StoreData>, _seed: i64| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                // Morphing would be handled by the protocol layer
                host(&caller).instruction_count += 1;
                Ok(())
            },
        )?;

        // inject_decoy(ptr: i32, len: i32)
        linker.func_wrap(
            "env",
            "inject_decoy",
            |mut caller: Caller<'_, StoreData>, _ptr: i32, _len: i32| -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                // Decoy injection would be handled by the protocol layer
                host(&caller).instruction_count += 1;
                Ok(())
            },
        )?;

        // declare_state(name_ptr: i32, name_len: i32, val_ptr: i32, val_len: i32)
        linker.func_wrap(
            "env",
            "declare_state",
            |mut caller: Caller<'_, StoreData>,
             name_ptr: i32,
             name_len: i32,
             val_ptr: i32,
             val_len: i32|
             -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let name = read_guest_string(&mut caller, name_ptr, name_len)?;
                let val_str = read_guest_string(&mut caller, val_ptr, val_len)?;
                let val: serde_json::Value =
                    serde_json::from_str(&val_str).unwrap_or(serde_json::Value::Null);

                let mut state = host(&caller);
                state.add_event(WasmEvent {
                    name: "state_declared".to_string(),
                    payload: serde_json::json!({ "name": name, "value": val }),
                })?;
                state.instruction_count += 1;
                Ok(())
            },
        )?;

        // update_state(name_ptr: i32, name_len: i32, val_ptr: i32, val_len: i32)
        linker.func_wrap(
            "env",
            "update_state",
            |mut caller: Caller<'_, StoreData>,
             name_ptr: i32,
             name_len: i32,
             val_ptr: i32,
             val_len: i32|
             -> Result<()> {
                charge_fuel(&mut caller, HOST_CALL_FUEL)?;
                let name = read_guest_string(&mut caller, name_ptr, name_len)?;
                let val_str = read_guest_string(&mut caller, val_ptr, val_len)?;
                let val: serde_json::Value =
                    serde_json::from_str(&val_str).unwrap_or(serde_json::Value::Null);

                let mut state = host(&caller);
                state.add_event(WasmEvent {
                    name: "state_updated".to_string(),
                    payload: serde_json::json!({ "name": name, "value": val }),
                })?;
                state.instruction_count += 1;
                Ok(())
            },
        )?;

        Ok(())
    }
}

impl Drop for WasmRuntime {
    fn drop(&mut self) {
        // Disconnect the channel so the ticker's wait ends at once, then wait
        // for it. A panic in the ticker is not worth propagating from drop.
        drop(self.ticker_stop.take());
        if let Some(ticker) = self.ticker.take() {
            let _ = ticker.join();
        }
    }
}

impl Default for WasmRuntime {
    fn default() -> Self {
        Self::new().expect("Failed to create WASM runtime")
    }
}

// =============================================================================
// TESTS
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn empty_binary(instructions: Vec<Instruction>) -> SpineBinary {
        SpineBinary {
            instructions,
            data: Vec::new(),
            render_start: 0,
            exported_functions: std::collections::BTreeMap::new(),
            capabilities: Vec::new(),
        }
    }

    #[test]
    fn a_string_of_the_program_cannot_add_instructions_to_the_guest() {
        let inject = "x\n    (loop $l (br $l))\n".to_string();
        let binary = empty_binary(vec![
            Instruction::DefineElement {
                id: 1,
                tag: inject.clone(),
            },
            Instruction::SetAttribute {
                id: 1,
                key: inject.clone(),
                value: inject,
            },
        ]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        // The string appears only escaped, on one line, in a data segment.
        assert!(wat.contains("loop $l"), "{wat}");
        for line in wat.lines().filter(|line| line.contains("loop $l")) {
            assert!(line.trim_start().starts_with("(data"), "{line}");
        }
    }

    #[test]
    fn test_compile_simple_hlb_to_wat() {
        let binary = empty_binary(vec![
            Instruction::DefineElement {
                id: 1,
                tag: "div".to_string(),
            },
            Instruction::SetAttribute {
                id: 1,
                key: "class".to_string(),
                value: "container".to_string(),
            },
        ]);

        let wat = HlbToWatCompiler::compile(&binary).unwrap();

        assert!(wat.contains("(module"));
        assert!(wat.contains("define_element"));
        assert!(wat.contains("set_attribute"));
        assert!(wat.contains("(export \"execute\")"));
    }

    #[test]
    fn test_wasm_execution() {
        let runtime = WasmRuntime::new().unwrap();

        let binary = empty_binary(vec![
            Instruction::DefineElement {
                id: 1,
                tag: "div".to_string(),
            },
            Instruction::DefineElement {
                id: 2,
                tag: "span".to_string(),
            },
            Instruction::AddChild {
                parent_id: 1,
                child_id: 2,
            },
            Instruction::SetAttribute {
                id: 2,
                key: "text".to_string(),
                value: "Hello".to_string(),
            },
        ]);

        let result = runtime.execute(&binary).unwrap();

        assert_eq!(result.elements.len(), 2);
        assert_eq!(result.stats.instructions_executed, 4);
    }

    #[test]
    fn test_wasm_events() {
        let runtime = WasmRuntime::new().unwrap();

        let binary = empty_binary(vec![Instruction::EmitEvent {
            name: "click".to_string(),
            payload: serde_json::json!({"id": 42}),
        }]);

        let result = runtime.execute(&binary).unwrap();

        assert_eq!(result.events.len(), 1);
        assert_eq!(result.events[0].name, "click");
    }

    #[test]
    fn test_escape_wat_string_basic() {
        assert_eq!(escape_wat_string("hello"), "hello");
        assert_eq!(escape_wat_string("hello world"), "hello world");
    }

    #[test]
    fn test_escape_wat_string_special_chars() {
        assert_eq!(escape_wat_string("say \"hi\""), "say \\\"hi\\\"");
        assert_eq!(escape_wat_string("back\\slash"), "back\\\\slash");
        assert_eq!(escape_wat_string("new\nline"), "new\\nline");
        assert_eq!(escape_wat_string("tab\there"), "tab\\there");
        assert_eq!(escape_wat_string("cr\rhere"), "cr\\rhere");
    }

    #[test]
    fn test_compile_empty_binary() {
        let binary = empty_binary(vec![]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("(module"));
        assert!(wat.contains("(i32.const 0)"));
        assert!(wat.contains("(export \"execute\")"));
    }

    #[test]
    fn test_execute_empty_binary() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(result.elements.len(), 0);
        assert_eq!(result.events.len(), 0);
        assert_eq!(result.actions.len(), 0);
        assert_eq!(result.stats.instructions_executed, 0);
    }

    /// REGRESSION GUARD — wasmtime's `consume_fuel` metering must be
    /// active. A runtime constructed with zero fuel must trap on the
    /// first instruction of any non-trivial HLS program. If this test
    /// ever passes the assertion in reverse (program completes), the
    /// CPU-DoS gate on `/api/sessions/{id}/execute` is gone and a
    /// tight loop inside HLS can hang the gateway.
    #[test]
    fn test_wasm_fuel_metering_is_active() {
        let runtime = WasmRuntime::with_fuel(0).unwrap();
        let binary = empty_binary(vec![
            Instruction::DefineElement {
                id: 1,
                tag: "div".to_string(),
            },
            Instruction::DefineElement {
                id: 2,
                tag: "span".to_string(),
            },
        ]);
        let err = runtime
            .execute(&binary)
            .expect_err("zero-fuel runtime should trap before completing any work");
        let msg = format!("{err:#}");
        assert!(
            msg.to_lowercase().contains("fuel")
                || msg.to_lowercase().contains("trap")
                || msg.to_lowercase().contains("interrupt"),
            "expected a fuel/trap error, got: {msg}"
        );
    }

    /// REGRESSION GUARD — the default fuel budget must be large enough
    /// to run real HLS programs. If this ever fails, the production
    /// default in `DEFAULT_FUEL_BUDGET` is too tight and legitimate
    /// callers will see spurious traps.
    #[test]
    fn test_default_fuel_budget_completes_normal_programs() {
        let runtime = WasmRuntime::new().unwrap();
        // A modestly-sized program — multiple host calls, state ops,
        // events. Representative of a real HLS render.
        let mut instructions: Vec<Instruction> = (0..50)
            .map(|i| Instruction::DefineElement {
                id: i,
                tag: format!("tag{i}"),
            })
            .collect();
        instructions.extend((0..50).map(|i| Instruction::SetAttribute {
            id: i,
            key: "class".to_string(),
            value: format!("c{i}"),
        }));
        let binary = empty_binary(instructions);
        let _ = runtime
            .execute(&binary)
            .expect("default fuel budget should complete a 100-instruction program");
    }

    #[test]
    fn test_compile_declare_state() {
        let binary = empty_binary(vec![Instruction::DeclareState {
            name: "counter".to_string(),
            initial_json: serde_json::json!(0),
        }]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("declare_state"));
        assert!(wat.contains("counter"));
    }

    #[test]
    fn test_compile_update_state() {
        let binary = empty_binary(vec![
            Instruction::DeclareState {
                name: "x".to_string(),
                initial_json: serde_json::json!(1),
            },
            Instruction::UpdateState {
                name: "x".to_string(),
                value_json: serde_json::json!(2),
            },
        ]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("update_state"));
    }

    #[test]
    fn test_execute_state_declaration() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![Instruction::DeclareState {
            name: "counter".to_string(),
            initial_json: serde_json::json!(42),
        }]);
        let result = runtime.execute(&binary).unwrap();
        // DeclareState emits a state_declared event
        assert!(result.events.iter().any(|e| e.name == "state_declared"));
    }

    #[test]
    fn test_compile_morph_protocol() {
        let binary = empty_binary(vec![Instruction::MorphProtocol { seed: 12345 }]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("morph_protocol"));
        assert!(wat.contains("12345"));
    }

    #[test]
    fn test_compile_stream_latent() {
        let binary = empty_binary(vec![Instruction::StreamLatent {
            vector: vec![1.0, 2.0, 3.0],
        }]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("stream_latent"));
        assert!(wat.contains("3")); // dimension count
    }

    #[test]
    fn test_compile_decoy() {
        let binary = empty_binary(vec![Instruction::Decoy {
            noise: vec![0.1, 0.2],
        }]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("inject_decoy"));
    }

    #[test]
    fn test_compile_push_pop() {
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!("hello")),
            Instruction::Pop,
        ]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("push_value"));
        assert!(wat.contains("pop_value"));
    }

    #[test]
    fn test_compile_load_store_var() {
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!(99)),
            Instruction::Store("x".to_string()),
            Instruction::Load("x".to_string()),
        ]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("store_var"));
        assert!(wat.contains("load_var"));
    }

    #[test]
    fn test_compile_binop() {
        use spine_protocol::ProtocolBinOp;
        let binary = empty_binary(vec![Instruction::BinOp(ProtocolBinOp::Add)]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("bin_op"));
    }

    #[test]
    fn test_compile_call() {
        let binary = empty_binary(vec![Instruction::Call {
            name: "my_func".to_string(),
            num_args: 2,
        }]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("call_func"));
        assert!(wat.contains("my_func"));
    }

    #[test]
    fn test_compile_navigate_from_stack() {
        let binary = empty_binary(vec![Instruction::NavigateFromStack]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("navigate_from_stack"));
    }

    #[test]
    fn test_knowledge_instructions_compile_to_a_module_that_parses() {
        // Both instructions call host functions and carry their tag list as
        // string data: the module must import the functions and hold the data.
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!("key")),
            Instruction::Push(serde_json::json!({"v": 1})),
            Instruction::StoreKnowledgeFromStack {
                tags: vec!["t".into()],
            },
            Instruction::Push(serde_json::json!("question")),
            Instruction::QueryKnowledgeFromStack {
                tags: vec!["u".into()],
                limit: 3,
            },
        ]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("$store_knowledge_from_stack (param i32 i32)"));
        assert!(wat.contains("$query_knowledge_from_stack (param i32 i32 i32)"));
        assert!(
            wat.matches("(data ").count() >= 5,
            "three pushed values and two tag lists"
        );
        wat::parse_str(&wat).expect("the module parses");
    }

    #[test]
    fn test_compile_search_from_stack() {
        let binary = empty_binary(vec![Instruction::SearchFromStack]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("search_from_stack"));
    }

    #[test]
    fn test_execute_multiple_elements() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::DefineElement {
                id: 1,
                tag: "html".to_string(),
            },
            Instruction::DefineElement {
                id: 2,
                tag: "head".to_string(),
            },
            Instruction::DefineElement {
                id: 3,
                tag: "body".to_string(),
            },
            Instruction::AddChild {
                parent_id: 1,
                child_id: 2,
            },
            Instruction::AddChild {
                parent_id: 1,
                child_id: 3,
            },
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(result.elements.len(), 3);
        assert_eq!(result.elements[0].tag, "html");
        assert_eq!(result.elements[1].tag, "head");
        assert_eq!(result.elements[2].tag, "body");
        assert_eq!(result.elements[1].parent_id, Some(1));
        assert_eq!(result.elements[2].parent_id, Some(1));
    }

    #[test]
    fn test_execute_multiple_events() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::EmitEvent {
                name: "load".to_string(),
                payload: serde_json::json!(null),
            },
            Instruction::EmitEvent {
                name: "ready".to_string(),
                payload: serde_json::json!({"status": "ok"}),
            },
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(result.events.len(), 2);
        assert_eq!(result.events[0].name, "load");
        assert_eq!(result.events[1].name, "ready");
    }

    #[test]
    fn test_execute_set_attribute_creates_attr() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::DefineElement {
                id: 1,
                tag: "div".to_string(),
            },
            Instruction::SetAttribute {
                id: 1,
                key: "class".to_string(),
                value: "main".to_string(),
            },
            Instruction::SetAttribute {
                id: 1,
                key: "id".to_string(),
                value: "root".to_string(),
            },
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(result.elements[0].attributes.get("class").unwrap(), "main");
        assert_eq!(result.elements[0].attributes.get("id").unwrap(), "root");
    }

    #[test]
    fn test_wasm_stats_populated() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![Instruction::DefineElement {
            id: 1,
            tag: "p".to_string(),
        }]);
        let result = runtime.execute(&binary).unwrap();
        assert!(result.stats.wasm_size_bytes > 0);
        assert_eq!(result.stats.memory_used_bytes, 65536);
        assert_eq!(result.stats.instructions_executed, 1);
    }

    #[test]
    fn test_wasm_runtime_default() {
        let runtime = WasmRuntime::default();
        let binary = empty_binary(vec![]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(result.stats.instructions_executed, 0);
    }

    #[test]
    fn test_wasm_action_variants() {
        // Just test that the enum variants serialize/deserialize correctly
        let actions = vec![
            WasmAction::Navigate("https://example.com".into()),
            WasmAction::Search("rust lang".into()),
            WasmAction::StoreKnowledge {
                key: "k".into(),
                value: serde_json::json!(1),
                tags: vec!["t".into()],
            },
            WasmAction::QueryKnowledge {
                query: "q".into(),
                tags: vec![],
                limit: 5,
            },
            WasmAction::Reason("why?".into()),
        ];
        for action in &actions {
            let json = serde_json::to_string(action).unwrap();
            let _: WasmAction = serde_json::from_str(&json).unwrap();
        }
    }

    #[test]
    fn test_wasm_execution_result_serialization() {
        let result = WasmExecutionResult {
            elements: vec![WasmElement {
                id: 1,
                tag: "div".into(),
                attributes: HashMap::new(),
                parent_id: None,
            }],
            events: vec![WasmEvent {
                name: "test".into(),
                payload: serde_json::json!(null),
            }],
            latent_streams: vec![vec![1.0, 2.0]],
            actions: vec![],
            stats: WasmStats::default(),
            value: serde_json::Value::Null,
        };
        let json = serde_json::to_string(&result).unwrap();
        let deser: WasmExecutionResult = serde_json::from_str(&json).unwrap();
        assert_eq!(deser.elements.len(), 1);
        assert_eq!(deser.events.len(), 1);
    }

    #[test]
    fn test_compile_add_child() {
        let binary = empty_binary(vec![
            Instruction::DefineElement {
                id: 10,
                tag: "ul".to_string(),
            },
            Instruction::DefineElement {
                id: 20,
                tag: "li".to_string(),
            },
            Instruction::AddChild {
                parent_id: 10,
                child_id: 20,
            },
        ]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("add_child"));
        assert!(wat.contains("i32.const 10"));
        assert!(wat.contains("i32.const 20"));
    }

    #[test]
    fn test_compile_instruction_count_return() {
        let binary = empty_binary(vec![
            Instruction::DefineElement {
                id: 1,
                tag: "a".to_string(),
            },
            Instruction::DefineElement {
                id: 2,
                tag: "b".to_string(),
            },
            Instruction::DefineElement {
                id: 3,
                tag: "c".to_string(),
            },
        ]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        // The function returns the instruction count as i32.const N
        assert!(wat.contains("(i32.const 3)"));
    }

    // --- Host budgets (see the MAX_* constants) -----------------------

    fn err_text(result: Result<WasmExecutionResult>) -> String {
        format!(
            "{:#}",
            result.expect_err("program should have been refused")
        )
    }

    /// `x = "a"`, then `rounds` times `x = x <op> x`.
    fn doubling_program(rounds: usize, op: spine_protocol::ProtocolBinOp) -> SpineBinary {
        let mut ins = vec![
            Instruction::Push(serde_json::json!("a")),
            Instruction::Store("x".to_string()),
        ];
        for _ in 0..rounds {
            ins.push(Instruction::Load("x".to_string()));
            ins.push(Instruction::Load("x".to_string()));
            ins.push(Instruction::BinOp(op));
            ins.push(Instruction::Store("x".to_string()));
        }
        empty_binary(ins)
    }

    #[test]
    fn test_doubling_concat_is_refused_quickly() {
        let runtime = WasmRuntime::new().unwrap();
        let start = std::time::Instant::now();
        // 40 rounds would ask for terabytes if unchecked.
        let msg =
            err_text(runtime.execute(&doubling_program(40, spine_protocol::ProtocolBinOp::Concat)));
        assert!(msg.contains("MAX_VALUE_BYTES"), "got: {msg}");
        assert!(start.elapsed() < std::time::Duration::from_secs(10));
    }

    #[test]
    fn test_doubling_string_add_is_refused() {
        let runtime = WasmRuntime::new().unwrap();
        let msg =
            err_text(runtime.execute(&doubling_program(40, spine_protocol::ProtocolBinOp::Add)));
        assert!(msg.contains("MAX_VALUE_BYTES"), "got: {msg}");
    }

    /// The content of the one text node a program made.
    fn only_text(result: &WasmExecutionResult) -> &str {
        assert_eq!(result.elements.len(), 1);
        result.elements[0].attributes["content"].as_str()
    }

    #[test]
    fn test_add_joins_two_strings() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!("a")),
            Instruction::Push(serde_json::json!("b")),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Add),
            Instruction::DefineTextFromStack,
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(only_text(&result), "ab");
    }

    /// A string and a number have no sum: null, as before strings could be
    /// added at all. Two numbers still add.
    #[test]
    fn test_add_of_a_string_and_a_number_is_null() {
        let runtime = WasmRuntime::new().unwrap();
        for (left, right) in [
            (serde_json::json!("a"), serde_json::json!(1.0)),
            (serde_json::json!(1.0), serde_json::json!("a")),
        ] {
            let binary = empty_binary(vec![
                Instruction::Push(left),
                Instruction::Push(right),
                Instruction::BinOp(spine_protocol::ProtocolBinOp::Add),
                Instruction::DefineTextFromStack,
            ]);
            let result = runtime.execute(&binary).unwrap();
            assert_eq!(only_text(&result), "null");
        }
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!(1.0)),
            Instruction::Push(serde_json::json!(2.0)),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Add),
            Instruction::DefineTextFromStack,
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(only_text(&result), "3.0");
    }

    /// `s = "a"; i = 0; while i < 40 { s = s + s; i = i + 1 }`: 40 doublings
    /// would be terabytes, so the loop ends in the size budget, not in memory.
    #[test]
    fn test_string_doubling_in_a_loop_hits_the_size_cap() {
        use spine_protocol::ProtocolBinOp::{Add, Lt};
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!("a")),
            Instruction::Store("s".to_string()),
            Instruction::Push(serde_json::json!(0.0)),
            Instruction::Store("i".to_string()),
            Instruction::Load("i".to_string()),
            Instruction::Push(serde_json::json!(40.0)),
            Instruction::BinOp(Lt),
            Instruction::JumpIfNot(17),
            Instruction::Load("s".to_string()),
            Instruction::Load("s".to_string()),
            Instruction::BinOp(Add),
            Instruction::Store("s".to_string()),
            Instruction::Load("i".to_string()),
            Instruction::Push(serde_json::json!(1.0)),
            Instruction::BinOp(Add),
            Instruction::Store("i".to_string()),
            Instruction::Jump(4),
            event("done"),
        ]);
        let msg = err_text(runtime.execute(&binary));
        assert!(msg.contains("MAX_VALUE_BYTES"), "got: {msg}");
    }

    /// `i = 0; while i < 2 { element p; element c; add c to p; i = i + 1 }`:
    /// the same compile-time ids are defined twice. The second `p` and `c` get
    /// fresh ids, and the second `AddChild` attaches the second `c` to the
    /// second `p`.
    #[test]
    fn test_an_element_defined_twice_gets_two_ids_and_its_own_parent() {
        use spine_protocol::ProtocolBinOp::{Add, Lt};
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!(0.0)),
            Instruction::Store("i".to_string()),
            Instruction::Load("i".to_string()),
            Instruction::Push(serde_json::json!(2.0)),
            Instruction::BinOp(Lt),
            Instruction::JumpIfNot(16),
            Instruction::DefineElement {
                id: 1,
                tag: "p".to_string(),
            },
            Instruction::DefineElement {
                id: 2,
                tag: "c".to_string(),
            },
            Instruction::AddChild {
                parent_id: 1,
                child_id: 2,
            },
            Instruction::Push(serde_json::json!("x")),
            Instruction::SetAttributeFromStack {
                id: 2,
                key: "k".to_string(),
            },
            Instruction::Load("i".to_string()),
            Instruction::Push(serde_json::json!(1.0)),
            Instruction::BinOp(Add),
            Instruction::Store("i".to_string()),
            Instruction::Jump(2),
            event("done"),
        ]);
        let result = runtime.execute(&binary).unwrap();
        let ids: Vec<u32> = result.elements.iter().map(|e| e.id).collect();
        assert_eq!(
            ids,
            [1, 2, FRESH_ELEMENT_ID_BASE, FRESH_ELEMENT_ID_BASE + 1]
        );
        let tags: Vec<&str> = result.elements.iter().map(|e| e.tag.as_str()).collect();
        assert_eq!(tags, ["p", "c", "p", "c"]);
        assert_eq!(result.elements[1].parent_id, Some(1));
        assert_eq!(result.elements[3].parent_id, Some(FRESH_ELEMENT_ID_BASE));
        // Each attribute went to the definition that was current when it ran.
        assert_eq!(result.elements[1].attributes["k"], "x");
        assert_eq!(result.elements[3].attributes["k"], "x");
        assert!(result.elements[0].attributes.is_empty());
        assert!(result.elements[2].attributes.is_empty());
    }

    /// A program that defines each element once gets the ids it names, and a
    /// top-level text gets `len + 1000`.
    #[test]
    fn test_elements_defined_once_keep_their_ids() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::DefineElement {
                id: 1,
                tag: "a".to_string(),
            },
            Instruction::DefineElement {
                id: 2,
                tag: "b".to_string(),
            },
            Instruction::AddChild {
                parent_id: 1,
                child_id: 2,
            },
            Instruction::Push(serde_json::json!("t")),
            Instruction::DefineTextFromStack,
        ]);
        let result = runtime.execute(&binary).unwrap();
        let ids: Vec<u32> = result.elements.iter().map(|e| e.id).collect();
        assert_eq!(ids, [1, 2, 1002]);
        assert_eq!(result.elements[1].parent_id, Some(1));
    }

    /// An id the program names that a top-level text already took is not
    /// handed out twice: the element gets a fresh id.
    #[test]
    fn test_a_named_id_taken_by_a_text_node_is_replaced() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!("t")),
            Instruction::DefineTextFromStack,
            Instruction::DefineElement {
                id: 1000,
                tag: "a".to_string(),
            },
            Instruction::DefineElement {
                id: 7,
                tag: "b".to_string(),
            },
            Instruction::AddChild {
                parent_id: 1000,
                child_id: 7,
            },
        ]);
        let result = runtime.execute(&binary).unwrap();
        let ids: Vec<u32> = result.elements.iter().map(|e| e.id).collect();
        assert_eq!(ids, [1000, FRESH_ELEMENT_ID_BASE, 7]);
        assert_eq!(result.elements[2].parent_id, Some(FRESH_ELEMENT_ID_BASE));
    }

    #[test]
    fn test_huge_num_args_is_refused() {
        let runtime = WasmRuntime::new().unwrap();
        for n in [MAX_CALL_ARGS + 1, 1_000_000_000, 2_000_000_000] {
            let binary = empty_binary(vec![Instruction::Call {
                name: "list".to_string(),
                num_args: n,
            }]);
            let msg = err_text(runtime.execute(&binary));
            assert!(msg.contains("MAX_CALL_ARGS"), "n={n}, got: {msg}");
        }
        // The cap itself is allowed.
        let binary = empty_binary(vec![Instruction::Call {
            name: "list".to_string(),
            num_args: MAX_CALL_ARGS,
        }]);
        runtime.execute(&binary).expect("num_args at the cap runs");
    }

    #[test]
    fn test_stack_depth_cap() {
        let runtime = WasmRuntime::new().unwrap();
        let push = |n: usize| {
            empty_binary(
                (0..n)
                    .map(|_| Instruction::Push(serde_json::json!(1)))
                    .collect(),
            )
        };
        runtime
            .execute(&push(MAX_STACK_DEPTH))
            .expect("a stack at the cap runs");
        let msg = err_text(runtime.execute(&push(MAX_STACK_DEPTH + 1)));
        assert!(msg.contains("MAX_STACK_DEPTH"), "got: {msg}");
    }

    #[test]
    fn test_value_bytes_cap() {
        let runtime = WasmRuntime::new().unwrap();
        let big = "z".repeat(MAX_VALUE_BYTES / 2 + 1000);
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!(big)),
            Instruction::Push(serde_json::json!(big)),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Add),
        ]);
        let msg = err_text(runtime.execute(&binary));
        assert!(msg.contains("MAX_VALUE_BYTES"), "got: {msg}");
    }

    #[test]
    fn test_live_bytes_cap() {
        let runtime = WasmRuntime::new().unwrap();
        // Each value is under the per-value cap; together they are not.
        let big = "z".repeat(50_000);
        let binary = empty_binary(
            (0..30)
                .map(|_| Instruction::Push(serde_json::json!(big)))
                .collect(),
        );
        let msg = err_text(runtime.execute(&binary));
        assert!(msg.contains("MAX_LIVE_BYTES"), "got: {msg}");
    }

    #[test]
    fn test_element_cap() {
        let runtime = WasmRuntime::new().unwrap();
        let make = |n: usize| {
            empty_binary(
                (0..n)
                    .map(|i| Instruction::DefineElement {
                        id: i as u32,
                        tag: "d".to_string(),
                    })
                    .collect(),
            )
        };
        let ok = runtime.execute(&make(MAX_ELEMENTS)).unwrap();
        assert_eq!(ok.elements.len(), MAX_ELEMENTS);
        let msg = err_text(runtime.execute(&make(MAX_ELEMENTS + 1)));
        assert!(msg.contains("MAX_ELEMENTS"), "got: {msg}");
    }

    #[test]
    fn test_event_cap() {
        let runtime = WasmRuntime::new().unwrap();
        let make = |n: usize| {
            empty_binary(
                (0..n)
                    .map(|_| Instruction::EmitEvent {
                        name: "e".to_string(),
                        payload: serde_json::json!(null),
                    })
                    .collect(),
            )
        };
        let ok = runtime.execute(&make(MAX_EVENTS)).unwrap();
        assert_eq!(ok.events.len(), MAX_EVENTS);
        let msg = err_text(runtime.execute(&make(MAX_EVENTS + 1)));
        assert!(msg.contains("MAX_EVENTS"), "got: {msg}");
    }

    #[test]
    fn test_action_cap() {
        let runtime = WasmRuntime::new().unwrap();
        let make = |n: usize| {
            let mut ins = Vec::new();
            for _ in 0..n {
                ins.push(Instruction::Push(serde_json::json!("https://example.com/")));
                ins.push(Instruction::NavigateFromStack);
            }
            empty_binary(ins)
        };
        let ok = runtime.execute(&make(MAX_ACTIONS)).unwrap();
        assert_eq!(ok.actions.len(), MAX_ACTIONS);
        let msg = err_text(runtime.execute(&make(MAX_ACTIONS + 1)));
        assert!(msg.contains("MAX_ACTIONS"), "got: {msg}");
    }

    #[test]
    fn test_latent_caps() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![Instruction::StreamLatent {
            vector: vec![0.0; MAX_LATENT_DIMS + 1],
        }]);
        let msg = err_text(runtime.execute(&binary));
        assert!(msg.contains("MAX_LATENT_DIMS"), "got: {msg}");

        let binary = empty_binary(
            (0..=MAX_LATENT_STREAMS)
                .map(|_| Instruction::StreamLatent { vector: vec![0.0] })
                .collect(),
        );
        let msg = err_text(runtime.execute(&binary));
        assert!(msg.contains("MAX_LATENT_STREAMS"), "got: {msg}");
    }

    #[test]
    fn test_instruction_count_cap() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![Instruction::Pop; MAX_INSTRUCTIONS + 1]);
        let msg = err_text(runtime.execute(&binary));
        assert!(msg.contains("MAX_INSTRUCTIONS"), "got: {msg}");
        // The compiler refuses it too, before building any WAT.
        assert!(HlbToWatCompiler::compile(&binary).is_err());
    }

    #[test]
    fn test_string_data_cap() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![Instruction::DefineElement {
            id: 1,
            tag: "a".repeat(MAX_STRING_DATA_BYTES + 1),
        }]);
        let msg = err_text(runtime.execute(&binary));
        assert!(msg.contains("MAX_STRING_DATA_BYTES"), "got: {msg}");
    }

    #[test]
    fn test_host_work_draws_on_fuel() {
        // Guest instructions alone are far under this budget; the host
        // calls are not.
        let runtime = WasmRuntime::with_fuel(5_000).unwrap();
        let binary = empty_binary(
            (0..200)
                .map(|i| Instruction::DefineElement {
                    id: i,
                    tag: "d".to_string(),
                })
                .collect(),
        );
        let msg = err_text(runtime.execute(&binary));
        assert!(msg.contains("host budget exceeded: fuel"), "got: {msg}");
    }

    fn small_program() -> SpineBinary {
        empty_binary(
            (0..20)
                .map(|i| Instruction::DefineElement {
                    id: i,
                    tag: "div".to_string(),
                })
                .collect(),
        )
    }

    #[test]
    fn test_zero_deadline_refuses_a_normal_program_by_name() {
        let runtime = WasmRuntime::new().unwrap().with_deadline(Duration::ZERO);
        let msg = err_text(runtime.execute(&small_program()));
        assert!(msg.contains("host budget exceeded: deadline"), "got: {msg}");
        assert!(msg.contains("wall-clock deadline"), "got: {msg}");
        assert!(msg.contains("0ns"), "the allowance is named: {msg}");
    }

    #[test]
    fn test_default_deadline_lets_a_normal_program_pass() {
        let runtime = WasmRuntime::new().unwrap();
        let result = runtime.execute(&small_program()).unwrap();
        assert_eq!(result.elements.len(), 20);
        // A deadline too large to add to the clock is no deadline.
        let unbounded = WasmRuntime::new().unwrap().with_deadline(Duration::MAX);
        let result = unbounded.execute(&small_program()).unwrap();
        assert_eq!(result.elements.len(), 20);
    }

    /// A loop with no host call never reaches the host-call check; the epoch
    /// deadline stops it and the error is the same one. Fuel still bounds the
    /// test if the epoch did not fire (the error then names fuel, not the
    /// deadline, and the assertion fails instead of hanging).
    #[test]
    fn test_epoch_deadline_stops_a_loop_with_no_host_call() {
        let runtime = WasmRuntime::new()
            .unwrap()
            .with_deadline(Duration::from_millis(200));
        let started = Instant::now();
        let msg = err_text(runtime.execute_wat(
            r#"(module
                 (memory (export "memory") 1)
                 (func (export "execute") (result i32)
                   (loop $l (br $l))
                   (i32.const 0)))"#,
        ));
        assert!(started.elapsed() < Duration::from_secs(5), "took too long");
        assert!(msg.contains("host budget exceeded: deadline"), "got: {msg}");
        assert!(msg.contains("wall-clock deadline"), "got: {msg}");
    }

    /// A run with no host call has nothing to check; it ends at once.
    #[test]
    fn test_zero_deadline_does_not_touch_a_program_without_host_calls() {
        let runtime = WasmRuntime::new().unwrap().with_deadline(Duration::ZERO);
        assert!(runtime.execute(&empty_binary(vec![])).is_ok());
    }

    /// The deadline is per execution, not per engine: many runs at once on
    /// one runtime do not interfere with each other.
    #[test]
    fn test_parallel_executions_on_one_runtime_all_pass() {
        let runtime = Arc::new(WasmRuntime::new().unwrap());
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let runtime = Arc::clone(&runtime);
                std::thread::spawn(move || {
                    (0..10)
                        .map(|_| runtime.execute(&small_program()).map(|r| r.elements.len()))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for handle in handles {
            for outcome in handle.join().unwrap() {
                assert_eq!(outcome.unwrap(), 20);
            }
        }
    }

    #[test]
    fn test_normal_stack_program_still_runs() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!("a")),
            Instruction::Push(serde_json::json!("b")),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Concat),
            Instruction::DefineTextFromStack,
            Instruction::Push(serde_json::json!("https://example.com/")),
            Instruction::NavigateFromStack,
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(result.elements.len(), 1);
        assert_eq!(result.actions.len(), 1);
    }

    // --- Control flow: Jump, JumpIf, JumpIfNot, CallTarget, Return ------

    fn event(name: &str) -> Instruction {
        Instruction::EmitEvent {
            name: name.to_string(),
            payload: serde_json::json!(null),
        }
    }

    fn event_names(result: &WasmExecutionResult) -> Vec<&str> {
        result.events.iter().map(|e| e.name.as_str()).collect()
    }

    /// `if cond { "then" } else { "else" }` then `"after"`, laid out as the
    /// HLS compiler lays it out: `cond; JumpIf(then); else; Jump(end); then`.
    fn if_program(cond: bool) -> SpineBinary {
        empty_binary(vec![
            Instruction::Push(serde_json::json!(cond)),
            Instruction::JumpIf(4),
            event("else"),
            Instruction::Jump(5),
            event("then"),
            event("after"),
        ])
    }

    #[test]
    fn test_if_true_runs_only_the_then_branch() {
        let runtime = WasmRuntime::new().unwrap();
        let result = runtime.execute(&if_program(true)).unwrap();
        assert_eq!(event_names(&result), ["then", "after"]);
    }

    #[test]
    fn test_if_false_runs_only_the_else_branch() {
        let runtime = WasmRuntime::new().unwrap();
        let result = runtime.execute(&if_program(false)).unwrap();
        assert_eq!(event_names(&result), ["else", "after"]);
    }

    #[test]
    fn test_jump_if_on_an_empty_stack_is_false() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![Instruction::JumpIf(2), event("fell"), event("after")]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(event_names(&result), ["fell", "after"]);
    }

    #[test]
    fn test_truthiness() {
        use serde_json::json;
        for v in [json!(false), json!(null), json!(0), json!(0.0), json!("")] {
            assert!(!is_truthy(&v), "{v} is false");
        }
        for v in [
            json!(true),
            json!(1),
            json!(-2.5),
            json!("a"),
            json!("false"),
            json!([]),
            json!({}),
        ] {
            assert!(is_truthy(&v), "{v} is true");
        }
    }

    /// `while i < 5 { "tick"; i = i + 1 }` then `"done"`, as the HLS compiler
    /// lays it out: `start: cond; JumpIfNot(end); body; Jump(start)`.
    #[test]
    fn test_while_runs_its_body_five_times() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!(0.0)),
            Instruction::Store("i".to_string()),
            Instruction::Load("i".to_string()),
            Instruction::Push(serde_json::json!(5.0)),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Lt),
            Instruction::JumpIfNot(12),
            event("tick"),
            Instruction::Load("i".to_string()),
            Instruction::Push(serde_json::json!(1.0)),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Add),
            Instruction::Store("i".to_string()),
            Instruction::Jump(2),
            event("done"),
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(
            event_names(&result),
            ["tick", "tick", "tick", "tick", "tick", "done"]
        );
    }

    /// The count of executed instructions follows the path taken: the program
    /// is 13 instructions, the loop runs its 4-instruction test 6 times and
    /// its 6-instruction body 5 times, plus the 2 before it and the last 1.
    #[test]
    fn test_instructions_executed_counts_a_loop_per_round() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!(0.0)),
            Instruction::Store("i".to_string()),
            Instruction::Load("i".to_string()),
            Instruction::Push(serde_json::json!(5.0)),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Lt),
            Instruction::JumpIfNot(12),
            event("tick"),
            Instruction::Load("i".to_string()),
            Instruction::Push(serde_json::json!(1.0)),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Add),
            Instruction::Store("i".to_string()),
            Instruction::Jump(2),
            event("done"),
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert!(result.stats.instructions_executed > binary.instructions.len());
        assert_eq!(result.stats.instructions_executed, 2 + 6 * 4 + 5 * 6 + 1);
    }

    /// An `if` runs fewer instructions than the program has when a branch is
    /// skipped: of 6, the true path runs 4 and the false path 5.
    #[test]
    fn test_instructions_executed_skips_a_branch_not_taken() {
        let runtime = WasmRuntime::new().unwrap();
        let taken = runtime.execute(&if_program(true)).unwrap();
        assert_eq!(taken.stats.instructions_executed, 4);
        let other = runtime.execute(&if_program(false)).unwrap();
        assert_eq!(other.stats.instructions_executed, 5);
    }

    /// A top-level `return` ends the run: what follows it is not counted.
    #[test]
    fn test_instructions_executed_stops_at_a_top_level_return() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![event("a"), Instruction::Return, event("b")]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(event_names(&result), ["a"]);
        assert_eq!(result.stats.instructions_executed, 2);
    }

    /// `fn f() { "body" }`, `f()`, `"mid"`, `f()`, `"end"`: the definition is
    /// `Jump(over); body; Return`, a call is `CallTarget(start)`.
    #[test]
    fn test_function_runs_at_each_call_and_not_at_its_definition() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::Jump(3),
            event("body"),
            Instruction::Return,
            Instruction::CallTarget(1),
            event("mid"),
            Instruction::CallTarget(1),
            event("end"),
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(event_names(&result), ["body", "mid", "body", "end"]);
    }

    #[test]
    fn test_nested_calls_return_to_their_own_callers() {
        let runtime = WasmRuntime::new().unwrap();
        // fn g() { "g" }; fn f() { "f_in"; g(); "f_out" }; f(); "main_after"
        let binary = empty_binary(vec![
            Instruction::Jump(7),
            event("f_in"),
            Instruction::CallTarget(5),
            event("f_out"),
            Instruction::Return,
            event("g"),
            Instruction::Return,
            Instruction::CallTarget(1),
            event("main_after"),
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(event_names(&result), ["f_in", "g", "f_out", "main_after"]);
    }

    #[test]
    fn test_return_at_top_level_ends_the_program() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![event("a"), Instruction::Return, event("b")]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(event_names(&result), ["a"]);
    }

    #[test]
    fn test_a_jump_to_the_end_of_the_program_exits() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![event("a"), Instruction::Jump(2)]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(event_names(&result), ["a"]);
    }

    #[test]
    fn test_infinite_loop_without_a_host_call_runs_out_of_fuel() {
        let runtime = WasmRuntime::with_fuel(1_000_000).unwrap();
        let started = Instant::now();
        let msg = err_text(runtime.execute(&empty_binary(vec![Instruction::Jump(0)])));
        assert!(started.elapsed() < Duration::from_secs(5), "took too long");
        assert!(msg.to_lowercase().contains("fuel"), "got: {msg}");
    }

    #[test]
    fn test_infinite_loop_with_host_calls_stops_at_the_deadline() {
        let runtime = WasmRuntime::new()
            .unwrap()
            .with_deadline(Duration::from_millis(200));
        let started = Instant::now();
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!(1)),
            Instruction::Pop,
            Instruction::Jump(0),
        ]);
        let msg = err_text(runtime.execute(&binary));
        assert!(started.elapsed() < Duration::from_secs(5), "took too long");
        assert!(msg.contains("host budget exceeded: deadline"), "got: {msg}");
    }

    #[test]
    fn test_unbounded_recursion_hits_the_call_depth_cap() {
        let runtime = WasmRuntime::new().unwrap();
        let msg = err_text(runtime.execute(&empty_binary(vec![Instruction::CallTarget(0)])));
        assert!(msg.contains("MAX_CALL_DEPTH"), "got: {msg}");
    }

    #[test]
    fn test_a_target_past_the_end_is_refused_when_compiling() {
        for binary in [
            empty_binary(vec![Instruction::Jump(2)]),
            empty_binary(vec![
                Instruction::Push(serde_json::json!(true)),
                Instruction::JumpIf(3),
            ]),
            empty_binary(vec![Instruction::JumpIfNot(9)]),
            empty_binary(vec![Instruction::CallTarget(2)]),
        ] {
            let err = HlbToWatCompiler::compile(&binary).expect_err("target past the end");
            assert!(format!("{err:#}").contains("past the end"), "got: {err:#}");
            assert!(WasmRuntime::new().unwrap().execute(&binary).is_err());
        }
    }

    /// `blocks` basic blocks: `Jump(1); Jump(2); ...; "end"`.
    fn jump_chain(blocks: usize) -> SpineBinary {
        let mut instructions: Vec<Instruction> =
            (0..blocks - 1).map(|i| Instruction::Jump(i + 1)).collect();
        instructions.push(event("end"));
        empty_binary(instructions)
    }

    /// This is the test that shows whether a function with this many nested
    /// `block`s is accepted by the `wat` parser and by wasmtime.
    #[test]
    fn test_a_program_of_max_basic_blocks_compiles_and_runs() {
        let runtime = WasmRuntime::new().unwrap();
        let result = runtime.execute(&jump_chain(MAX_BASIC_BLOCKS)).unwrap();
        assert_eq!(event_names(&result), ["end"]);
    }

    #[test]
    fn test_a_program_of_too_many_basic_blocks_is_refused() {
        let binary = jump_chain(MAX_BASIC_BLOCKS + 1);
        let err = HlbToWatCompiler::compile(&binary).expect_err("too many blocks");
        assert!(
            format!("{err:#}").contains("MAX_BASIC_BLOCKS"),
            "got: {err:#}"
        );
    }

    #[test]
    fn test_only_a_program_with_control_flow_gets_a_dispatch_loop() {
        let straight = HlbToWatCompiler::compile(&small_program()).unwrap();
        assert!(!straight.contains("$dispatch"), "{straight}");
        assert!(!straight.contains("br_table"), "{straight}");
        let branching = HlbToWatCompiler::compile(&if_program(true)).unwrap();
        assert!(branching.contains("loop $dispatch"), "{branching}");
        assert!(branching.contains("br_table"), "{branching}");
    }

    #[test]
    fn test_guest_memory_limit() {
        // The limiter the runtime installs refuses growth past
        // DEFAULT_MAX_MEMORY_PAGES.
        let engine = Engine::default();
        let wasm = wat::parse_str(
            r#"(module
                 (memory (export "memory") 1)
                 (func (export "grow") (param i32) (result i32)
                   (memory.grow (local.get 0))))"#,
        )
        .unwrap();
        let module = Module::new(&engine, &wasm).unwrap();
        let mut store = Store::new(
            &engine,
            StoreData {
                host: Arc::new(Mutex::new(HostState::default())),
                limits: guest_limits(),
                deadline: None,
            },
        );
        store.limiter(|data| &mut data.limits);
        let instance = Linker::<StoreData>::new(&engine)
            .instantiate(&mut store, &module)
            .unwrap();
        let grow = instance
            .get_typed_func::<i32, i32>(&mut store, "grow")
            .unwrap();
        // One page now; growing by the whole cap would pass it.
        assert_eq!(
            grow.call(&mut store, DEFAULT_MAX_MEMORY_PAGES as i32)
                .unwrap(),
            -1
        );
        // Growing to exactly the cap is allowed (returns the old size).
        assert_eq!(
            grow.call(&mut store, DEFAULT_MAX_MEMORY_PAGES as i32 - 1)
                .unwrap(),
            1
        );
    }

    // --- Calls that carry values, and `render` ---------------------------

    fn num(n: f64) -> Instruction {
        Instruction::Push(serde_json::json!(n))
    }

    fn var(op: fn(String) -> Instruction, name: &str) -> Instruction {
        op(name.to_string())
    }

    /// The numbers shown by the `text` elements of a run, in order.
    fn text_numbers(result: &WasmExecutionResult) -> Vec<f64> {
        result
            .elements
            .iter()
            .filter(|e| e.tag == "text")
            .map(|e| e.attributes["content"].parse::<f64>().unwrap())
            .collect()
    }

    /// `fn sub(a, b) { return a - b }`, `let r = sub(10, 4)`, `text r`, laid
    /// out as the HLS compiler does: the parameters are stored in reverse
    /// order, and the result is left on the stack for the caller.
    #[test]
    fn test_arguments_reach_the_parameters_and_the_result_reaches_the_caller() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::Jump(7),
            var(Instruction::Store, "b"),
            var(Instruction::Store, "a"),
            var(Instruction::Load, "a"),
            var(Instruction::Load, "b"),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Sub),
            Instruction::Return,
            num(10.0),
            num(4.0),
            Instruction::CallTarget(1),
            var(Instruction::Store, "r"),
            var(Instruction::Load, "r"),
            Instruction::DefineTextFromStack,
            // The parameters are ordinary variables: they outlive the call.
            var(Instruction::Load, "a"),
            Instruction::DefineTextFromStack,
            var(Instruction::Load, "b"),
            Instruction::DefineTextFromStack,
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(text_numbers(&result), [6.0, 10.0, 4.0]);
    }

    /// `for 2,000 i { f(i) }` with `f` as a call statement: the call leaves a
    /// value and the `Pop` after it takes it, so the value stack does not
    /// grow. `pop` false replaces the `Pop` by a jump to the next
    /// instruction.
    fn call_statement_loop(pop: bool) -> SpineBinary {
        empty_binary(vec![
            // fn f(x) { return x + 1 }
            Instruction::Jump(6),
            var(Instruction::Store, "x"),
            var(Instruction::Load, "x"),
            num(1.0),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Add),
            Instruction::Return,
            // i = 0
            num(0.0),
            var(Instruction::Store, "i"),
            // while i < 2000 {
            var(Instruction::Load, "i"),
            num(2000.0),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Lt),
            Instruction::JumpIfNot(20),
            //   f(i)
            var(Instruction::Load, "i"),
            Instruction::CallTarget(1),
            if pop {
                Instruction::Pop
            } else {
                Instruction::Jump(15)
            },
            //   i = i + 1
            var(Instruction::Load, "i"),
            num(1.0),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Add),
            var(Instruction::Store, "i"),
            Instruction::Jump(8),
            // }
            event("done"),
        ])
    }

    #[test]
    fn test_a_call_statement_leaves_the_stack_as_it_found_it() {
        let runtime = WasmRuntime::new().unwrap();
        let result = runtime.execute(&call_statement_loop(true)).unwrap();
        assert_eq!(event_names(&result), ["done"]);
    }

    /// The same loop without the `Pop` is what the cap is for.
    #[test]
    fn test_without_the_pop_the_same_loop_hits_the_stack_cap() {
        let runtime = WasmRuntime::new().unwrap();
        let msg = err_text(runtime.execute(&call_statement_loop(false)));
        assert!(msg.contains("MAX_STACK_DEPTH"), "got: {msg}");
    }

    /// `fn render() { "rendered" }` after a top level that says "top": the
    /// export runs once, after the top level, as a call.
    fn render_binary(instructions: Vec<Instruction>, entry: usize) -> SpineBinary {
        let mut binary = empty_binary(instructions);
        binary
            .exported_functions
            .insert("render".to_string(), entry);
        binary
    }

    #[test]
    fn test_render_runs_once_after_the_top_level() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = render_binary(
            vec![
                Instruction::Jump(7),
                // fn render() { element Root { text 7 } }
                Instruction::DefineElement {
                    id: 1,
                    tag: "Root".to_string(),
                },
                event("rendered"),
                num(7.0),
                Instruction::DefineTextFromStack,
                Instruction::Push(serde_json::Value::Null),
                Instruction::Return,
                event("top"),
            ],
            1,
        );
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(event_names(&result), ["top", "rendered"]);
        let tags: Vec<&str> = result.elements.iter().map(|e| e.tag.as_str()).collect();
        assert_eq!(tags, ["Root", "text"]);
        assert_eq!(text_numbers(&result), [7.0]);
    }

    /// A top-level `Return` with a value on the stack ends the top level
    /// and nothing else: `render` still runs.
    #[test]
    fn test_a_top_level_return_with_a_value_is_harmless_and_render_still_runs() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = render_binary(
            vec![
                Instruction::Jump(3),
                event("rendered"),
                Instruction::Return,
                num(1.0),
                Instruction::Return,
                event("never"),
            ],
            1,
        );
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(event_names(&result), ["rendered"]);
    }

    #[test]
    fn test_a_top_level_return_with_a_value_and_no_render_ends_the_program() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            event("a"),
            num(1.0),
            Instruction::Return,
            event("never"),
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(event_names(&result), ["a"]);
        assert_eq!(result.value.as_f64(), Some(1.0));
    }

    /// The result is taken when the top level returns, before `render` runs;
    /// what `render` leaves on the stack does not replace it.
    #[test]
    fn test_the_result_is_taken_before_render_runs() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = render_binary(
            vec![
                Instruction::Jump(4),
                event("rendered"),
                num(99.0),
                Instruction::Return,
                num(1.0),
                Instruction::Return,
                event("never"),
            ],
            1,
        );
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(event_names(&result), ["rendered"]);
        assert_eq!(result.value.as_f64(), Some(1.0));
    }

    #[test]
    fn test_the_result_is_null_without_a_top_level_return_value() {
        let runtime = WasmRuntime::new().unwrap();
        let result = runtime.execute(&empty_binary(vec![event("a")])).unwrap();
        assert!(result.value.is_null());
        // A bare top-level `Return` leaves nothing on the stack.
        let result = runtime
            .execute(&empty_binary(vec![event("a"), Instruction::Return]))
            .unwrap();
        assert!(result.value.is_null());
        // `render` leaving a value is not a result.
        let binary = render_binary(
            vec![
                Instruction::Jump(4),
                event("rendered"),
                num(99.0),
                Instruction::Return,
                event("top"),
            ],
            1,
        );
        let result = runtime.execute(&binary).unwrap();
        assert!(result.value.is_null());
    }

    /// `Concat` joins the text `str` gives, so a string has no quotes round it.
    #[test]
    fn test_concat_converts_both_sides_like_str() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!("n=")),
            Instruction::Push(serde_json::json!(1.0)),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Concat),
            Instruction::Push(serde_json::json!("!")),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Concat),
            Instruction::DefineTextFromStack,
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(only_text(&result), "n=1!");
    }

    /// A `render` that jumps to the end of the program does not run again.
    #[test]
    fn test_render_is_run_only_once_whatever_it_does() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = render_binary(
            vec![
                Instruction::Jump(3),
                event("rendered"),
                Instruction::Jump(4),
                event("top"),
            ],
            1,
        );
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(event_names(&result), ["top", "rendered"]);
    }

    /// A program that exports `render` but has nothing else to branch on
    /// still gets a dispatch loop; one without the export does not.
    #[test]
    fn test_render_gives_a_straight_line_program_a_dispatch_loop() {
        let with = HlbToWatCompiler::compile(&render_binary(
            vec![event("a"), event("b"), Instruction::Return],
            1,
        ))
        .unwrap();
        assert!(with.contains("loop $dispatch"), "{with}");
        let without =
            HlbToWatCompiler::compile(&empty_binary(vec![event("a"), event("b")])).unwrap();
        assert!(!without.contains("$dispatch"), "{without}");
    }

    #[test]
    fn test_a_render_export_out_of_range_is_refused() {
        for entry in [2, 3, 1_000_000] {
            let binary = render_binary(vec![event("a"), event("b")], entry);
            let err = HlbToWatCompiler::compile(&binary).expect_err("entry past the end");
            let msg = format!("{err:#}");
            assert!(msg.contains("render entry"), "got: {msg}");
            assert!(msg.contains("past the end"), "got: {msg}");
            assert!(WasmRuntime::new().unwrap().execute(&binary).is_err());
        }
    }

    /// `render_start` is not the signal: a binary with only that field set
    /// runs as it always did.
    #[test]
    fn test_render_start_alone_runs_nothing_extra() {
        let runtime = WasmRuntime::new().unwrap();
        let mut binary = empty_binary(vec![
            Instruction::Jump(3),
            event("body"),
            Instruction::Return,
            event("top"),
        ]);
        binary.render_start = 1;
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(event_names(&result), ["top"]);
    }

    // --- Event handlers: `execute_event` -----------------------------------

    /// `fn h(ev) { text ev; emit "handled" }`, `fn render() { emit
    /// "rendered" }` and a top level that emits "top", with the trampoline
    /// the HLS compiler writes for `h` exported as `on:h`.
    fn event_binary(zero_params: bool) -> SpineBinary {
        let handler_body = if zero_params {
            vec![event("handled"), push(serde_json::Value::Null)]
        } else {
            vec![
                var(Instruction::StoreLocal, "ev"),
                var(Instruction::LoadLocal, "ev"),
                Instruction::DefineTextFromStack,
                event("handled"),
                push(serde_json::Value::Null),
            ]
        };
        let mut instructions = vec![Instruction::Jump(0)];
        let body = instructions.len();
        instructions.extend(handler_body);
        instructions.push(Instruction::Return);
        let entry = instructions.len();
        if zero_params {
            instructions.push(Instruction::Pop);
        }
        instructions.push(Instruction::CallTarget(body));
        instructions.push(Instruction::Pop);
        instructions.push(Instruction::Return);
        let render = instructions.len();
        instructions.extend([
            event("rendered"),
            push(serde_json::Value::Null),
            Instruction::Return,
        ]);
        let top = instructions.len();
        instructions[0] = Instruction::Jump(top);
        instructions.push(event("top"));
        let mut binary = render_binary(instructions, render);
        binary.exported_functions.insert("on:h".to_string(), entry);
        binary.exported_functions.insert("h".to_string(), body);
        binary
    }

    #[test]
    fn test_execute_event_runs_top_level_then_handler_then_render() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = event_binary(false);
        let result = runtime
            .execute_event(&binary, "h", serde_json::json!(5.0))
            .unwrap();
        assert_eq!(event_names(&result), ["top", "handled", "rendered"]);
        assert_eq!(text_numbers(&result), [5.0]);
        // `execute` runs no handler.
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(event_names(&result), ["top", "rendered"]);
    }

    #[test]
    fn test_a_handler_without_a_parameter_gets_no_payload() {
        let runtime = WasmRuntime::new().unwrap();
        let result = runtime
            .execute_event(&event_binary(true), "h", serde_json::json!({"a": 1}))
            .unwrap();
        assert_eq!(event_names(&result), ["top", "handled", "rendered"]);
        assert!(result.elements.is_empty());
    }

    #[test]
    fn test_execute_event_without_render_runs_the_handler_last() {
        let runtime = WasmRuntime::new().unwrap();
        let mut binary = event_binary(false);
        binary.exported_functions.remove("render");
        let result = runtime
            .execute_event(&binary, "h", serde_json::json!(1.0))
            .unwrap();
        assert_eq!(event_names(&result), ["top", "handled"]);
    }

    #[test]
    fn test_the_handler_runs_after_a_top_level_return_and_the_value_is_kept() {
        let runtime = WasmRuntime::new().unwrap();
        let mut binary = event_binary(false);
        // `return 7` as the top level.
        binary.instructions.push(num(7.0));
        binary.instructions.push(Instruction::Return);
        let result = runtime
            .execute_event(&binary, "h", serde_json::json!(2.0))
            .unwrap();
        assert_eq!(event_names(&result), ["top", "handled", "rendered"]);
        assert_eq!(result.value.as_f64(), Some(7.0));
    }

    #[test]
    fn test_only_a_handler_entry_can_be_dispatched() {
        let runtime = WasmRuntime::new().unwrap();
        let mut binary = event_binary(false);
        binary.exported_functions.insert("on:render".to_string(), 1);
        for name in ["nope", "render", "h2", "on:h", ""] {
            let msg = err_text(runtime.execute_event(&binary, name, serde_json::Value::Null));
            assert!(
                msg.contains(&format!("unknown event handler '{name}'")),
                "got: {msg}"
            );
        }
        // `h` is exported, but only `on:h` is a handler entry.
        binary.exported_functions.remove("on:h");
        let msg = err_text(runtime.execute_event(&binary, "h", serde_json::Value::Null));
        assert!(msg.contains("unknown event handler 'h'"), "got: {msg}");
    }

    #[test]
    fn test_a_handler_entry_past_the_end_is_refused() {
        let runtime = WasmRuntime::new().unwrap();
        let mut binary = event_binary(false);
        let past = binary.instructions.len();
        binary.exported_functions.insert("on:h".to_string(), past);
        let msg = err_text(runtime.execute_event(&binary, "h", serde_json::Value::Null));
        assert!(msg.contains("event handler entry"), "got: {msg}");
    }

    #[test]
    fn test_handler_names_of_a_wrong_shape_are_refused() {
        let runtime = WasmRuntime::new().unwrap();
        let mut binary = event_binary(false);
        // Even with these exported, no handler string can reach them.
        binary.exported_functions.insert("on:on:h".to_string(), 1);
        binary.exported_functions.insert("on:h h".to_string(), 1);
        binary.exported_functions.insert("on:h\n".to_string(), 1);
        let long = "h".repeat(MAX_EVENT_HANDLER_NAME_BYTES + 1);
        for name in [
            "on:h",
            "on:on:h",
            "h h",
            "h\n",
            "h:",
            "h/../render",
            long.as_str(),
        ] {
            let msg = err_text(runtime.execute_event(&binary, name, serde_json::Value::Null));
            assert!(msg.contains("unknown event handler"), "{name:?}: {msg}");
            assert!(msg.len() < 200, "the name is echoed cut short: {msg}");
        }
        assert!(runtime
            .execute_event(&binary, "h", serde_json::Value::Null)
            .is_ok());
    }

    #[test]
    fn test_an_exported_on_entry_that_is_not_a_trampoline_is_refused() {
        let runtime = WasmRuntime::new().unwrap();
        let mut binary = event_binary(false);
        // `on:h` pointed at the handler's body, at the top level, at render
        // and at a call of another function: none is the trampoline of `h`.
        let body = binary.exported_functions["h"];
        let render = binary.exported_functions["render"];
        let top = binary.instructions.len() - 1;
        for entry in [body, render, top, 0] {
            binary.exported_functions.insert("on:h".to_string(), entry);
            let msg = err_text(runtime.execute_event(&binary, "h", serde_json::Value::Null));
            assert!(msg.contains("not a handler trampoline"), "{entry}: {msg}");
        }
        // The right entry, with `h` exported as another function.
        let good = event_binary(false);
        let mut binary = good.clone();
        binary
            .exported_functions
            .insert("h".to_string(), good.exported_functions["render"]);
        let msg = err_text(runtime.execute_event(&binary, "h", serde_json::Value::Null));
        assert!(msg.contains("not a handler trampoline"), "{msg}");
    }

    #[test]
    fn test_a_handler_cannot_run_a_non_event_export() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = event_binary(false);
        let result = runtime
            .execute_event(&binary, "h", serde_json::Value::Null)
            .unwrap();
        // The top level, the handler and `render` ran; nothing else did.
        assert_eq!(event_names(&result), ["top", "handled", "rendered"]);
        // `h` is exported, but not as a handler.
        let msg = err_text(runtime.execute_event(&binary, "render", serde_json::Value::Null));
        assert!(msg.contains("unknown event handler 'render'"), "{msg}");
    }

    #[test]
    fn test_an_oversized_or_too_deep_payload_is_refused_before_anything_runs() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = event_binary(false);
        let big = serde_json::Value::String("x".repeat(MAX_VALUE_BYTES + 1));
        let msg = err_text(runtime.execute_event(&binary, "h", big));
        assert!(msg.contains("event payload of"), "{msg}");
        let mut deep = serde_json::Value::Null;
        for _ in 0..(MAX_VALUE_DEPTH + 2) {
            deep = serde_json::json!([deep]);
        }
        let msg = err_text(runtime.execute_event(&binary, "h", deep));
        assert!(msg.contains("MAX_VALUE_DEPTH"), "{msg}");
    }

    /// A handler that loops forever is stopped by fuel, and the budget is
    /// the run's, not each phase's.
    #[test]
    fn test_a_looping_handler_is_stopped_by_fuel() {
        let runtime = WasmRuntime::with_fuel(1_000_000).unwrap();
        let mut binary = event_binary(false);
        // The handler's body becomes `Jump(itself)`.
        let body = binary.exported_functions["h"];
        binary.instructions[body] = Instruction::Jump(body);
        let started = Instant::now();
        let msg = err_text(runtime.execute_event(&binary, "h", serde_json::Value::Null));
        assert!(started.elapsed() < Duration::from_secs(5), "took too long");
        assert!(msg.to_lowercase().contains("fuel"), "got: {msg}");
    }

    /// The least fuel with which `run` succeeds, found by doubling and then
    /// bisection.
    fn least_fuel(run: impl Fn(&WasmRuntime) -> Result<WasmExecutionResult>) -> u64 {
        let ok = |fuel: u64| run(&WasmRuntime::with_fuel(fuel).unwrap()).is_ok();
        let mut high = 1_000u64;
        while !ok(high) {
            high *= 2;
            assert!(high < 1 << 40, "never fits");
        }
        let mut low = high / 2;
        while high - low > high / 100 + 1 {
            let mid = low + (high - low) / 2;
            if ok(mid) {
                high = mid;
            } else {
                low = mid;
            }
        }
        high
    }

    /// Fuel is one budget for the top level, the handler and `render`: a run
    /// whose phases each fit in a budget fails once they are added together.
    #[test]
    fn test_fuel_is_cumulative_across_top_level_handler_and_render() {
        let phase = |name: &str| -> Vec<Instruction> { (0..300).map(|_| event(name)).collect() };
        // Top level: 300 events. Handler body: 300 events. Render: 300.
        let mut instructions = vec![Instruction::Jump(0)];
        let body = instructions.len();
        instructions.extend(phase("handled"));
        instructions.push(push(serde_json::Value::Null));
        instructions.push(Instruction::Return);
        let entry = instructions.len();
        instructions.extend([
            Instruction::CallTarget(body),
            Instruction::Pop,
            Instruction::Return,
        ]);
        let render = instructions.len();
        instructions.extend(phase("rendered"));
        instructions.push(push(serde_json::Value::Null));
        instructions.push(Instruction::Return);
        let top = instructions.len();
        instructions[0] = Instruction::Jump(top);
        instructions.extend(phase("top"));
        let mut binary = render_binary(instructions, render);
        binary.exported_functions.insert("on:h".to_string(), entry);
        binary.exported_functions.insert("h".to_string(), body);

        // What the top level alone needs (`execute` runs it and render).
        let two = least_fuel(|rt| rt.execute(&binary));
        let three = least_fuel(|rt| rt.execute_event(&binary, "h", serde_json::Value::Null));
        // Three equal phases cost about half as much again as two.
        assert!(three > two + two / 4, "two phases {two}, three {three}");
        let rt = WasmRuntime::with_fuel(three - three / 10).unwrap();
        let msg = err_text(rt.execute_event(&binary, "h", serde_json::Value::Null));
        assert!(msg.to_lowercase().contains("fuel"), "got: {msg}");
    }

    #[test]
    fn test_the_payload_is_charged_like_any_value() {
        let runtime = WasmRuntime::new().unwrap();
        let big = serde_json::Value::String("x".repeat(MAX_VALUE_BYTES + 1));
        let msg = err_text(runtime.execute_event(&event_binary(false), "h", big));
        assert!(msg.contains("MAX_VALUE_BYTES"), "got: {msg}");
    }

    // --- Host built-ins: `Instruction::Call` ------------------------------

    fn call(name: &str, num_args: usize) -> Instruction {
        Instruction::Call {
            name: name.to_string(),
            num_args,
        }
    }

    fn push(v: serde_json::Value) -> Instruction {
        Instruction::Push(v)
    }

    /// Run `instructions` and give the `content` of each `text` element.
    fn run_texts(instructions: Vec<Instruction>) -> Vec<String> {
        let result = WasmRuntime::new()
            .unwrap()
            .execute(&empty_binary(instructions))
            .unwrap();
        result
            .elements
            .iter()
            .filter(|e| e.tag == "text")
            .map(|e| e.attributes["content"].clone())
            .collect()
    }

    /// The text of the one value `name` leaves for `args`.
    fn builtin(name: &str, args: Vec<serde_json::Value>) -> String {
        let n = args.len();
        let mut instructions: Vec<Instruction> = args.into_iter().map(push).collect();
        instructions.push(call(name, n));
        instructions.push(Instruction::DefineTextFromStack);
        let mut texts = run_texts(instructions);
        assert_eq!(texts.len(), 1);
        texts.remove(0)
    }

    #[test]
    fn test_a_builtin_takes_its_arguments_once_and_leaves_one_value() {
        // An older value below the arguments is not touched, and the result
        // is the only thing the call adds.
        let texts = run_texts(vec![
            push(serde_json::json!("below")),
            push(serde_json::json!("abc")),
            call("len", 1),
            Instruction::DefineTextFromStack,
            Instruction::DefineTextFromStack,
        ]);
        assert_eq!(texts, ["3.0", "below"]);
        // A call with the wrong number of arguments still takes what it was
        // told to and leaves one value.
        let texts = run_texts(vec![
            push(serde_json::json!("below")),
            push(serde_json::json!("a")),
            push(serde_json::json!("b")),
            call("len", 2),
            Instruction::DefineTextFromStack,
            Instruction::DefineTextFromStack,
        ]);
        assert_eq!(texts, ["null", "below"]);
    }

    #[test]
    fn test_len() {
        assert_eq!(builtin("len", vec![serde_json::json!("héllo")]), "5.0");
        assert_eq!(builtin("len", vec![serde_json::json!("")]), "0.0");
        assert_eq!(builtin("len", vec![serde_json::json!([1, 2, 3])]), "3.0");
        assert_eq!(
            builtin("len", vec![serde_json::json!({"a": 1, "b": 2})]),
            "2.0"
        );
        assert_eq!(builtin("len", vec![serde_json::json!(7)]), "null");
        assert_eq!(builtin("len", vec![serde_json::json!(true)]), "null");
        assert_eq!(builtin("len", vec![serde_json::Value::Null]), "null");
        assert_eq!(builtin("len", vec![]), "null");
        assert_eq!(
            builtin("len", vec![serde_json::json!("a"), serde_json::json!("b")]),
            "null"
        );
    }

    #[test]
    fn test_str() {
        let s = |v: serde_json::Value| builtin("str", vec![v]);
        assert_eq!(s(serde_json::json!("abc")), "abc");
        assert_eq!(s(serde_json::json!(5.0)), "5");
        assert_eq!(s(serde_json::json!(5)), "5");
        assert_eq!(s(serde_json::json!(-3.0)), "-3");
        assert_eq!(s(serde_json::json!(2.5)), "2.5");
        assert_eq!(s(serde_json::json!(true)), "true");
        assert_eq!(s(serde_json::json!(false)), "false");
        assert_eq!(s(serde_json::Value::Null), "null");
        assert_eq!(s(serde_json::json!([1, "a"])), "[1,\"a\"]");
        assert_eq!(s(serde_json::json!({"k": true})), "{\"k\":true}");
        assert_eq!(builtin("str", vec![]), "null");
        assert_eq!(
            builtin("str", vec![serde_json::json!(1), serde_json::json!(2)]),
            "null"
        );
    }

    #[test]
    fn test_num() {
        let n = |v: serde_json::Value| builtin("num", vec![v]);
        assert_eq!(n(serde_json::json!(7.5)), "7.5");
        assert_eq!(n(serde_json::json!("42")), "42.0");
        assert_eq!(n(serde_json::json!("-1.5")), "-1.5");
        assert_eq!(n(serde_json::json!("abc")), "null");
        assert_eq!(n(serde_json::json!("")), "null");
        assert_eq!(n(serde_json::json!("inf")), "null");
        assert_eq!(n(serde_json::json!("NaN")), "null");
        assert_eq!(n(serde_json::json!(true)), "null");
        assert_eq!(n(serde_json::Value::Null), "null");
        assert_eq!(n(serde_json::json!([1])), "null");
        assert_eq!(builtin("num", vec![]), "null");
    }

    #[test]
    fn test_list_takes_its_arguments_in_call_order() {
        assert_eq!(
            builtin(
                "list",
                vec![
                    serde_json::json!(1),
                    serde_json::json!("a"),
                    serde_json::json!(true)
                ]
            ),
            "[1,\"a\",true]"
        );
        assert_eq!(builtin("list", vec![]), "[]");
        assert_eq!(builtin("list", vec![serde_json::json!([1])]), "[[1]]");
    }

    #[test]
    fn test_object_takes_pairs_in_call_order() {
        let parsed = |args: Vec<serde_json::Value>| -> serde_json::Value {
            serde_json::from_str(&builtin("object", args)).unwrap()
        };
        assert_eq!(
            parsed(vec![
                serde_json::json!("k1"),
                serde_json::json!(1),
                serde_json::json!("k2"),
                serde_json::json!("v")
            ]),
            serde_json::json!({"k1": 1, "k2": "v"})
        );
        assert_eq!(parsed(vec![]), serde_json::json!({}));
        // The later of two pairs with one key wins.
        assert_eq!(
            parsed(vec![
                serde_json::json!("k"),
                serde_json::json!(1),
                serde_json::json!("k"),
                serde_json::json!(2)
            ]),
            serde_json::json!({"k": 2})
        );
        // An odd count, or a key that is not a string, gives null.
        assert_eq!(builtin("object", vec![serde_json::json!("k")]), "null");
        assert_eq!(
            builtin("object", vec![serde_json::json!(1), serde_json::json!(2)]),
            "null"
        );
    }

    #[test]
    fn test_get() {
        let g = |c: serde_json::Value, k: serde_json::Value| builtin("get", vec![c, k]);
        let obj = serde_json::json!({"a": 1, "b": {"c": "x"}});
        assert_eq!(g(obj.clone(), serde_json::json!("a")), "1");
        assert_eq!(g(obj.clone(), serde_json::json!("b")), "{\"c\":\"x\"}");
        assert_eq!(g(obj.clone(), serde_json::json!("zz")), "null");
        assert_eq!(g(obj, serde_json::json!(0)), "null");
        let list = serde_json::json!([10, "s", [1]]);
        assert_eq!(g(list.clone(), serde_json::json!(0)), "10");
        assert_eq!(g(list.clone(), serde_json::json!(1.0)), "s");
        assert_eq!(g(list.clone(), serde_json::json!(2)), "[1]");
        assert_eq!(g(list.clone(), serde_json::json!(3)), "null");
        assert_eq!(g(list.clone(), serde_json::json!(-1)), "null");
        assert_eq!(g(list.clone(), serde_json::json!(0.5)), "null");
        assert_eq!(g(list.clone(), serde_json::json!(1e300)), "null");
        assert_eq!(g(list, serde_json::json!("0")), "null");
        // A string is indexed by Unicode scalar value, not by byte.
        assert_eq!(g(serde_json::json!("héllo"), serde_json::json!(1)), "é");
        assert_eq!(g(serde_json::json!("héllo"), serde_json::json!(4)), "o");
        assert_eq!(g(serde_json::json!("héllo"), serde_json::json!(5)), "null");
        assert_eq!(g(serde_json::json!("abc"), serde_json::json!(-1)), "null");
        assert_eq!(g(serde_json::json!("abc"), serde_json::json!(0.5)), "null");
        // Anything else is null, and so is a wrong number of arguments.
        assert_eq!(g(serde_json::json!(5), serde_json::json!(0)), "null");
        assert_eq!(g(serde_json::Value::Null, serde_json::json!("a")), "null");
        assert_eq!(g(serde_json::json!(true), serde_json::json!("a")), "null");
        assert_eq!(builtin("get", vec![serde_json::json!([1])]), "null");
        assert_eq!(builtin("get", vec![]), "null");
    }

    #[test]
    fn test_concat_and_merge_join_chunks() {
        use serde_json::json as j;
        assert_eq!(
            builtin("$concat", vec![j!([1, "a"]), j!([[2], 3])]),
            "[1,\"a\",[2],3]"
        );
        assert_eq!(builtin("$concat", vec![j!([]), j!([])]), "[]");
        // Not two lists, or not two arguments: null.
        assert_eq!(builtin("$concat", vec![j!([1]), j!("x")]), "null");
        assert_eq!(builtin("$concat", vec![j!({"a": 1}), j!([1])]), "null");
        assert_eq!(builtin("$concat", vec![j!([1])]), "null");
        assert_eq!(builtin("$concat", vec![j!([1]), j!([2]), j!([3])]), "null");
        // The later object wins on a repeated key.
        assert_eq!(
            builtin("$merge", vec![j!({"a": 1, "b": 2}), j!({"b": 3, "c": 4})]),
            "{\"a\":1,\"b\":3,\"c\":4}"
        );
        assert_eq!(builtin("$merge", vec![j!({}), j!({})]), "{}");
        assert_eq!(builtin("$merge", vec![j!({"a": 1}), j!([1])]), "null");
        assert_eq!(builtin("$merge", vec![j!({"a": 1})]), "null");
    }

    #[test]
    fn test_print_gives_null_and_wrong_counts_give_null() {
        assert_eq!(builtin("print", vec![serde_json::json!("x")]), "null");
        assert_eq!(builtin("print", vec![]), "null");
        assert_eq!(
            builtin("print", vec![serde_json::json!(1), serde_json::json!(2)]),
            "null"
        );
    }

    #[test]
    fn test_an_unknown_builtin_gives_null_and_drops_its_arguments() {
        let texts = run_texts(vec![
            push(serde_json::json!(1)),
            push(serde_json::json!(2)),
            call("no_such_function", 2),
            Instruction::DefineTextFromStack,
            Instruction::DefineTextFromStack,
        ]);
        // The two arguments are gone; the second text has nothing to show.
        assert_eq!(texts, ["null", ""]);
    }

    fn run_binary(instructions: Vec<Instruction>) -> WasmExecutionResult {
        WasmRuntime::new()
            .unwrap()
            .execute(&empty_binary(instructions))
            .unwrap()
    }

    #[test]
    fn test_emit_takes_name_then_payload() {
        let result = run_binary(vec![
            push(serde_json::json!("first")),
            call("emit", 1),
            Instruction::Pop,
            push(serde_json::json!("second")),
            push(serde_json::json!({"n": 1})),
            call("emit", 2),
            Instruction::Pop,
        ]);
        assert_eq!(event_names(&result), ["first", "second"]);
        assert_eq!(result.events[0].payload, serde_json::Value::Null);
        assert_eq!(result.events[1].payload, serde_json::json!({"n": 1}));
    }

    #[test]
    fn test_emit_with_the_wrong_arguments_does_nothing() {
        let result = run_binary(vec![
            call("emit", 0),
            Instruction::Pop,
            push(serde_json::json!(1)),
            push(serde_json::json!(2)),
            push(serde_json::json!(3)),
            call("emit", 3),
            Instruction::Pop,
            push(serde_json::json!(5)),
            call("emit", 1),
            Instruction::Pop,
        ]);
        assert!(result.events.is_empty());
    }

    #[test]
    fn test_reason_remember_and_query_memory_make_their_actions() {
        let result = run_binary(vec![
            push(serde_json::json!("why")),
            call("reason", 1),
            Instruction::Pop,
            push(serde_json::json!("key")),
            push(serde_json::json!({"v": 1})),
            call("remember", 2),
            Instruction::Pop,
            push(serde_json::json!("what")),
            call("query_memory", 1),
            Instruction::Pop,
            // Wrong counts: no action.
            push(serde_json::json!("only a key")),
            call("remember", 1),
            Instruction::Pop,
            call("reason", 0),
            Instruction::Pop,
        ]);
        assert_eq!(result.actions.len(), 3, "{:?}", result.actions);
        assert!(matches!(&result.actions[0], WasmAction::Reason(q) if q == "why"));
        assert!(matches!(
            &result.actions[1],
            WasmAction::StoreKnowledge { key, value, tags }
                if key == "key" && *value == serde_json::json!({"v": 1}) && tags == &["hls"]
        ));
        assert!(matches!(
            &result.actions[2],
            WasmAction::QueryKnowledge { query, tags, limit: 5 }
                if query == "what" && tags.is_empty()
        ));
    }

    #[test]
    fn test_a_loop_of_builtin_statements_stays_under_the_stack_cap() {
        // `i = 0; while i < 2000 { print("x"); i = i + 1 }`
        let result = run_binary(vec![
            num(0.0),
            var(Instruction::Store, "i"),
            var(Instruction::Load, "i"),
            num(2000.0),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Lt),
            Instruction::JumpIfNot(14),
            push(serde_json::json!("x")),
            call("print", 1),
            Instruction::Pop,
            var(Instruction::Load, "i"),
            num(1.0),
            Instruction::BinOp(spine_protocol::ProtocolBinOp::Add),
            var(Instruction::Store, "i"),
            Instruction::Jump(2),
            event("done"),
        ]);
        assert_eq!(event_names(&result), ["done"]);
    }

    #[test]
    fn test_mod() {
        use spine_protocol::ProtocolBinOp::{Div, Mod};
        let op = |l: serde_json::Value, op, r: serde_json::Value| {
            let mut texts = run_texts(vec![
                push(l),
                push(r),
                Instruction::BinOp(op),
                Instruction::DefineTextFromStack,
            ]);
            texts.remove(0)
        };
        assert_eq!(
            op(serde_json::json!(7.0), Mod, serde_json::json!(3.0)),
            "1.0"
        );
        assert_eq!(op(serde_json::json!(7), Mod, serde_json::json!(3)), "1.0");
        assert_eq!(
            op(serde_json::json!(-7.0), Mod, serde_json::json!(3.0)),
            "-1.0"
        );
        assert_eq!(
            op(serde_json::json!(7.5), Mod, serde_json::json!(2.0)),
            "1.5"
        );
        // A zero divisor is null for both, as the compiler's folder leaves it
        // for the run time.
        assert_eq!(
            op(serde_json::json!(7.0), Mod, serde_json::json!(0.0)),
            "null"
        );
        assert_eq!(
            op(serde_json::json!(7.0), Div, serde_json::json!(0.0)),
            "null"
        );
        assert_eq!(
            op(serde_json::json!("a"), Mod, serde_json::json!(2.0)),
            "null"
        );
    }

    #[test]
    fn test_a_string_attribute_from_the_stack_is_not_quoted() {
        let result = run_binary(vec![
            push(serde_json::json!("div")),
            Instruction::DefineElementFromStack { id: 1 },
            push(serde_json::json!("box")),
            Instruction::SetAttributeFromStack {
                id: 1,
                key: "class".to_string(),
            },
            push(serde_json::json!(5)),
            Instruction::SetAttributeFromStack {
                id: 1,
                key: "n".to_string(),
            },
            push(serde_json::json!(true)),
            Instruction::SetAttributeFromStack {
                id: 1,
                key: "on".to_string(),
            },
        ]);
        let attrs = &result.elements[0].attributes;
        assert_eq!(attrs["class"], "box");
        assert_eq!(attrs["n"], "5");
        assert_eq!(attrs["on"], "true");
    }

    #[test]
    fn test_a_text_element_built_from_the_stack_can_be_attached() {
        // What the HLS compiler emits for `element Root { text "hi" }`.
        let result = run_binary(vec![
            Instruction::DefineElement {
                id: 1,
                tag: "Root".to_string(),
            },
            push(serde_json::json!("text")),
            Instruction::DefineElementFromStack { id: 2 },
            push(serde_json::json!("hi")),
            Instruction::SetAttributeFromStack {
                id: 2,
                key: "content".to_string(),
            },
            Instruction::AddChild {
                parent_id: 1,
                child_id: 2,
            },
        ]);
        assert_eq!(result.elements.len(), 2);
        assert_eq!(result.elements[0].parent_id, None);
        assert_eq!(result.elements[1].tag, "text");
        assert_eq!(result.elements[1].attributes["content"], "hi");
        assert_eq!(result.elements[1].parent_id, Some(1));
    }

    // ---- function-local variables ------------------------------------------

    /// `fn f() { k = 99; return k }`, `fn g(k) { f(); return k }`, `text g(3)`:
    /// `f` and `g` both have a local named `k`. The call to `f` gets a frame
    /// of its own, so `g` still has its `k` when `f` returns.
    #[test]
    fn test_each_call_has_its_own_locals() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::Jump(12),
            // 1: fn f()
            num(99.0),
            var(Instruction::StoreLocal, "k"),
            var(Instruction::LoadLocal, "k"),
            Instruction::Return,
            Instruction::Pop, // 5: unused
            // 6: fn g(k)
            var(Instruction::StoreLocal, "k"),
            Instruction::CallTarget(1),
            Instruction::Pop,
            var(Instruction::LoadLocal, "k"),
            Instruction::Return,
            Instruction::Pop, // 11: unused
            num(3.0),
            Instruction::CallTarget(6),
            Instruction::DefineTextFromStack,
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(text_numbers(&result), [3.0]);
    }

    /// A local is gone when its call returns: it is not a global, and a
    /// global of the same name is untouched by it.
    #[test]
    fn test_a_local_does_not_outlive_its_call_and_leaves_the_global_alone() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::Jump(4),
            // 1: fn f() { let x = 7 }
            num(7.0),
            var(Instruction::StoreLocal, "x"),
            Instruction::Return,
            // top level: x = 1 (global), f(), text x
            num(1.0),
            var(Instruction::Store, "x"),
            Instruction::CallTarget(1),
            var(Instruction::Load, "x"),
            Instruction::DefineTextFromStack,
        ]);
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(text_numbers(&result), [1.0]);
    }

    /// A local read before it is assigned is null, and a fresh call does not
    /// see what an earlier call left.
    #[test]
    fn test_an_unassigned_local_is_null_in_every_call() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = empty_binary(vec![
            Instruction::Jump(7),
            // 1: fn f() { text x; x = 1 }  (text of null is the string "null")
            var(Instruction::LoadLocal, "x"),
            Instruction::DefineTextFromStack,
            num(1.0),
            var(Instruction::StoreLocal, "x"),
            Instruction::Push(serde_json::Value::Null),
            Instruction::Return,
            // top level: f(); f()
            Instruction::CallTarget(1),
            Instruction::Pop,
            Instruction::CallTarget(1),
            Instruction::Pop,
        ]);
        let result = runtime.execute(&binary).unwrap();
        let texts: Vec<&str> = result
            .elements
            .iter()
            .filter(|e| e.tag == "text")
            .map(|e| e.attributes["content"].as_str())
            .collect();
        assert_eq!(texts, ["null", "null"]);
    }

    /// `render` is run as a call: it has a frame of its own.
    #[test]
    fn test_render_runs_with_a_frame_of_locals() {
        let runtime = WasmRuntime::new().unwrap();
        let binary = render_binary(
            vec![
                Instruction::Jump(7),
                // fn render() { let v = 5; text v }
                num(5.0),
                var(Instruction::StoreLocal, "v"),
                var(Instruction::LoadLocal, "v"),
                Instruction::DefineTextFromStack,
                Instruction::Push(serde_json::Value::Null),
                Instruction::Return,
                event("top"),
            ],
            1,
        );
        let result = runtime.execute(&binary).unwrap();
        assert_eq!(text_numbers(&result), [5.0]);
    }

    /// With no call active there is no frame: a local instruction is a clean
    /// run-time error, not a global access.
    #[test]
    fn test_a_local_instruction_outside_a_call_is_an_error() {
        let runtime = WasmRuntime::new().unwrap();
        for first in [
            var(Instruction::LoadLocal, "x"),
            var(Instruction::StoreLocal, "x"),
        ] {
            let binary = empty_binary(vec![num(1.0), first]);
            let msg = err_text(runtime.execute(&binary));
            assert!(msg.contains("outside a function call"), "got: {msg}");
        }
    }

    /// A frame is pushed by the call and popped by the return, and the bytes
    /// the locals were charged are released with it.
    #[test]
    fn test_frames_are_pushed_and_popped_and_their_bytes_released() {
        let mut state = HostState::default();
        assert!(state
            .set_local("a".to_string(), serde_json::json!(1))
            .is_err());
        assert!(state.get_local("a").is_err());

        state.push_return(10).unwrap();
        assert_eq!(state.local_frames.len(), 1);
        state
            .set_local("a".to_string(), serde_json::json!("hello"))
            .unwrap();
        assert!(state.live_bytes > 0);
        let one_frame = state.live_bytes;

        state.push_return(20).unwrap();
        assert_eq!(state.local_frames.len(), 2);
        assert_eq!(state.get_local("a").unwrap(), serde_json::Value::Null);
        state
            .set_local("a".to_string(), serde_json::json!("hello"))
            .unwrap();
        assert_eq!(state.live_bytes, 2 * one_frame);
        // Assigning again replaces the old value's bytes.
        state
            .set_local("a".to_string(), serde_json::json!("hello"))
            .unwrap();
        assert_eq!(state.live_bytes, 2 * one_frame);

        assert_eq!(state.pop_return(), 20);
        assert_eq!(state.local_frames.len(), 1);
        assert_eq!(state.live_bytes, one_frame);
        assert_eq!(state.get_local("a").unwrap(), serde_json::json!("hello"));

        assert_eq!(state.pop_return(), 10);
        assert!(state.local_frames.is_empty());
        assert_eq!(state.live_bytes, 0);

        // No caller: -1, and nothing to release.
        assert_eq!(state.pop_return(), -1);
        assert_eq!(state.live_bytes, 0);
    }

    /// Globals are untouched by locals of the same name, and `variables`
    /// holds the globals only.
    #[test]
    fn test_locals_are_not_in_the_globals() {
        let mut state = HostState::default();
        state
            .set_var("x".to_string(), serde_json::json!(1))
            .unwrap();
        state.push_return(0).unwrap();
        state
            .set_local("x".to_string(), serde_json::json!(2))
            .unwrap();
        assert_eq!(state.variables["x"], serde_json::json!(1));
        assert_eq!(state.variables.len(), 1);
        assert_eq!(state.get_local("x").unwrap(), serde_json::json!(2));
    }

    /// The frames are bounded by the call depth, as the return addresses are.
    #[test]
    fn test_frames_are_bounded_by_the_call_depth() {
        let mut state = HostState::default();
        for _ in 0..MAX_CALL_DEPTH {
            state.push_return(0).unwrap();
        }
        assert!(state.push_return(0).is_err());
        assert_eq!(state.local_frames.len(), MAX_CALL_DEPTH);
    }

    /// The generated text has the local host calls, and a local name is
    /// registered as string data like any other.
    #[test]
    fn test_compile_load_store_local() {
        let binary = empty_binary(vec![
            Instruction::Push(serde_json::json!(1)),
            var(Instruction::StoreLocal, "only_local"),
            var(Instruction::LoadLocal, "only_local"),
        ]);
        let wat = HlbToWatCompiler::compile(&binary).unwrap();
        assert!(wat.contains("call $store_local"));
        assert!(wat.contains("call $load_local"));
        assert!(wat.contains("only_local"));
    }
}
