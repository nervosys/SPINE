//! Portable, read-only native tools with bounded idempotency replay, dry-run
//! preview mode, and effect-class gating (`docs/spec/05-interaction.md`).
use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, OnceLock};

use sha2::{Digest, Sha256};
use spine_protocol::body::{ERR_INVALID_ARGS, ERR_PARSE_ERROR, ERR_UNSUPPORTED_TOOL};
use spine_protocol::{Capability, EffectClass, SpineBinary, ToolCall, ToolOutcome};
use spine_wasm::WasmRuntime;

/// Process-wide lazily initialized [`WasmRuntime`] fallback used when
/// [`invoke`] runs `"spine.wasm/execute"` outside the daemon's shared runtime
/// (e.g., from background `TaskService` workers).
fn default_wasm_runtime() -> Result<&'static WasmRuntime, &'static str> {
    static RUNTIME: OnceLock<Result<WasmRuntime, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| WasmRuntime::new().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|_| "WASM runtime failed to initialize")
}

/// Maximum idempotency keys retained in memory by [`ToolIdempotencyCache`].
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 1024;

/// Maximum UTF-8 length of a caller-supplied `ToolCall::idempotency_key`.
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

pub fn capabilities() -> Vec<Capability> {
    let mut caps: Vec<Capability> = [
        (
            "spine.html/parse",
            "Extract the structured semantic representation of supplied HTML",
        ),
        (
            "spine.content/hash",
            "Return the SHA-256 hash of supplied UTF-8 text",
        ),
    ]
    .into_iter()
    .map(|(uri, description)| Capability {
        uri: uri.into(),
        description: description.into(),
        embedding: None,
        input_schema: serde_json::json!({
            "type": "object",
            "required": ["text"],
            "properties": { "text": { "type": "string", "maxLength": 1_048_576 } },
            "x-spine-max-utf8-bytes": 1_048_576,
            "x-spine-version": 1,
            "x-spine-permission": "tool.read"
        }),
        output_schema: serde_json::json!({ "type": "object" }),
        effect: Some(EffectClass::Read),
        idempotent: Some(true),
        estimated_cost: Some(1),
    })
    .collect();

    caps.push(Capability {
        uri: "spine.wasm/execute".into(),
        description: "Execute a compiled SpineBinary inside the fuel-, memory-, and capability-confined WASM sandbox".into(),
        embedding: None,
        input_schema: serde_json::json!({
            "type": "object",
            "required": ["binary"],
            "properties": {
                "binary": { "type": "object" },
                "allowed_capabilities": {
                    "type": "array",
                    "items": { "type": "string" }
                },
                "deterministic": { "type": "boolean" }
            },
            "x-spine-version": 1,
            "x-spine-permission": "tool.execute"
        }),
        output_schema: serde_json::json!({ "type": "object" }),
        effect: Some(EffectClass::Read),
        idempotent: Some(true),
        estimated_cost: Some(5),
    });

    caps
}

/// Gate a tool invocation issued by model output (`docs/spec/05-interaction.md`).
///
/// Read-only tools (`EffectClass::Read`) and dry-run previews (`call.is_dry_run()`)
/// are admitted without elevated confirmation. Mutating tools (`Reversible` or
/// `Irreversible`) and tools whose effect class is unknown are refused unless
/// `allow_mutating` is explicitly granted by the caller's policy/authority.
pub fn gate_model_tool_call(
    call: &ToolCall,
    capability: Option<&Capability>,
    allow_mutating: bool,
) -> Result<(), String> {
    if call.is_dry_run() {
        return Ok(());
    }
    let effect = capability.and_then(|c| c.effect);
    match effect {
        Some(EffectClass::Read) => Ok(()),
        Some(EffectClass::Reversible | EffectClass::Irreversible) if allow_mutating => Ok(()),
        Some(eff) => Err(format!(
            "model-issued tool `{}` has effect `{eff:?}` and requires explicit mutating authority",
            call.name
        )),
        None => {
            if allow_mutating {
                Ok(())
            } else {
                Err(format!(
                    "model-issued tool `{}` has undeclared effect class and is refused without explicit authority",
                    call.name
                ))
            }
        }
    }
}

/// Bounded in-memory idempotency cache for [`ToolCall`] invocations.
///
/// Keyed by `(tool_name, idempotency_key)` and bound to the SHA-256 digest of
/// canonical CBOR arguments. Replaying the same key with identical arguments
/// returns the cached [`ToolOutcome`] without re-executing side effects;
/// reusing the key with different arguments fails with `invalid_args`.
#[derive(Debug, Default)]
pub struct ToolIdempotencyCache {
    inner: Mutex<IdempotencyState>,
}

#[derive(Debug, Default)]
struct IdempotencyState {
    entries: HashMap<(String, String), ([u8; 32], ToolOutcome)>,
    order: VecDeque<(String, String)>,
}

impl ToolIdempotencyCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Execute `call` through `exec`, honouring `call.idempotency_key` if set.
    pub fn invoke<F>(&self, call: ToolCall, exec: F) -> ToolOutcome
    where
        F: FnOnce(ToolCall) -> ToolOutcome,
    {
        let Some(ref key) = call.idempotency_key else {
            return exec(call);
        };
        if key.is_empty() || key.len() > MAX_IDEMPOTENCY_KEY_LEN {
            return ToolOutcome::Err {
                code: ERR_INVALID_ARGS.into(),
                message: format!("idempotency_key must be 1..={MAX_IDEMPOTENCY_KEY_LEN} bytes"),
                details: None,
            };
        }
        let args_digest = args_hash(&call.args, call.is_dry_run());
        let cache_key = (call.name.clone(), key.clone());
        {
            let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((saved_digest, saved_outcome)) = guard.entries.get(&cache_key) {
                if *saved_digest == args_digest {
                    return saved_outcome.clone();
                }
                return ToolOutcome::Err {
                    code: ERR_INVALID_ARGS.into(),
                    message: "idempotency_key reused with different tool arguments".into(),
                    details: None,
                };
            }
        }
        let outcome = exec(call);
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((saved_digest, saved_outcome)) = guard.entries.get(&cache_key) {
            return if *saved_digest == args_digest {
                saved_outcome.clone()
            } else {
                ToolOutcome::Err {
                    code: ERR_INVALID_ARGS.into(),
                    message: "idempotency_key reused with different tool arguments".into(),
                    details: None,
                }
            };
        }
        if guard.entries.len() >= MAX_IDEMPOTENCY_ENTRIES {
            if let Some(oldest) = guard.order.pop_front() {
                guard.entries.remove(&oldest);
            }
        }
        guard.order.push_back(cache_key.clone());
        guard
            .entries
            .insert(cache_key, (args_digest, outcome.clone()));
        outcome
    }

    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn args_hash(args: &serde_json::Value, dry_run: bool) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(if dry_run { b"dry\0" } else { b"run\0" });
    if let Ok(cbor) = spine_protocol::cbor::to_vec(args) {
        h.update(&cbor);
    } else {
        h.update(args.to_string().as_bytes());
    }
    h.finalize().into()
}

pub fn invoke(call: ToolCall) -> ToolOutcome {
    invoke_inner(call, None)
}

/// Like [`invoke`], reusing the caller's shared [`WasmRuntime`] for
/// `"spine.wasm/execute"`.
pub fn invoke_with_wasm(call: ToolCall, wasm: &WasmRuntime) -> ToolOutcome {
    invoke_inner(call, Some(wasm))
}

fn invoke_inner(call: ToolCall, wasm: Option<&WasmRuntime>) -> ToolOutcome {
    let dry_run = call.is_dry_run();
    let result = (|| -> Result<serde_json::Value, (&str, String)> {
        // The name decides first: an unknown tool is unsupported whatever its
        // arguments look like.
        if !matches!(
            call.name.as_str(),
            "spine.content/hash" | "spine.html/parse" | "spine.wasm/execute"
        ) {
            return Err((
                ERR_UNSUPPORTED_TOOL,
                "tool is not available on this origin".into(),
            ));
        }

        if call.name == "spine.wasm/execute" {
            let binary_val = call.args.get("binary").cloned().ok_or((
                ERR_INVALID_ARGS,
                "binary must be a SpineBinary object".into(),
            ))?;
            let binary: SpineBinary = serde_json::from_value(binary_val)
                .map_err(|e| (ERR_INVALID_ARGS, format!("invalid SpineBinary: {e}")))?;
            let allowed_capabilities: Vec<String> = match call.args.get("allowed_capabilities") {
                None | Some(serde_json::Value::Null) => Vec::new(),
                Some(v) => serde_json::from_value(v.clone()).map_err(|_| {
                    (
                        ERR_INVALID_ARGS,
                        "allowed_capabilities must be an array of strings".into(),
                    )
                })?,
            };
            let deterministic = call
                .args
                .get("deterministic")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            for cap in &binary.capabilities {
                if !allowed_capabilities.contains(cap) {
                    return Err((
                        spine_protocol::body::ERR_CAPABILITY_DENIED,
                        format!("capability confinement denied: `{cap}` is not granted"),
                    ));
                }
            }
            if dry_run {
                return Ok(serde_json::json!({
                    "dry_run": true,
                    "tool": "spine.wasm/execute",
                    "effect": "read",
                    "idempotent": true,
                    "estimated_cost": 5,
                    "instruction_count": binary.instructions.len(),
                    "allowed_capabilities": allowed_capabilities,
                    "deterministic": deterministic,
                }));
            }
            let rt = match wasm {
                Some(rt) => rt,
                None => default_wasm_runtime()
                    .map_err(|m| (spine_protocol::body::ERR_INTERNAL, m.to_string()))?,
            };
            let exec = rt
                .execute_confined(&binary, &allowed_capabilities, deterministic)
                .map_err(|e| {
                    let msg = e.to_string();
                    let code = if msg.contains("capability confinement denied") {
                        spine_protocol::body::ERR_CAPABILITY_DENIED
                    } else {
                        spine_protocol::body::ERR_EXECUTION_FAILED
                    };
                    (code, msg)
                })?;
            return serde_json::to_value(exec).map_err(|_| {
                (
                    spine_protocol::body::ERR_INTERNAL,
                    "result encoding failed".into(),
                )
            });
        }

        let text = call
            .args
            .get("text")
            .and_then(serde_json::Value::as_str)
            .ok_or((ERR_INVALID_ARGS, "text must be a string".into()))?;
        if text.len() > 1024 * 1024 {
            return Err((ERR_INVALID_ARGS, "tool text exceeds 1 MiB".into()));
        }
        if dry_run {
            return Ok(serde_json::json!({
                "dry_run": true,
                "tool": call.name,
                "effect": "read",
                "idempotent": true,
                "estimated_cost": 1,
                "input_bytes": text.len(),
            }));
        }
        match call.name.as_str() {
            "spine.content/hash" => {
                let hash = spine_name::content_hash(text.as_bytes());
                let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
                Ok(serde_json::json!({ "sha256": hex, "bytes": text.len() }))
            }
            "spine.html/parse" => {
                let parsed = spine_parser::parse_html(text)
                    .map_err(|_| (ERR_PARSE_ERROR, "HTML parsing failed".into()))?;
                serde_json::to_value(parsed).map_err(|_| {
                    (
                        spine_protocol::body::ERR_INTERNAL,
                        "result encoding failed".into(),
                    )
                })
            }
            _ => Err((
                ERR_UNSUPPORTED_TOOL,
                "tool is not available on this origin".into(),
            )),
        }
    })();
    match result {
        Ok(content) => ToolOutcome::Ok { content },
        Err((code, message)) => ToolOutcome::Err {
            code: code.into(),
            message,
            details: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn tools_reject_unbounded_or_unsupported_work() {
        let call =
            |name: &str, text: &str| ToolCall::new(name, serde_json::json!({ "text": text }));
        let result = invoke(call("spine.content/hash", "abc"));
        let ToolOutcome::Ok { content } = result else {
            panic!("hash failed")
        };
        assert_eq!(
            content["sha256"],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(matches!(
            invoke(call("shell", "abc")),
            ToolOutcome::Err { ref code, .. } if code == ERR_UNSUPPORTED_TOOL
        ));
        for args in [
            serde_json::json!({}),
            serde_json::json!({"text": 7}),
            serde_json::json!(null),
        ] {
            let bad = ToolCall::new("shell", args);
            assert!(matches!(
                invoke(bad),
                ToolOutcome::Err { ref code, .. } if code == ERR_UNSUPPORTED_TOOL
            ));
        }
        assert!(matches!(
            invoke(ToolCall::new("spine.content/hash", serde_json::json!({}))),
            ToolOutcome::Err { ref code, .. } if code == ERR_INVALID_ARGS
        ));
        assert!(matches!(
            invoke(call("spine.html/parse", &"a".repeat(1024 * 1024 + 1))),
            ToolOutcome::Err { ref code, .. } if code == ERR_INVALID_ARGS
        ));
    }

    #[test]
    fn dry_run_validates_and_returns_preview() {
        let mut call = ToolCall::new("spine.content/hash", serde_json::json!({ "text": "hello" }));
        call.dry_run = Some(true);
        let ToolOutcome::Ok { content } = invoke(call) else {
            panic!("dry run should succeed")
        };
        assert_eq!(content["dry_run"], true);
        assert_eq!(content["effect"], "read");
        assert_eq!(content["input_bytes"], 5);

        let mut bad = ToolCall::new("spine.content/hash", serde_json::json!({}));
        bad.dry_run = Some(true);
        assert!(matches!(
            invoke(bad),
            ToolOutcome::Err { ref code, .. } if code == ERR_INVALID_ARGS
        ));
    }

    #[test]
    fn idempotency_cache_replays_identical_calls_and_refuses_conflicts() {
        let cache = ToolIdempotencyCache::new();
        let runs = AtomicUsize::new(0);

        let mut call = ToolCall::new("spine.content/hash", serde_json::json!({ "text": "abc" }));
        call.idempotency_key = Some("req-001".into());

        let first = cache.invoke(call.clone(), |c| {
            runs.fetch_add(1, Ordering::SeqCst);
            invoke(c)
        });
        let second = cache.invoke(call, |c| {
            runs.fetch_add(1, Ordering::SeqCst);
            invoke(c)
        });
        assert_eq!(first, second);
        assert_eq!(runs.load(Ordering::SeqCst), 1, "side effect must run once");

        // Same key with different arguments is refused without running.
        let mut conflict =
            ToolCall::new("spine.content/hash", serde_json::json!({ "text": "xyz" }));
        conflict.idempotency_key = Some("req-001".into());
        let err = cache.invoke(conflict, |_| {
            runs.fetch_add(1, Ordering::SeqCst);
            unreachable!()
        });
        assert!(matches!(
            err,
            ToolOutcome::Err { ref code, .. } if code == ERR_INVALID_ARGS
        ));
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn model_tool_call_gate_blocks_mutating_without_authority_but_allows_read_and_dry_run() {
        let read_cap = capabilities().into_iter().next().unwrap();
        let mut mut_cap = read_cap.clone();
        mut_cap.uri = "spine.state/delete".into();
        mut_cap.effect = Some(EffectClass::Irreversible);

        let read_call = ToolCall::new(&read_cap.uri, serde_json::json!({ "text": "x" }));
        assert!(gate_model_tool_call(&read_call, Some(&read_cap), false).is_ok());

        let mut_call = ToolCall::new(&mut_cap.uri, serde_json::json!({}));
        assert!(gate_model_tool_call(&mut_call, Some(&mut_cap), false).is_err());
        assert!(gate_model_tool_call(&mut_call, Some(&mut_cap), true).is_ok());

        let mut dry = mut_call.clone();
        dry.dry_run = Some(true);
        assert!(gate_model_tool_call(&dry, Some(&mut_cap), false).is_ok());

        // Unknown / undeclared capability is refused without explicit authority.
        assert!(gate_model_tool_call(&mut_call, None, false).is_err());
    }

    #[test]
    fn wasm_execute_tool_confines_capabilities_and_replays_bit_identically() {
        use spine_protocol::replay::{ReplayVerifier, TraceLog};
        use spine_protocol::{BrowserCommand, Instruction, Message};
        use std::collections::BTreeMap;
        use std::time::Duration;

        let pure_binary = SpineBinary {
            instructions: vec![
                Instruction::DefineElement {
                    id: 1,
                    tag: "article".into(),
                },
                Instruction::Push(serde_json::json!(42)),
                Instruction::Return,
            ],
            data: Vec::new(),
            render_start: 0,
            exported_functions: BTreeMap::new(),
            capabilities: Vec::new(),
        };

        let call = ToolCall::new(
            "spine.wasm/execute",
            serde_json::json!({
                "binary": pure_binary,
                "allowed_capabilities": [],
                "deterministic": true,
            }),
        );

        let rt = WasmRuntime::new().unwrap();
        let run1 = invoke_with_wasm(call.clone(), &rt);
        let run2 = invoke_with_wasm(call.clone(), &rt);
        assert_eq!(run1, run2);
        let ToolOutcome::Ok { ref content } = run1 else {
            panic!("wasm execute failed: {run1:?}");
        };
        assert_eq!(content["value"], 42);
        assert_eq!(content["stats"]["compile_time_us"], 0);
        assert_eq!(content["stats"]["execution_time_us"], 0);

        // Verify bit-identical trace replay via spine-protocol ReplayVerifier.
        let mut trace1 = TraceLog::with_session("wasm-run-1");
        trace1.record_send(
            &Message::Command(BrowserCommand::ToolCall(call.clone())),
            Duration::from_micros(10),
        );
        trace1.record_recv(
            &Message::Reply(run1.into_reply()),
            Duration::from_micros(500),
        );

        let mut trace2 = TraceLog::with_session("wasm-run-2");
        trace2.record_send(
            &Message::Command(BrowserCommand::ToolCall(call)),
            Duration::from_micros(99),
        );
        trace2.record_recv(&Message::Reply(run2.into_reply()), Duration::from_micros(5));
        ReplayVerifier::new(trace1)
            .verify_deterministic_execution(&trace2)
            .expect("deterministic wasm execution must replay bit-identically");

        // Capability confinement rejects undeclared capabilities before running.
        let mut privileged = pure_binary;
        privileged.capabilities.push("network".into());
        let denied = invoke_with_wasm(
            ToolCall::new(
                "spine.wasm/execute",
                serde_json::json!({
                    "binary": privileged,
                    "allowed_capabilities": [],
                }),
            ),
            &rt,
        );
        assert!(matches!(
            denied,
            ToolOutcome::Err { ref code, .. } if code == spine_protocol::body::ERR_CAPABILITY_DENIED
        ));
    }
}
