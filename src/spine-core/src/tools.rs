//! Portable, read-only native tools with bounded idempotency replay, dry-run
//! preview mode, and effect-class gating (`docs/spec/05-interaction.md`).
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use sha2::{Digest, Sha256};
use spine_protocol::body::{ERR_INVALID_ARGS, ERR_PARSE_ERROR, ERR_UNSUPPORTED_TOOL};
use spine_protocol::{Capability, EffectClass, ToolCall, ToolOutcome};

/// Maximum idempotency keys retained in memory by [`ToolIdempotencyCache`].
pub const MAX_IDEMPOTENCY_ENTRIES: usize = 1024;

/// Maximum UTF-8 length of a caller-supplied `ToolCall::idempotency_key`.
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

pub fn capabilities() -> Vec<Capability> {
    [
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
    .collect()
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
    let dry_run = call.is_dry_run();
    let result = (|| -> Result<serde_json::Value, (&str, &str)> {
        // The name decides first: an unknown tool is unsupported whatever its
        // arguments look like.
        if !matches!(
            call.name.as_str(),
            "spine.content/hash" | "spine.html/parse"
        ) {
            return Err((ERR_UNSUPPORTED_TOOL, "tool is not available on this origin"));
        }
        let text = call
            .args
            .get("text")
            .and_then(serde_json::Value::as_str)
            .ok_or((ERR_INVALID_ARGS, "text must be a string"))?;
        if text.len() > 1024 * 1024 {
            return Err((ERR_INVALID_ARGS, "tool text exceeds 1 MiB"));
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
                    .map_err(|_| (ERR_PARSE_ERROR, "HTML parsing failed"))?;
                serde_json::to_value(parsed)
                    .map_err(|_| (spine_protocol::body::ERR_INTERNAL, "result encoding failed"))
            }
            _ => Err((ERR_UNSUPPORTED_TOOL, "tool is not available on this origin")),
        }
    })();
    match result {
        Ok(content) => ToolOutcome::Ok { content },
        Err((code, message)) => ToolOutcome::Err {
            code: code.into(),
            message: message.into(),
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
}
