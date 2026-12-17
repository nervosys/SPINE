//! Durable, idempotent task contracts for the signed mesh application surface.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Domain prefix for binding a mesh task invocation to the authenticated peer
/// key and target worker node key (`session` field of an authority invocation).
pub const MESH_TASK_SESSION_DOMAIN: &[u8] = b"spine-mesh-task-session-v1\0";

/// Domain prefix for hashing the canonical CBOR of a [`TaskOperation`] into
/// the invocation's `op` field.
pub const MESH_TASK_OP_DOMAIN: &[u8] = b"spine-mesh-task-op-v1\0";

/// Authority credentials carried alongside a mesh [`TaskOperation`] when the
/// worker runs in `audit` or `required` authority mode.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TaskAuth {
    /// Hex-encoded canonical CBOR grants, root first.
    pub chain: Vec<String>,
    /// Hex-encoded canonical CBOR signed invocation.
    pub invocation: String,
}

/// Deterministic 32-byte `session` binding for a mesh task request between
/// authenticated peer `caller` and worker node `recipient`.
pub fn mesh_task_session_binding(caller: &[u8; 32], recipient: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(MESH_TASK_SESSION_DOMAIN);
    hasher.update(caller);
    hasher.update(recipient);
    hasher.finalize().into()
}

/// Deterministic 32-byte `op` hash over the canonical CBOR encoding of `op`,
/// plus the encoded byte length for server-side byte accounting.
pub fn task_operation_hash(op: &TaskOperation) -> Result<([u8; 32], usize), spine_cbor::CborError> {
    let encoded = spine_cbor::to_vec(op)?;
    let mut hasher = Sha256::new();
    hasher.update(MESH_TASK_OP_DOMAIN);
    hasher.update(&encoded);
    Ok((hasher.finalize().into(), encoded.len()))
}

/// Builds the JSON payload sent over mesh application RPC, optionally
/// attaching `auth` alongside the tagged [`TaskOperation`] fields.
pub fn encode_task_request(
    op: &TaskOperation,
    auth: Option<&TaskAuth>,
) -> Result<serde_json::Value, serde_json::Error> {
    let mut value = serde_json::to_value(op)?;
    if let Some(auth) = auth {
        if let Some(map) = value.as_object_mut() {
            map.insert("auth".to_string(), serde_json::to_value(auth)?);
        }
    }
    Ok(value)
}

/// Splits a mesh application JSON request into its [`TaskOperation`] and
/// optional [`TaskAuth`] without relaxing `deny_unknown_fields` on either.
pub fn decode_task_request(
    mut value: serde_json::Value,
) -> Result<(TaskOperation, Option<TaskAuth>), serde_json::Error> {
    let auth = match value.as_object_mut().and_then(|map| map.remove("auth")) {
        Some(raw) => Some(serde_json::from_value::<TaskAuth>(raw)?),
        None => None,
    };
    let op = serde_json::from_value::<TaskOperation>(value)?;
    Ok((op, auth))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TaskInput {
    pub task_id: Uuid,
    /// JSON pointer into the dependency's successful result content.
    pub pointer: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TaskSpec {
    pub id: Uuid,
    pub tool: String,
    pub args: serde_json::Value,
    #[serde(default)]
    pub dependencies: Vec<Uuid>,
    #[serde(default)]
    pub input_from: Option<TaskInput>,
    /// Deadline from submission, including dependency waiting time.
    pub timeout_secs: u32,
    /// Optional idempotency key propagated to tool execution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// Optional declared side-effect class for policy enforcement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<crate::EffectClass>,
    /// Optional dry-run preview mode (validates and previews without side effects).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dry_run: Option<bool>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum TaskState {
    Pending,
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    pub owner: [u8; 32],
    pub spec: TaskSpec,
    pub state: TaskState,
    pub created_at: u64,
    /// Unix seconds at which the task first became terminal (`Completed`,
    /// `Failed` or `Cancelled`); `None` while pending or running, and for
    /// records written before this field existed. The worker uses it to order
    /// eviction, so a result is not evicted ahead of older finished work just
    /// because the task was submitted long ago.
    #[serde(default)]
    pub completed_at: Option<u64>,
    pub result: Option<crate::ToolOutcome>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum TaskOperation {
    Capabilities,
    Submit {
        spec: TaskSpec,
    },
    Status {
        id: Uuid,
    },
    Cancel {
        id: Uuid,
    },
    KnowledgePut {
        key: String,
        value: serde_json::Value,
    },
    KnowledgeGet {
        key: String,
    },
}
