//! # SPINE Gateway
//!
//! OpenAPI REST gateway exposing SPINE agentic web APIs to non-Rust clients.
//! Provides session management, navigation, HLS execution, and health
//! endpoints with auto-generated Swagger UI.
//!
//! Also bridges SPINE's native agentic frame types
//! ([`spine_protocol::StreamStart`] / [`StreamToken`] / [`StreamEnd`] and
//! the [`CapabilityAdvertisement`] handshake) to the HTTP/SSE wire format
//! every OpenAI-compatible client speaks. See the [`agentic_sse`] module.

mod agentic_sse;
mod auth;
mod bounded_json;
mod credentials;
// The end-to-end test needs a daemon in mode `required`; a `research` daemon refuses it.
#[cfg(all(test, not(feature = "research")))]
mod e2e_required;
mod gateway_route;
mod model;
mod names;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{DefaultBodyLimit, Path, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{delete, get, post};
use axum::Router;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore};
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi, ToSchema};
use utoipa_swagger_ui::SwaggerUi;
use uuid::Uuid;

use spine_agent::AgentClient;
use spine_compiler::Compiler;
use spine_core::SpineConfig;
use spine_parser::parse_html;
use tracing::instrument;

// ---------------------------------------------------------------------------
// OpenAPI schema
// ---------------------------------------------------------------------------

#[derive(OpenApi)]
#[openapi(
    paths(
        create_session,
        delete_session,
        navigate,
        get_ur,
        get_html,
        execute_hls,
        ping_session,
        delete_session_resource,
        parse_html_endpoint,
        compile_hls,
        health,
        ready,
        names::resolve_name,
        names::resolve_names,
        names::find_providers,
        names::publish_name,
        names::fetch_name,
        names::crawl_names,
        names::upload_resource,
        names::download_resource,
    ),
    components(schemas(
        CreateSessionReq, SessionInfo, NavigateReq,
        ExecuteHlsReq, DeleteResourceReq, DeleteResourceResponse,
        ParseHtmlReq, CompileReq,
        UrResponse, HtmlResponse, ProvenanceInfo,
        ExecResponse, PingResponse, ParseResponse,
        CompileResponse, HealthResponse, ReadyResponse,
        ErrorResponse,
        names::ResolveNamesReq, names::PublishReq,
        names::ResolvedResponse, names::ResolveBatchResponse, names::NameOutcomeResponse,
    )),
    modifiers(&SecurityAddon),
    tags(
        (name = "sessions", description = "Session lifecycle"),
        (name = "browse", description = "Navigation & content"),
        (name = "compute", description = "HLS / WASM execution"),
        (name = "names", description = "The spine:// namespace over plain HTTP"),
        (name = "ops", description = "Health & readiness"),
    )
)]
struct ApiDoc;

struct SecurityAddon;
impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(schema) = openapi.components.as_mut() {
            schema.add_security_scheme(
                "bearer",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .bearer_format("UUID")
                        .build(),
                ),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// App state
// ---------------------------------------------------------------------------

/// One gateway session: the connection to the origin and when it was last used.
struct SessionEntry {
    client: Mutex<AgentClient<TcpStream>>,
    /// Seconds since `AppState::start_time` at the last use (see `get_session`).
    last_used: AtomicU64,
}

impl SessionEntry {
    fn new(client: AgentClient<TcpStream>, now_secs: u64) -> Self {
        Self {
            client: Mutex::new(client),
            last_used: AtomicU64::new(now_secs),
        }
    }

    fn touch(&self, now_secs: u64) {
        self.last_used.store(now_secs, Ordering::Relaxed);
    }
}

type Session = Arc<SessionEntry>;

struct AppState {
    chat_backend: model::ChatBackend,
    sessions: DashMap<Uuid, Session>,
    backend_addr: String,
    start_time: Instant,
    max_sessions: usize,
    #[allow(dead_code)]
    tls_config: spine_core::config::TlsConfig,
    requests_total: AtomicU64,
    errors_total: AtomicU64,
    /// Idle origin connections kept for the stateless namespace endpoints.
    origin_pool: names::OriginPool,
    /// `SPINE_GATEWAY_ALLOW_BACKEND_OVERRIDE=1`, read once at startup in `main`.
    /// When false (the default) `POST /api/sessions` refuses any `backend_addr`
    /// other than the configured one.
    allow_backend_override: bool,
    /// Bounds the CPU-heavy stateless endpoints (`/api/compile`, `/api/parse`).
    cpu_permits: Arc<Semaphore>,
    /// Serialises the capacity check and the insert in `create_session`.
    session_insert_lock: std::sync::Mutex<()>,
    /// Bounds the requests in flight on the routes that take large JSON bodies
    /// (see `limit_large_json`).
    json_permits: Arc<Semaphore>,
    /// Idle time after which a session is reaped. `SPINE_GATEWAY_SESSION_IDLE_SECS`,
    /// read once at startup in `main`.
    session_idle_secs: u64,
    /// The gateway's own authority credentials for its calls to the backend,
    /// from `SPINE_GATEWAY_AUTH_CHAIN`, `_KEY` and `_NODE_KEY` (see
    /// `credentials.rs`), read once at startup in `main`. `None` (the default):
    /// no credentials are attached and nothing changes. `Some`: every command
    /// the gateway sends to the backend is signed with them, so anyone holding
    /// the gateway's bearer token can do what the chain grants.
    credentials: Option<spine_agent::authority::Credentials>,
    /// When the credentials' chain stops being valid, Unix seconds (the
    /// earliest `exp` across its grants); `None` without credentials. Set once
    /// at startup in `main`.
    credentials_expires_at: Option<u64>,
}

/// Concurrent requests the gateway will take on the large-JSON routes.
const JSON_BODY_PERMITS: usize = 8;
/// A session unused for this long is closed (default).
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// How often the reaper looks for idle sessions.
const SESSION_REAP_INTERVAL: Duration = Duration::from_secs(60);
/// Env variable that overrides `SESSION_IDLE_TIMEOUT`, in seconds.
const SESSION_IDLE_ENV: &str = "SPINE_GATEWAY_SESSION_IDLE_SECS";
/// Accepted range of `SPINE_GATEWAY_SESSION_IDLE_SECS`.
const SESSION_IDLE_MIN_SECS: u64 = 60;
const SESSION_IDLE_MAX_SECS: u64 = 86_400;
/// Concurrent compile/parse jobs the gateway will run at once.
const CPU_JOB_PERMITS: usize = 4;
/// How long a caller waits for a compile/parse job.
const CPU_JOB_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest HLS source accepted by `/api/compile` and `/api/sessions/{id}/execute`.
const MAX_HLS_SOURCE_BYTES: usize = 262_144;
/// Largest HTML document accepted by `/api/parse`.
const MAX_PARSE_HTML_BYTES: usize = 2 * 1024 * 1024;
/// Gateway-side deadline for every call to the origin, including connect.
const BACKEND_CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// What a caller is told when the connect in `create_session` fails.
const BACKEND_CONNECT_FAILED: &str = "backend connection failed";

type ApiError = (StatusCode, Json<ErrorResponse>);

impl AppState {
    /// The expiry of the credentials' chain when `now` is at or past it.
    fn credentials_expired_at(&self, now: u64) -> Option<u64> {
        self.credentials_expires_at
            .filter(|expires| now >= *expires)
    }

    /// [`backend_error`] for this gateway's credentials and clock.
    fn backend_error(&self, error: &anyhow::Error) -> ApiError {
        backend_error(
            self.credentials.is_some(),
            self.credentials_expired_at(credentials::now()),
            error,
        )
    }

    fn new(config: &SpineConfig) -> Self {
        Self {
            chat_backend: model::ChatBackend::Disabled,
            sessions: DashMap::new(),
            backend_addr: format!("{}:{}", config.server.host, config.server.port),
            start_time: Instant::now(),
            max_sessions: config.server.max_sessions,
            tls_config: config.tls.clone(),
            requests_total: AtomicU64::new(0),
            errors_total: AtomicU64::new(0),
            origin_pool: names::OriginPool::default(),
            allow_backend_override: false,
            cpu_permits: Arc::new(Semaphore::new(CPU_JOB_PERMITS)),
            session_insert_lock: std::sync::Mutex::new(()),
            json_permits: Arc::new(Semaphore::new(JSON_BODY_PERMITS)),
            session_idle_secs: SESSION_IDLE_TIMEOUT.as_secs(),
            credentials: None,
            credentials_expires_at: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Request / response DTOs
// ---------------------------------------------------------------------------

#[derive(Deserialize, ToSchema)]
struct CreateSessionReq {
    /// Optional backend address override (default: config value)
    #[serde(default)]
    backend_addr: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct SessionInfo {
    session_id: Uuid,
    backend: String,
    /// 32-byte connection `HELLO_ACK.binding` encoded as 64 lowercase hex
    /// characters; used by offline signers to bind `delete_resource` proofs to
    /// this session's native connection.
    binding: String,
}

#[derive(Deserialize, ToSchema)]
struct DeleteResourceReq {
    /// 32-byte Ed25519 publisher/current signing public key, 64 hex chars.
    owner: String,
    /// Fresh 16-byte single-use nonce, 32 hex chars.
    nonce: String,
    /// 64-byte strict Ed25519 signature over `(hash, session.binding, nonce)`,
    /// 128 hex chars.
    proof: String,
}

#[derive(Serialize, ToSchema)]
struct DeleteResourceResponse {
    deleted: bool,
}

#[derive(Deserialize, ToSchema)]
struct NavigateReq {
    url: String,
}

#[derive(Deserialize, ToSchema)]
struct ExecuteHlsReq {
    script: String,
}

#[derive(Deserialize, ToSchema)]
struct ParseHtmlReq {
    html: String,
}

#[derive(Deserialize, ToSchema)]
struct CompileReq {
    source: String,
}

#[derive(Serialize, ToSchema)]
struct UrResponse {
    title: String,
    element_count: usize,
    metadata: std::collections::HashMap<String, String>,
    raw: serde_json::Value,
    /// Where the page came from and what was checked. Absent when the gateway
    /// does not know the page's URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<ProvenanceInfo>,
}

#[derive(Serialize, ToSchema)]
struct HtmlResponse {
    html: String,
    /// Where the page came from and what was checked. Absent when the gateway
    /// does not know the page's URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<ProvenanceInfo>,
}

/// A provenance label for content in a response. The gateway is itself an SDK
/// client: it computes the label from what it checked, and a caller of the
/// gateway cannot check it again. Content is data, not instructions.
#[derive(Serialize, ToSchema)]
struct ProvenanceInfo {
    /// `signed_record`, `content_addressed`, `unsigned_third_party` or
    /// `derived`.
    origin: String,
    /// For `signed_record`: the name of the record.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    /// For `signed_record`: the key in the name, hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    signer: Option<String>,
    /// For `signed_record`: the record's sequence number.
    #[serde(skip_serializing_if = "Option::is_none")]
    sequence: Option<u64>,
    /// For `signed_record` and `content_addressed`: the resource id, hex.
    #[serde(skip_serializing_if = "Option::is_none")]
    content_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content_type: Option<String>,
    /// For `unsigned_third_party`: the URL the gateway asked the node to
    /// fetch.
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    /// For `derived`: what computed the content.
    #[serde(skip_serializing_if = "Option::is_none")]
    derived_by: Option<String>,
    /// For `derived`: the label of the content it was computed from, in this
    /// same shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    derived_from: Option<serde_json::Value>,
    /// Size of the content in bytes.
    size_bytes: u64,
    /// Approximate tokens, `ceil(bytes / 4)` for text; independent of any
    /// model's tokenizer, not for billing or limits. Absent for non-text.
    #[serde(skip_serializing_if = "Option::is_none")]
    approx_tokens: Option<u64>,
    /// True when the bytes were checked against a hash by the gateway. It is
    /// the gateway's check; the caller of this API did not make it.
    verified: bool,
}

impl From<&spine_agent::Provenance> for ProvenanceInfo {
    fn from(label: &spine_agent::Provenance) -> Self {
        use spine_agent::Origin;
        let mut info = ProvenanceInfo {
            origin: label.origin.kind().to_string(),
            name: None,
            signer: None,
            sequence: None,
            content_hash: None,
            content_type: None,
            url: None,
            derived_by: None,
            derived_from: None,
            size_bytes: label.size_bytes,
            approx_tokens: label.approx_tokens,
            verified: label.verified,
        };
        match &label.origin {
            Origin::SignedRecord {
                name,
                signer,
                sequence,
                content_hash,
                content_type,
                ..
            } => {
                info.name = Some(name.clone());
                info.signer = Some(hex_string(signer));
                info.sequence = Some(*sequence);
                info.content_hash = Some(hex_string(content_hash));
                info.content_type = Some(content_type.clone());
            }
            Origin::ContentAddressed {
                content_hash,
                content_type,
                ..
            } => {
                info.content_hash = Some(hex_string(content_hash));
                info.content_type = Some(content_type.clone());
            }
            Origin::UnsignedThirdParty { url, .. } => info.url = Some(url.clone()),
            Origin::Derived { from, by, .. } => {
                info.derived_by = Some(by.clone());
                info.derived_from = serde_json::to_value(ProvenanceInfo::from(&**from)).ok();
            }
        }
        info
    }
}

fn hex_string(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[derive(Serialize, ToSchema)]
struct ExecResponse {
    result: serde_json::Value,
}

#[derive(Serialize, ToSchema)]
struct PingResponse {
    round_trip_ms: u64,
}

#[derive(Serialize, ToSchema)]
struct ParseResponse {
    title: String,
    element_count: usize,
    metadata: std::collections::HashMap<String, String>,
}

#[derive(Serialize, ToSchema)]
struct CompileResponse {
    instruction_count: usize,
    data_bytes: usize,
    exported_functions: Vec<String>,
    capabilities: Vec<String>,
}

#[derive(Serialize, ToSchema)]
struct HealthResponse {
    status: String,
    uptime_secs: u64,
    active_sessions: usize,
    /// When the gateway's own authority chain stops being valid, Unix seconds.
    /// Absent unless the gateway holds credentials (P67).
    #[serde(skip_serializing_if = "Option::is_none")]
    credentials_expires_at: Option<u64>,
}

#[derive(Serialize, ToSchema)]
struct ReadyResponse {
    ready: bool,
    available_slots: usize,
}

#[derive(Debug, Serialize, ToSchema)]
struct ErrorResponse {
    error: String,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn err(status: StatusCode, msg: impl ToString) -> (StatusCode, Json<ErrorResponse>) {
    (
        status,
        Json(ErrorResponse {
            error: msg.to_string(),
        }),
    )
}

/// Look a session up and mark it used now, so every handler that touches a
/// session keeps it from being reaped as idle.
fn get_session(state: &AppState, id: Uuid) -> Result<Session, (StatusCode, Json<ErrorResponse>)> {
    let session = state
        .sessions
        .get(&id)
        .map(|s| Arc::clone(s.value()))
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "session not found"))?;
    session.touch(state.start_time.elapsed().as_secs());
    Ok(session)
}

/// Which sessions are idle: the ids whose last use is more than `idle_secs`
/// before `now` (all values in seconds on the same clock).
fn expired_session_ids(now: u64, idle_secs: u64, last_used: &[(Uuid, u64)]) -> Vec<Uuid> {
    last_used
        .iter()
        .filter(|(_, last)| now.saturating_sub(*last) > idle_secs)
        .map(|(id, _)| *id)
        .collect()
}

/// Parse `SPINE_GATEWAY_SESSION_IDLE_SECS`. Unset gives the default; a value
/// that is not a whole number, or is outside 60..=86400, is an error.
fn parse_session_idle_secs(value: Option<&str>) -> anyhow::Result<u64> {
    let Some(raw) = value else {
        return Ok(SESSION_IDLE_TIMEOUT.as_secs());
    };
    let secs: u64 = raw.trim().parse().map_err(|_| {
        anyhow::anyhow!("{SESSION_IDLE_ENV} must be a whole number of seconds, got {raw:?}")
    })?;
    if !(SESSION_IDLE_MIN_SECS..=SESSION_IDLE_MAX_SECS).contains(&secs) {
        anyhow::bail!(
            "{SESSION_IDLE_ENV} must be between {SESSION_IDLE_MIN_SECS} and \
             {SESSION_IDLE_MAX_SECS} seconds, got {secs}"
        );
    }
    Ok(secs)
}

/// Remove the sessions that have been idle longer than `state.session_idle_secs`.
/// Returns how many were removed.
fn reap_idle_sessions(state: &AppState) -> usize {
    let now = state.start_time.elapsed().as_secs();
    let snapshot: Vec<(Uuid, u64)> = state
        .sessions
        .iter()
        .map(|e| (*e.key(), e.value().last_used.load(Ordering::Relaxed)))
        .collect();
    let mut reaped = 0;
    for id in expired_session_ids(now, state.session_idle_secs, &snapshot) {
        // Decided under the entry's shard lock, so a concurrent `get_session`
        // either refreshed the timestamp before this check (kept) or is handed
        // an entry that is already being removed.
        //
        // `try_lock` rather than only the timestamp: a handler holds the mutex
        // for the whole origin call (up to `BACKEND_CALL_TIMEOUT`), and the
        // timestamp was taken before the call began. A locked mutex means a call
        // is in flight, so the session is in use: keep it and count it as used
        // now, which also makes the idle time run from the end of the call.
        // `try_lock` never waits, so nothing blocks inside the shard lock.
        let removed = state.sessions.remove_if(&id, |_, entry| {
            if entry.client.try_lock().is_err() {
                entry.touch(now);
                return false;
            }
            now.saturating_sub(entry.last_used.load(Ordering::Relaxed)) > state.session_idle_secs
        });
        if removed.is_some() {
            reaped += 1;
        }
    }
    reaped
}

/// Background task: every `SESSION_REAP_INTERVAL`, close idle sessions.
async fn session_reaper(state: Arc<AppState>) {
    let mut tick = tokio::time::interval(SESSION_REAP_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        let reaped = reap_idle_sessions(&state);
        if reaped > 0 {
            tracing::info!(reaped, "closed idle sessions");
        }
    }
}

/// Middleware for the routes that take large JSON bodies. It takes one of
/// `JSON_BODY_PERMITS` permits before the body is read (the `Json` extractor
/// runs inside `next`) and answers 503 when none is free. The permit is held
/// until `next` has produced the response; a streamed response body is not
/// covered, only the work up to the response head.
async fn limit_large_json(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let Ok(permit) = Arc::clone(&state.json_permits).try_acquire_owned() else {
        return err(
            StatusCode::SERVICE_UNAVAILABLE,
            "server busy, try again later",
        )
        .into_response();
    };
    let response = next.run(req).await;
    drop(permit);
    response
}

/// Whether the operator's `SPINE_GATEWAY_ALLOW_BACKEND_OVERRIDE` value turns the
/// override on. Only the exact value `1` does.
fn backend_override_enabled(value: Option<&str>) -> bool {
    value == Some("1")
}

/// Pick the address `create_session` connects to. No address, or the configured
/// one, is always allowed; any other address only when the operator allowed
/// overrides. `None` means refuse.
fn select_backend_addr<'a>(
    requested: Option<&'a str>,
    configured: &'a str,
    allow_override: bool,
) -> Option<&'a str> {
    match requested {
        None => Some(configured),
        Some(a) if a == configured => Some(a),
        Some(a) if allow_override => Some(a),
        Some(_) => None,
    }
}

/// What a caller is told when it asks for another backend and overrides are off.
const OVERRIDE_REFUSED: &str = "backend_addr override is not permitted";
/// What a caller is told when it asks for another backend while the gateway
/// holds authority credentials.
const CREDENTIALS_PIN_REFUSED: &str = "backend_addr override is not permitted while the gateway \
     holds authority credentials: they are bound to the configured node";

/// [`select_backend_addr`] with the credentials taken into account. The
/// gateway's credentials name one node's key, so with them configured a session
/// may use only the configured address, whatever `allow_override` says: an
/// invocation signed for one node must not be addressed to another, and signed
/// invocations must not be sent to an address a caller chose. Both refusals are
/// 403.
fn select_backend_addr_for<'a>(
    requested: Option<&'a str>,
    configured: &'a str,
    allow_override: bool,
    credentials_on: bool,
) -> Result<&'a str, &'static str> {
    if credentials_on {
        return match requested {
            None => Ok(configured),
            Some(a) if a == configured => Ok(a),
            Some(_) => Err(CREDENTIALS_PIN_REFUSED),
        };
    }
    select_backend_addr(requested, configured, allow_override).ok_or(OVERRIDE_REFUSED)
}

/// The HTTP answer for a failed call to the backend.
///
/// With credentials configured, the node's refusal for lack of authority
/// (`authority_step_N`: the gateway's chain does not cover the command, has
/// expired or was revoked) is 403 and is never retried. Every other failure,
/// and every failure without credentials, is 502: a connection that failed, a
/// node that is not in mode `required` (the client refuses before it signs), a
/// receipt that does not verify, a command that failed for its own reasons.
///
/// `expired_at` is the time the credentials' chain ran out when the gateway
/// knows that has passed: the 403 then says so, so the operator sees that the
/// gateway needs a fresh chain and not a wider one.
fn backend_error(credentials_on: bool, expired_at: Option<u64>, error: &anyhow::Error) -> ApiError {
    if credentials_on && credentials::is_authority_refusal(error) {
        match expired_at {
            Some(expired_at) => err(
                StatusCode::FORBIDDEN,
                format!(
                    "the gateway's authority credentials have expired (the chain ran out at Unix \
                     time {expired_at}); restart the gateway with a fresh chain: {error}"
                ),
            ),
            None => err(StatusCode::FORBIDDEN, error),
        }
    } else {
        err(StatusCode::BAD_GATEWAY, error)
    }
}

/// Refuse an oversized input with 413 (checked before any permit is taken).
fn check_size(len: usize, max: usize, what: &str) -> Result<(), ApiError> {
    if len > max {
        Err(err(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("{what} exceeds {max} bytes"),
        ))
    } else {
        Ok(())
    }
}

/// Run CPU-bound work on the blocking pool behind the shared semaphore.
///
/// With no free permit this answers 503 at once. The permit moves into the
/// blocking closure, so it is released when the work really ends. The 10 s
/// timeout only stops the caller waiting (504): `spawn_blocking` work cannot be
/// cancelled, so the blocking thread keeps running to completion and it is the
/// permit that bounds how many such threads exist. A panic in the job is a 500.
async fn run_cpu_job<T, F>(state: &AppState, job: F) -> Result<T, ApiError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = Arc::clone(&state.cpu_permits)
        .try_acquire_owned()
        .map_err(|_| {
            err(
                StatusCode::SERVICE_UNAVAILABLE,
                "server busy, try again later",
            )
        })?;
    let handle = tokio::task::spawn_blocking(move || {
        let out = job();
        drop(permit);
        out
    });
    match tokio::time::timeout(CPU_JOB_TIMEOUT, handle).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => {
            tracing::error!("blocking job failed: {e}");
            Err(err(StatusCode::INTERNAL_SERVER_ERROR, "internal error"))
        }
        Err(_) => Err(err(StatusCode::GATEWAY_TIMEOUT, "processing timed out")),
    }
}

/// Await one call to the origin with the gateway-side deadline: 502 with the
/// backend's error (403 for an authority refusal when credentials are
/// configured, see `backend_error`), or 504 when `BACKEND_CALL_TIMEOUT` passes.
///
/// A call abandoned at the deadline leaves its request on the connection and
/// its reply unread, so the client is no longer in step with the origin. The
/// session is removed; the connection closes when the caller lets go of it.
async fn backend_call<T>(
    state: &AppState,
    id: Uuid,
    fut: impl std::future::Future<Output = anyhow::Result<T>>,
) -> Result<T, ApiError> {
    match tokio::time::timeout(BACKEND_CALL_TIMEOUT, fut).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(state.backend_error(&e)),
        Err(_) => {
            state.sessions.remove(&id);
            Err(err(
                StatusCode::GATEWAY_TIMEOUT,
                "backend timed out; the session was closed",
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Create a new agent session
#[utoipa::path(
    post, path = "/api/sessions",
    tag = "sessions",
    request_body = CreateSessionReq,
    responses(
        (status = 201, description = "Session created", body = SessionInfo),
        (status = 403, description = "backend_addr override not permitted (always, while the gateway holds authority credentials)", body = ErrorResponse),
        (status = 502, description = "Backend connection failed", body = ErrorResponse),
        (status = 503, description = "Capacity exceeded", body = ErrorResponse),
    )
)]
async fn create_session(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateSessionReq>,
) -> Result<(StatusCode, Json<SessionInfo>), (StatusCode, Json<ErrorResponse>)> {
    state.requests_total.fetch_add(1, Ordering::Relaxed);
    let addr = match select_backend_addr_for(
        req.backend_addr.as_deref(),
        &state.backend_addr,
        state.allow_backend_override,
        state.credentials.is_some(),
    ) {
        Ok(addr) => addr,
        Err(message) => {
            state.errors_total.fetch_add(1, Ordering::Relaxed);
            return Err(err(StatusCode::FORBIDDEN, message));
        }
    };
    if state.sessions.len() >= state.max_sessions {
        state.errors_total.fetch_add(1, Ordering::Relaxed);
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "max sessions reached"));
    }
    // The caller only ever sees one fixed message; refused, timed out and
    // unresolved are not distinguishable from outside.
    let client = match tokio::time::timeout(BACKEND_CALL_TIMEOUT, AgentClient::connect(addr)).await
    {
        Ok(Ok(c)) => credentials::attach(state.credentials.as_ref(), c),
        Ok(Err(e)) => {
            tracing::warn!(backend = %addr, "backend connect failed: {e}");
            state.errors_total.fetch_add(1, Ordering::Relaxed);
            return Err(err(StatusCode::BAD_GATEWAY, BACKEND_CONNECT_FAILED));
        }
        Err(_) => {
            tracing::warn!(backend = %addr, "backend connect timed out");
            state.errors_total.fetch_add(1, Ordering::Relaxed);
            return Err(err(StatusCode::BAD_GATEWAY, BACKEND_CONNECT_FAILED));
        }
    };
    let binding = encode_hex(&client.binding());
    // The check above ran before the await, so concurrent creates can all have
    // passed it. Re-check and insert together under a lock.
    let id = Uuid::new_v4();
    let inserted = {
        let _guard = state
            .session_insert_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if state.sessions.len() >= state.max_sessions {
            false
        } else {
            state.sessions.insert(
                id,
                Arc::new(SessionEntry::new(
                    client,
                    state.start_time.elapsed().as_secs(),
                )),
            );
            true
        }
    };
    if !inserted {
        state.errors_total.fetch_add(1, Ordering::Relaxed);
        return Err(err(StatusCode::SERVICE_UNAVAILABLE, "max sessions reached"));
    }
    Ok((
        StatusCode::CREATED,
        Json(SessionInfo {
            session_id: id,
            backend: addr.to_string(),
            binding,
        }),
    ))
}

/// Delete a session
#[utoipa::path(
    delete, path = "/api/sessions/{id}",
    tag = "sessions",
    params(("id" = Uuid, Path, description = "Session UUID")),
    responses(
        (status = 204, description = "Session deleted"),
        (status = 404, description = "Not found", body = ErrorResponse),
    )
)]
async fn delete_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    state
        .sessions
        .remove(&id)
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "session not found"))?;
    Ok(StatusCode::NO_CONTENT)
}

/// Navigate to a URL
#[utoipa::path(
    post, path = "/api/sessions/{id}/navigate",
    tag = "browse",
    params(("id" = Uuid, Path, description = "Session UUID")),
    request_body = NavigateReq,
    responses(
        (status = 200, description = "Navigated"),
        (status = 404, description = "Session not found", body = ErrorResponse),
        (status = 502, description = "Backend error", body = ErrorResponse),
    )
)]
#[instrument(skip_all, fields(id = %id))]
async fn navigate(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<NavigateReq>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    state.requests_total.fetch_add(1, Ordering::Relaxed);
    let session = get_session(&state, id)?;
    let mut client = session.client.lock().await;
    backend_call(&state, id, client.navigate(&req.url)).await?;
    Ok(StatusCode::OK)
}

/// Get Unified Representation of current page
#[utoipa::path(
    get, path = "/api/sessions/{id}/ur",
    tag = "browse",
    params(("id" = Uuid, Path, description = "Session UUID")),
    responses(
        (status = 200, body = UrResponse),
        (status = 404, body = ErrorResponse),
        (status = 502, body = ErrorResponse),
    )
)]
async fn get_ur(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<UrResponse>, (StatusCode, Json<ErrorResponse>)> {
    let session = get_session(&state, id)?;
    let mut client = session.client.lock().await;
    // A session that has not navigated has no URL to label the page with, and
    // no page either: it is answered as before, without a label.
    let (ur, provenance) = if client.page_url().is_some() {
        let labelled = backend_call(&state, id, client.get_ur_labelled()).await?;
        let (ur, label) = labelled.into_parts();
        (ur, Some(ProvenanceInfo::from(&label)))
    } else {
        (backend_call(&state, id, client.get_ur()).await?, None)
    };
    Ok(Json(UrResponse {
        title: ur.title.clone(),
        element_count: ur.elements.len(),
        metadata: ur.metadata.clone(),
        raw: serde_json::to_value(&ur).unwrap_or_default(),
        provenance,
    }))
}

/// Get raw HTML of current page
#[utoipa::path(
    get, path = "/api/sessions/{id}/html",
    tag = "browse",
    params(("id" = Uuid, Path, description = "Session UUID")),
    responses(
        (status = 200, body = HtmlResponse),
        (status = 404, body = ErrorResponse),
        (status = 502, body = ErrorResponse),
    )
)]
async fn get_html(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<HtmlResponse>, (StatusCode, Json<ErrorResponse>)> {
    let session = get_session(&state, id)?;
    let mut client = session.client.lock().await;
    // As in `get_ur`: with no navigation there is no URL and no label.
    if client.page_url().is_some() {
        let labelled = backend_call(&state, id, client.get_raw_html_labelled()).await?;
        let (html, label) = labelled.into_parts();
        return Ok(Json(HtmlResponse {
            html,
            provenance: Some(ProvenanceInfo::from(&label)),
        }));
    }
    let html = backend_call(&state, id, client.get_raw_html()).await?;
    Ok(Json(HtmlResponse {
        html,
        provenance: None,
    }))
}

/// Execute an HLS script
#[utoipa::path(
    post, path = "/api/sessions/{id}/execute",
    tag = "compute",
    params(("id" = Uuid, Path, description = "Session UUID")),
    request_body = ExecuteHlsReq,
    responses(
        (status = 200, body = ExecResponse),
        (status = 404, body = ErrorResponse),
        (status = 502, body = ErrorResponse),
    )
)]
#[instrument(skip_all, fields(id = %id))]
async fn execute_hls(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
    Json(req): Json<ExecuteHlsReq>,
) -> Result<Json<ExecResponse>, (StatusCode, Json<ErrorResponse>)> {
    state.requests_total.fetch_add(1, Ordering::Relaxed);
    // The client compiles the script while the session mutex is held.
    check_size(req.script.len(), MAX_HLS_SOURCE_BYTES, "script")?;
    let session = get_session(&state, id)?;
    let mut client = session.client.lock().await;
    let result = backend_call(&state, id, client.execute_hls(&req.script)).await?;
    Ok(Json(ExecResponse {
        result: serde_json::to_value(&result).unwrap_or_default(),
    }))
}

/// Ping a session (measure round-trip)
#[utoipa::path(
    get, path = "/api/sessions/{id}/ping",
    tag = "browse",
    params(("id" = Uuid, Path, description = "Session UUID")),
    responses(
        (status = 200, body = PingResponse),
        (status = 404, body = ErrorResponse),
        (status = 502, body = ErrorResponse),
    )
)]
async fn ping_session(
    State(state): State<Arc<AppState>>,
    Path(id): Path<Uuid>,
) -> Result<Json<PingResponse>, (StatusCode, Json<ErrorResponse>)> {
    let session = get_session(&state, id)?;
    let mut client = session.client.lock().await;
    let ms = backend_call(&state, id, client.ping()).await?;
    Ok(Json(PingResponse { round_trip_ms: ms }))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn parse_fixed_hex<const N: usize>(raw: &str, field: &str) -> Result<[u8; N], ApiError> {
    let trimmed = raw.trim();
    if trimmed.len() != N * 2 || !trimmed.is_ascii() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("{field} must be {} hex characters", N * 2),
        ));
    }
    let mut out = [0u8; N];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = &trimmed[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(pair, 16).map_err(|_| {
            err(
                StatusCode::BAD_REQUEST,
                format!("{field} must be valid hex"),
            )
        })?;
    }
    Ok(out)
}

/// Delete a content-addressed resource from the origin using an offline
/// publisher proof bound to this session's `binding`.
#[utoipa::path(
    delete, path = "/api/sessions/{id}/resources/{hash}",
    tag = "names",
    params(
        ("id" = Uuid, Path, description = "Session UUID"),
        ("hash" = String, Path, description = "32-byte resource hash (64 hex chars)")
    ),
    request_body = DeleteResourceReq,
    responses(
        (status = 200, description = "Deletion evaluated by origin", body = DeleteResourceResponse),
        (status = 400, description = "Malformed hex fields", body = ErrorResponse),
        (status = 403, description = "Invalid/replayed delete proof or authority refusal", body = ErrorResponse),
        (status = 404, description = "Session not found", body = ErrorResponse),
        (status = 502, description = "Origin error", body = ErrorResponse),
    )
)]
async fn delete_session_resource(
    State(state): State<Arc<AppState>>,
    Path((id, hash_hex)): Path<(Uuid, String)>,
    Json(req): Json<DeleteResourceReq>,
) -> Result<Json<DeleteResourceResponse>, ApiError> {
    let hash = parse_fixed_hex::<32>(&hash_hex, "hash")?;
    let owner = parse_fixed_hex::<32>(&req.owner, "owner")?;
    let nonce = parse_fixed_hex::<16>(&req.nonce, "nonce")?;
    let proof = parse_fixed_hex::<64>(&req.proof, "proof")?;

    let session = get_session(&state, id)?;
    let mut client = session.client.lock().await;
    match tokio::time::timeout(
        BACKEND_CALL_TIMEOUT,
        client.delete_resource_with_proof(hash, owner, nonce, proof),
    )
    .await
    {
        Ok(Ok(deleted)) => Ok(Json(DeleteResourceResponse { deleted })),
        Ok(Err(e)) => {
            if let Some(spine_protocol::native::NativeError::Remote { code, .. }) =
                e.downcast_ref::<spine_protocol::native::NativeError>()
            {
                if code == "delete_refused" {
                    return Err(err(StatusCode::FORBIDDEN, e));
                }
            }
            Err(state.backend_error(&e))
        }
        Err(_) => {
            state.sessions.remove(&id);
            Err(err(
                StatusCode::GATEWAY_TIMEOUT,
                "backend timed out; the session was closed",
            ))
        }
    }
}

/// Parse HTML to Unified Representation (stateless)
#[utoipa::path(
    post, path = "/api/parse",
    tag = "compute",
    request_body = ParseHtmlReq,
    responses(
        (status = 200, body = ParseResponse),
        (status = 400, body = ErrorResponse),
        (status = 413, body = ErrorResponse),
        (status = 503, body = ErrorResponse),
        (status = 504, body = ErrorResponse),
    )
)]
async fn parse_html_endpoint(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ParseHtmlReq>,
) -> Result<Json<ParseResponse>, (StatusCode, Json<ErrorResponse>)> {
    check_size(req.html.len(), MAX_PARSE_HTML_BYTES, "html")?;
    let html = req.html;
    let ur = run_cpu_job(&state, move || parse_html(&html))
        .await?
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(ParseResponse {
        title: ur.title,
        element_count: ur.elements.len(),
        metadata: ur.metadata,
    }))
}

/// Compile HLS source to binary (stateless)
#[utoipa::path(
    post, path = "/api/compile",
    tag = "compute",
    request_body = CompileReq,
    responses(
        (status = 200, body = CompileResponse),
        (status = 400, body = ErrorResponse),
        (status = 413, body = ErrorResponse),
        (status = 503, body = ErrorResponse),
        (status = 504, body = ErrorResponse),
    )
)]
async fn compile_hls(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CompileReq>,
) -> Result<Json<CompileResponse>, (StatusCode, Json<ErrorResponse>)> {
    check_size(req.source.len(), MAX_HLS_SOURCE_BYTES, "source")?;
    let source = req.source;
    let binary = run_cpu_job(&state, move || Compiler::compile(&source))
        .await?
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    Ok(Json(CompileResponse {
        instruction_count: binary.instructions.len(),
        data_bytes: binary.data.len(),
        exported_functions: binary.exported_functions.keys().cloned().collect(),
        capabilities: binary.capabilities,
    }))
}

/// Health check
#[utoipa::path(
    get, path = "/health",
    tag = "ops",
    responses((status = 200, body = HealthResponse))
)]
async fn health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".into(),
        uptime_secs: state.start_time.elapsed().as_secs(),
        active_sessions: state.sessions.len(),
        credentials_expires_at: state.credentials_expires_at,
    })
}

/// Readiness check
#[utoipa::path(
    get, path = "/ready",
    tag = "ops",
    responses((status = 200, body = ReadyResponse))
)]
async fn ready(State(state): State<Arc<AppState>>) -> Json<ReadyResponse> {
    let available = state.max_sessions.saturating_sub(state.sessions.len());
    Json(ReadyResponse {
        ready: available > 0,
        available_slots: available,
    })
}

/// Request payload for `POST /v1/tools` forwarding to the live `spine-core` origin.
#[derive(Deserialize)]
struct ToolInvokeReq {
    name: String,
    #[serde(default)]
    args: serde_json::Value,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    dry_run: bool,
    /// Optional caller origin (`"model"` enables strict effect-class gating so
    /// model-emitted tool calls cannot invoke mutating/unknown tools without
    /// explicit `allow_mutating`).
    #[serde(default)]
    caller: Option<String>,
    #[serde(default)]
    allow_mutating: bool,
}

/// Query the live `spine-core` origin's advertised capabilities (`GET /v1/capabilities`).
async fn list_origin_capabilities(
    State(state): State<Arc<AppState>>,
) -> Result<Json<spine_protocol::CapabilityAdvertisement>, (StatusCode, Json<ErrorResponse>)> {
    let ad = names::with_origin(&state, |client| {
        Box::pin(async move {
            client
                .query_capabilities(spine_protocol::CapabilitySelector::All)
                .await
        })
    })
    .await
    .map_err(|e| names::upstream(&state, e))?;
    Ok(Json(ad))
}

/// Parse an optional W3C `traceparent` HTTP header. Absent returns `Ok(None)`;
/// a present malformed header returns `400 Bad Request` without echoing untrusted bytes.
fn parse_traceparent_header(
    headers: &axum::http::HeaderMap,
) -> Result<Option<spine_protocol::TraceContext>, ApiError> {
    let Some(raw) = headers.get("traceparent") else {
        return Ok(None);
    };
    let text = raw
        .to_str()
        .map_err(|_| err(StatusCode::BAD_REQUEST, "invalid traceparent header"))?;
    spine_protocol::TraceContext::from_traceparent(text.trim())
        .map(Some)
        .ok_or_else(|| err(StatusCode::BAD_REQUEST, "invalid traceparent header"))
}

/// Invoke a tool on the live `spine-core` origin (`POST /v1/tools`), honouring
/// idempotency keys, dry-run previews, W3C `traceparent` propagation, and
/// model-issued tool-call effect gating.
async fn invoke_origin_tool(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    crate::bounded_json::BoundedJson(req): crate::bounded_json::BoundedJson<ToolInvokeReq>,
) -> Result<
    (axum::http::HeaderMap, Json<spine_protocol::ToolOutcome>),
    (StatusCode, Json<ErrorResponse>),
> {
    let trace = parse_traceparent_header(&headers)?;
    let traceparent = trace.as_ref().map(|t| t.to_traceparent());
    if req.caller.as_deref() == Some("model") {
        let ad = names::with_origin(&state, |client| {
            Box::pin(async move {
                client
                    .query_capabilities(spine_protocol::CapabilitySelector::All)
                    .await
            })
        })
        .await
        .map_err(|e| names::upstream(&state, e))?;
        let cap = ad.capabilities.iter().find(|c| c.uri == req.name);
        let probe = spine_protocol::ToolCall {
            name: req.name.clone(),
            args: req.args.clone(),
            trace: trace.clone(),
            idempotency_key: req.idempotency_key.clone(),
            dry_run: req.dry_run.then_some(true),
        };
        if let Err(reason) =
            spine_core::tools::gate_model_tool_call(&probe, cap, req.allow_mutating)
        {
            return Err(err(StatusCode::FORBIDDEN, reason));
        }
    }
    let name = req.name;
    let args = req.args;
    let idempotency_key = req.idempotency_key;
    let dry_run = req.dry_run;
    let outcome = names::with_origin(&state, move |client| {
        let name = name.clone();
        let args = args.clone();
        let idempotency_key = idempotency_key.clone();
        let trace = trace.clone();
        Box::pin(async move {
            client
                .call_tool_with_trace(&name, args, idempotency_key, dry_run, trace)
                .await
        })
    })
    .await
    .map_err(|e| names::upstream(&state, e))?;
    let mut resp_headers = axum::http::HeaderMap::new();
    if let Some(tp) = traceparent {
        if let Ok(val) = axum::http::HeaderValue::from_str(&tp) {
            resp_headers.insert(
                axum::http::header::HeaderName::from_static("traceparent"),
                val,
            );
        }
    }
    Ok((resp_headers, Json(outcome)))
}

/// Prometheus-compatible metrics endpoint
async fn metrics(State(state): State<Arc<AppState>>) -> Response {
    let uptime = state.start_time.elapsed().as_secs();
    let sessions = state.sessions.len();
    let requests = state.requests_total.load(Ordering::Relaxed);
    let errors = state.errors_total.load(Ordering::Relaxed);
    let idle_origins = state.origin_pool.idle_count();

    let body = format!(
        "# HELP spine_gateway_uptime_seconds Gateway uptime in seconds\n\
         # TYPE spine_gateway_uptime_seconds gauge\n\
         spine_gateway_uptime_seconds {}\n\
         # HELP spine_gateway_active_sessions Number of active sessions\n\
         # TYPE spine_gateway_active_sessions gauge\n\
         spine_gateway_active_sessions {}\n\
         # HELP spine_gateway_requests_total Total API requests\n\
         # TYPE spine_gateway_requests_total counter\n\
         spine_gateway_requests_total {}\n\
         # HELP spine_gateway_errors_total Total API errors\n\
         # TYPE spine_gateway_errors_total counter\n\
         spine_gateway_errors_total {}\n\
         # HELP spine_gateway_idle_origin_connections Pooled connections to the SPINE origin\n\
         # TYPE spine_gateway_idle_origin_connections gauge\n\
         spine_gateway_idle_origin_connections {}\n",
        uptime, sessions, requests, errors, idle_origins
    );

    Response::builder()
        .header("content-type", "text/plain; version=0.0.4")
        .body(body.into())
        .unwrap()
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

/// Install the FIPS-shaped rustls `CryptoProvider` when the `fips`
/// feature is enabled at compile time. With `fips` off this is a
/// no-op and rustls keeps using the default `ring` backend.
///
/// The actual FIPS-validated module is provided by AWS-LC compiled
/// with `AWS_LC_FIPS=1`; this function only wires the integration
/// point. See `SECURITY_AUDIT.md § 2` for the deployer toolchain.
#[cfg(feature = "fips")]
fn install_fips_provider() -> anyhow::Result<()> {
    use anyhow::anyhow;
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .map_err(|_| {
            anyhow!(
                "could not install aws-lc-rs as the rustls default CryptoProvider \
                 — another provider is already installed in this process"
            )
        })?;
    tracing::info!(
        "FIPS mode: aws-lc-rs CryptoProvider installed as rustls default. \
         For an end-to-end FIPS-validated build, also rebuild aws-lc-rs with \
         AWS_LC_FIPS=1."
    );
    Ok(())
}

#[cfg(not(feature = "fips"))]
fn install_fips_provider() -> anyhow::Result<()> {
    Ok(())
}

/// Assemble the gateway's router: routes, Swagger UI, body limits, the
/// large-JSON concurrency limit and (outermost) bearer auth.
///
/// Layer order, outermost first (a later `.layer` wraps everything added before it):
///
/// 1. bearer auth (`auth::require_bearer`; absent in `Unauthenticated` mode),
///    so an unauthenticated request is refused before anything below runs;
/// 2. `DefaultBodyLimit` 8 MiB for every route;
/// 3. on the large-JSON routes only: `DefaultBodyLimit` 40 MiB (`/v1/resources`
///    only, overriding 2.), then `limit_large_json`, which takes a permit;
/// 4. the handler, whose `Json` or `BoundedJson` extractor is the first thing to read the body.
///
/// So a request takes a permit only after it passed auth, and before its body is read.
fn build_router(state: Arc<AppState>, mode: auth::AuthMode) -> Router {
    let big_json = || axum::middleware::from_fn_with_state(Arc::clone(&state), limit_large_json);
    let app = Router::new()
        // Session management
        .route("/api/sessions", post(create_session))
        .route("/api/sessions/{id}", delete(delete_session))
        // Browse
        .route("/api/sessions/{id}/navigate", post(navigate))
        .route("/api/sessions/{id}/ur", get(get_ur))
        .route("/api/sessions/{id}/html", get(get_html))
        .route("/api/sessions/{id}/ping", get(ping_session))
        .route(
            "/api/sessions/{id}/resources/{hash}",
            delete(delete_session_resource),
        )
        // Compute
        .route("/api/sessions/{id}/execute", post(execute_hls))
        .route("/api/parse", post(parse_html_endpoint))
        .route("/api/compile", post(compile_hls))
        // Agentic surface — OpenAI-compatible chat/completions + capability
        // discovery. Bridges SPINE StreamToken frames to SSE.
        .route(
            "/v1/chat/completions",
            post(model::chat_completions).layer(big_json()),
        )
        .route("/v1/agentic/capabilities", get(agentic_sse::capabilities))
        .route("/v1/capabilities", get(list_origin_capabilities))
        .route("/v1/tools", post(invoke_origin_tool).layer(big_json()))
        // Neural encoder-decoder protocols — embeddings + codec catalog.
        .route(
            "/v1/embeddings",
            post(agentic_sse::embeddings).layer(big_json()),
        )
        .route("/v1/agentic/codecs", get(agentic_sse::codecs))
        // Namespace — spine:// resolution for clients that speak only HTTP.
        // Stateless, so deliberately not under /api/sessions/{id}.
        .route(
            "/v1/names/resolve",
            get(names::resolve_name).merge(post(names::resolve_names).layer(big_json())),
        )
        .route("/v1/names/providers", get(names::find_providers))
        .route(
            "/v1/names/publish",
            post(names::publish_name).layer(big_json()),
        )
        .route("/v1/names/endpoints", get(names::fetch_name))
        .route("/v1/names/crawl", get(names::crawl_names))
        .route(
            "/v1/resources",
            get(names::download_resource)
                .post(names::upload_resource)
                .layer::<_, std::convert::Infallible>(big_json())
                .layer(DefaultBodyLimit::max(40 * 1024 * 1024)),
        )
        // Ops
        .route("/health", get(health))
        .route("/ready", get(ready))
        .route("/metrics", get(metrics))
        // Swagger UI
        .merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", ApiDoc::openapi()))
        // Bound every POST body so an unbounded request cannot exhaust
        // gateway RAM before any handler validates it. 8 MiB is enough
        // for embedding batches of a few hundred sentences or for
        // moderately-sized HLS programs; deployments that need larger
        // bodies should override per-route.
        .layer(DefaultBodyLimit::max(8 * 1024 * 1024))
        .with_state(Arc::clone(&state));

    match mode {
        auth::AuthMode::Bearer(cfg) => {
            tracing::info!("Bearer-token auth ENABLED (SPINE_GATEWAY_BEARER_TOKEN set)");
            app.layer(axum::middleware::from_fn(move |req, next| {
                let cfg = cfg.clone();
                async move { auth::require_bearer(cfg, req, next).await }
            }))
        }
        auth::AuthMode::Unauthenticated => {
            tracing::warn!(
                "Bearer-token auth DISABLED via SPINE_GATEWAY_ALLOW_UNAUTH=1. \
                 Public exposure without auth is appropriate ONLY for local \
                 dev or when an upstream proxy authenticates."
            );
            app
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    // Install the FIPS provider before anything else touches rustls —
    // CryptoProvider can only be installed once per process and must
    // happen before the first TLS handshake.
    install_fips_provider()?;

    let config = SpineConfig::try_load()?;
    let gateway_port = config.server.metrics_port + 1; // 9091

    let mut state = AppState::new(&config);
    state.chat_backend = model::ChatBackend::from_env()?;
    state.allow_backend_override = backend_override_enabled(
        std::env::var("SPINE_GATEWAY_ALLOW_BACKEND_OVERRIDE")
            .ok()
            .as_deref(),
    );
    if state.allow_backend_override {
        tracing::warn!(
            "SPINE_GATEWAY_ALLOW_BACKEND_OVERRIDE=1: POST /api/sessions will connect \
             to any backend_addr a caller supplies. Every gateway user can then make \
             the gateway open TCP connections to arbitrary hosts."
        );
    }
    state.session_idle_secs =
        parse_session_idle_secs(std::env::var(SESSION_IDLE_ENV).ok().as_deref())?;
    // Opt-in authority credentials. A bad or partial setting is an error here,
    // before anything listens: the gateway never falls back to calling the
    // backend without the credentials it was told to use.
    state.credentials = credentials::credentials_from_env()?;
    if let Some(credentials) = &state.credentials {
        // The chain's own window: an expired chain can do nothing, so refuse to
        // start; a chain about to expire is the operator's to renew.
        let window = credentials::chain_window(credentials)?;
        if let Some(warning) = credentials::check_window(window, credentials::now())? {
            tracing::warn!("{warning}");
        }
        state.credentials_expires_at = Some(window.expires);
        tracing::warn!(
            node = %spine_core::authority_files::to_hex(&credentials.node()),
            "Authority credentials ENABLED ({}, {}, {}): the gateway signs every command it \
             sends to the backend. Anyone who holds the gateway's bearer token can now do \
             everything the gateway's chain grants. Keep the chain narrow and short-lived; \
             per-caller authority is not implemented.",
            credentials::CHAIN_ENV,
            credentials::KEY_ENV,
            credentials::NODE_KEY_ENV,
        );
        if state.allow_backend_override {
            tracing::warn!(
                "SPINE_GATEWAY_ALLOW_BACKEND_OVERRIDE=1 is ignored while authority credentials \
                 are configured: sessions use the configured backend only"
            );
        }
    }
    let state = Arc::new(state);
    tokio::spawn(session_reaper(Arc::clone(&state)));

    // v1.3.0 secure-by-default auth contract: the gateway refuses to
    // start unless the deployer has made an explicit choice via
    // SPINE_GATEWAY_BEARER_TOKEN (recommended) or
    // SPINE_GATEWAY_ALLOW_UNAUTH=1 (explicit dev-mode opt-out). See
    // src/auth.rs for the full contract.
    let mode = match auth::AuthMode::resolve() {
        Ok(m) => m,
        Err(e) => {
            // Don't go through tracing — the deployer needs to see this
            // even if their subscriber isn't wired up yet.
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let app = build_router(state, mode);

    let gateway_addr = format!("{}:{gateway_port}", config.server.host);
    let listener = tokio::net::TcpListener::bind(&gateway_addr).await?;
    tracing::info!("SPINE Gateway listening on http://{gateway_addr}");
    tracing::info!("Swagger UI: http://{gateway_addr}/swagger-ui/");
    tracing::info!("Backend: {}:{}", config.server.host, config.server.port);

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            tracing::info!("Gateway shutting down...");
        })
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_openapi_schema_valid() {
        let doc = ApiDoc::openapi();
        let json = serde_json::to_string_pretty(&doc).unwrap();
        assert!(json.contains("/api/sessions"));
        assert!(json.contains("/api/sessions"));
        assert!(json.contains("/health"));
    }

    #[test]
    fn test_error_response() {
        let (status, Json(body)) = err(StatusCode::NOT_FOUND, "gone");
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body.error, "gone");
    }

    #[test]
    fn test_health_response_serialization() {
        let h = HealthResponse {
            status: "ok".into(),
            uptime_secs: 42,
            active_sessions: 3,
            credentials_expires_at: None,
        };
        let json = serde_json::to_string(&h).unwrap();
        assert!(json.contains("\"status\":\"ok\""));
        assert!(!json.contains("credentials_expires_at"));
        let h = HealthResponse {
            credentials_expires_at: Some(1_700_000_000),
            ..h
        };
        let json = serde_json::to_string(&h).unwrap();
        assert!(json.contains("\"credentials_expires_at\":1700000000"));
    }

    #[test]
    fn test_compile_hls_offline() {
        let binary = Compiler::compile("let x = 1 + 2").unwrap();
        assert!(!binary.instructions.is_empty());
    }

    #[test]
    fn test_parse_html_offline() {
        let ur =
            parse_html("<html><head><title>Test</title></head><body><p>Hello</p></body></html>")
                .unwrap();
        assert_eq!(ur.title, "Test");
    }

    #[test]
    fn test_app_state_counters() {
        let config = SpineConfig::default();
        let state = AppState::new(&config);
        assert_eq!(state.requests_total.load(Ordering::Relaxed), 0);
        assert_eq!(state.errors_total.load(Ordering::Relaxed), 0);
        state.requests_total.fetch_add(5, Ordering::Relaxed);
        state.errors_total.fetch_add(2, Ordering::Relaxed);
        assert_eq!(state.requests_total.load(Ordering::Relaxed), 5);
        assert_eq!(state.errors_total.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn test_grafana_dashboard_exists() {
        assert!(
            std::path::Path::new("deploy/grafana/spine-dashboard.json").exists()
                || std::path::Path::new("../deploy/grafana/spine-dashboard.json").exists()
                || std::path::Path::new("../../deploy/grafana/spine-dashboard.json").exists()
        );
    }

    #[test]
    fn test_session_info_serialization() {
        let id = Uuid::new_v4();
        let info = SessionInfo {
            session_id: id,
            backend: "127.0.0.1:9000".into(),
            binding: "00".repeat(32),
        };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains(&id.to_string()));
        assert!(json.contains("127.0.0.1:9000"));
    }

    #[test]
    fn test_navigate_req_deserialization() {
        let json = r#"{"url":"https://example.com"}"#;
        let req: NavigateReq = serde_json::from_str(json).unwrap();
        assert_eq!(req.url, "https://example.com");
    }

    #[test]
    fn test_execute_hls_req_deserialization() {
        let json = r#"{"script":"let x = 1 + 2"}"#;
        let req: ExecuteHlsReq = serde_json::from_str(json).unwrap();
        assert_eq!(req.script, "let x = 1 + 2");
    }

    #[test]
    fn test_parse_html_req_deserialization() {
        let json = r#"{"html":"<p>Hello</p>"}"#;
        let req: ParseHtmlReq = serde_json::from_str(json).unwrap();
        assert_eq!(req.html, "<p>Hello</p>");
    }

    #[test]
    fn test_compile_req_deserialization() {
        let json = r#"{"source":"let x = 42"}"#;
        let req: CompileReq = serde_json::from_str(json).unwrap();
        assert_eq!(req.source, "let x = 42");
    }

    #[test]
    fn test_ur_response_serialization() {
        let resp = UrResponse {
            title: "Test".into(),
            element_count: 5,
            metadata: std::collections::HashMap::new(),
            raw: serde_json::json!({"elements": []}),
            provenance: None,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"title\":\"Test\""));
        assert!(json.contains("\"element_count\":5"));
        // No label, no field: existing clients see the response they had.
        assert!(!json.contains("provenance"));
    }

    #[test]
    fn test_html_response_carries_an_optional_provenance_label() {
        let bare = serde_json::to_value(HtmlResponse {
            html: "<p>x</p>".into(),
            provenance: None,
        })
        .unwrap();
        assert_eq!(bare, serde_json::json!({"html": "<p>x</p>"}));
        let labelled = serde_json::to_value(HtmlResponse {
            html: "<p>x</p>".into(),
            provenance: Some(ProvenanceInfo {
                origin: "unsigned_third_party".into(),
                name: None,
                signer: None,
                sequence: None,
                content_hash: None,
                content_type: None,
                url: Some("https://example.com/".into()),
                derived_by: None,
                derived_from: None,
                size_bytes: 8,
                approx_tokens: Some(2),
                verified: false,
            }),
        })
        .unwrap();
        assert_eq!(
            labelled["provenance"],
            serde_json::json!({
                "origin": "unsigned_third_party",
                "url": "https://example.com/",
                "size_bytes": 8,
                "approx_tokens": 2,
                "verified": false,
            })
        );
        assert_eq!(hex_string(&[0x0a, 0xff]), "0aff");
    }

    #[test]
    fn test_openapi_registers_the_provenance_schema() {
        let json = serde_json::to_string(&ApiDoc::openapi()).unwrap();
        assert!(json.contains("ProvenanceInfo"));
    }

    #[test]
    fn test_ready_response_serialization() {
        let resp = ReadyResponse {
            ready: true,
            available_slots: 42,
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"ready\":true"));
        assert!(json.contains("\"available_slots\":42"));
    }

    #[test]
    fn test_compile_response_serialization() {
        let resp = CompileResponse {
            instruction_count: 10,
            data_bytes: 256,
            exported_functions: vec!["render".into()],
            capabilities: vec!["network".into()],
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"instruction_count\":10"));
        assert!(json.contains("\"render\""));
    }

    #[test]
    fn traceparent_header_parses_valid_and_rejects_malformed() {
        let empty = axum::http::HeaderMap::new();
        assert!(parse_traceparent_header(&empty).unwrap().is_none());

        let mut valid = axum::http::HeaderMap::new();
        valid.insert(
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
                .parse()
                .unwrap(),
        );
        let parsed = parse_traceparent_header(&valid).unwrap().unwrap();
        assert_eq!(
            parsed.to_traceparent(),
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
        );
        assert!(parsed.is_sampled());

        let mut bad = axum::http::HeaderMap::new();
        bad.insert("traceparent", "not-a-traceparent".parse().unwrap());
        let (status, _) = parse_traceparent_header(&bad).unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_ping_response_serialization() {
        let resp = PingResponse { round_trip_ms: 42 };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"round_trip_ms\":42"));
    }

    #[test]
    fn test_get_session_not_found() {
        let config = SpineConfig::default();
        let state = AppState::new(&config);
        let result = get_session(&state, Uuid::new_v4());
        assert!(result.is_err());
    }

    #[test]
    fn test_create_session_req_default_addr() {
        let json = r#"{}"#;
        let req: CreateSessionReq = serde_json::from_str(json).unwrap();
        assert!(req.backend_addr.is_none());
    }

    #[test]
    fn test_create_session_req_custom_addr() {
        let json = r#"{"backend_addr":"10.0.0.1:9000"}"#;
        let req: CreateSessionReq = serde_json::from_str(json).unwrap();
        assert_eq!(req.backend_addr.unwrap(), "10.0.0.1:9000");
    }

    #[test]
    fn test_openapi_paths_coverage() {
        let doc = ApiDoc::openapi();
        let json = serde_json::to_string(&doc).unwrap();
        // Verify all documented routes exist
        assert!(json.contains("/api/sessions"));
        assert!(json.contains("/health"));
        assert!(json.contains("/ready"));
        assert!(json.contains("/api/parse"));
        assert!(json.contains("/api/compile"));
    }

    #[test]
    fn test_select_backend_addr() {
        let cfg = "127.0.0.1:9000";
        // no address given
        assert_eq!(select_backend_addr(None, cfg, false), Some(cfg));
        assert_eq!(select_backend_addr(None, cfg, true), Some(cfg));
        // same address
        assert_eq!(select_backend_addr(Some(cfg), cfg, false), Some(cfg));
        // different address, flag off: refused
        assert_eq!(select_backend_addr(Some("10.0.0.1:22"), cfg, false), None);
        // different address, flag on
        assert_eq!(
            select_backend_addr(Some("10.0.0.1:22"), cfg, true),
            Some("10.0.0.1:22")
        );
    }

    #[test]
    fn test_select_backend_addr_for_without_credentials_is_unchanged() {
        let cfg = "127.0.0.1:9000";
        assert_eq!(select_backend_addr_for(None, cfg, false, false), Ok(cfg));
        assert_eq!(
            select_backend_addr_for(Some("10.0.0.1:22"), cfg, false, false),
            Err(OVERRIDE_REFUSED)
        );
        assert_eq!(
            select_backend_addr_for(Some("10.0.0.1:22"), cfg, true, false),
            Ok("10.0.0.1:22")
        );
    }

    #[test]
    fn test_select_backend_addr_for_with_credentials_pins_the_node() {
        let cfg = "127.0.0.1:9000";
        for allow_override in [false, true] {
            assert_eq!(
                select_backend_addr_for(None, cfg, allow_override, true),
                Ok(cfg)
            );
            assert_eq!(
                select_backend_addr_for(Some(cfg), cfg, allow_override, true),
                Ok(cfg)
            );
            let refused = select_backend_addr_for(Some("10.0.0.1:22"), cfg, allow_override, true);
            assert_eq!(refused, Err(CREDENTIALS_PIN_REFUSED));
        }
    }

    #[tokio::test]
    async fn test_create_session_refuses_another_backend_with_credentials() {
        // The refusal comes before any connection is tried, so this needs no
        // backend. The credentials are built from files by the tests in
        // `credentials.rs`; here only the state's choice matters.
        let mut state = AppState::new(&SpineConfig::default());
        state.allow_backend_override = true;
        state.credentials = Some(test_credentials());
        let state = Arc::new(state);
        let result = create_session(
            State(Arc::clone(&state)),
            Json(CreateSessionReq {
                backend_addr: Some("10.0.0.1:22".to_string()),
            }),
        )
        .await;
        let (status, body) = result.err().expect("the override must be refused");
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(
            body.0.error.contains("authority credentials"),
            "{:?}",
            body.0
        );
        assert_eq!(state.errors_total.load(Ordering::Relaxed), 1);
        assert!(state.sessions.is_empty());
    }

    /// Credentials for a state that never connects: a one-grant chain made in
    /// memory with the same functions the CLI uses.
    fn test_credentials() -> spine_agent::authority::Credentials {
        use spine_agent::authority::{Action, Effect};
        use spine_core::authority_files as files;
        let node = spine_protocol::identify::SigningKey::from_bytes(&[9; 32]);
        let gateway = spine_protocol::identify::SigningKey::from_bytes(&[3; 32]);
        let request = files::GrantRequest {
            audience: gateway.verifying_key().to_bytes(),
            role: "service".to_string(),
            areas: vec!["names".to_string()],
            actions: vec![Action::Invoke],
            effect: Effect::Reversible,
            delegable: 0,
            limits: files::limits(None, None, None, None),
            now: files::unix_now(),
            ttl_secs: 3_600,
            nonce: [1; 16],
        };
        let grant = files::issue_root(&node, &request).unwrap();
        spine_agent::authority::Credentials::new(
            gateway,
            vec![grant.encode().unwrap()],
            node.verifying_key().to_bytes(),
        )
        .unwrap()
    }

    #[test]
    fn test_backend_error_maps_an_authority_refusal_to_403() {
        use spine_protocol::native::NativeError;
        let refusal = anyhow::Error::from(NativeError::Remote {
            code: "authority_step_10".to_string(),
            message: "refused".to_string(),
            details: None,
        });
        let (status, body) = backend_error(true, None, &refusal);
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.0.error.contains("authority_step_10"), "{:?}", body.0);
        assert!(!body.0.error.contains("expired"), "{:?}", body.0);

        // Once the chain's known expiry has passed the same refusal, with the
        // same status, says the gateway's credentials have expired.
        let (status, body) = backend_error(true, Some(1_700_000_000), &refusal);
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(body.0.error.contains("have expired"), "{:?}", body.0);
        assert!(body.0.error.contains("authority_step_10"), "{:?}", body.0);

        // Without credentials the answer is what it always was.
        let (status, _) = backend_error(false, None, &refusal);
        assert_eq!(status, StatusCode::BAD_GATEWAY);

        // Anything else is 502, with or without credentials: a refusal of the
        // client to sign for a node that does not enforce, a receipt that does
        // not verify, a command's own error.
        for other in [
            anyhow::anyhow!("the node's authority mode is Audit, and these credentials require a node that enforces"),
            anyhow::anyhow!("unexpected message: the receipt: bad signature"),
            anyhow::Error::from(NativeError::Remote {
                code: "invalid_request".to_string(),
                message: "bad".to_string(),
                details: None,
            }),
        ] {
            let (status, body) = backend_error(true, Some(1), &other);
            assert_eq!(status, StatusCode::BAD_GATEWAY);
            assert!(!body.0.error.is_empty());
        }
    }

    #[tokio::test]
    async fn test_backend_call_maps_an_authority_refusal() {
        use spine_protocol::native::NativeError;
        let mut state = AppState::new(&SpineConfig::default());
        state.credentials = Some(test_credentials());
        let refused = || async {
            Err::<(), anyhow::Error>(anyhow::Error::from(NativeError::Remote {
                code: "authority_step_7".to_string(),
                message: "refused".to_string(),
                details: None,
            }))
        };
        let (status, _) = backend_call(&state, Uuid::new_v4(), refused())
            .await
            .unwrap_err();
        assert_eq!(status, StatusCode::FORBIDDEN);
        state.credentials = None;
        let (status, _) = backend_call(&state, Uuid::new_v4(), refused())
            .await
            .unwrap_err();
        assert_eq!(status, StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn test_backend_override_enabled() {
        assert!(!backend_override_enabled(None));
        assert!(!backend_override_enabled(Some("")));
        assert!(!backend_override_enabled(Some("0")));
        assert!(!backend_override_enabled(Some("true")));
        assert!(backend_override_enabled(Some("1")));
    }

    #[test]
    fn test_check_size() {
        assert!(check_size(10, 10, "x").is_ok());
        let Err((status, _)) = check_size(11, 10, "x") else {
            panic!("expected refusal");
        };
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn test_compile_oversize_is_413() {
        let state = Arc::new(AppState::new(&SpineConfig::default()));
        let req = CompileReq {
            source: "a".repeat(MAX_HLS_SOURCE_BYTES + 1),
        };
        match compile_hls(State(state), Json(req)).await {
            Err((status, _)) => assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE),
            Ok(_) => panic!("expected 413"),
        }
    }

    #[tokio::test]
    async fn test_parse_oversize_is_413() {
        let state = Arc::new(AppState::new(&SpineConfig::default()));
        let req = ParseHtmlReq {
            html: "a".repeat(MAX_PARSE_HTML_BYTES + 1),
        };
        match parse_html_endpoint(State(state), Json(req)).await {
            Err((status, _)) => assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE),
            Ok(_) => panic!("expected 413"),
        }
    }

    #[tokio::test]
    async fn test_execute_oversize_is_413() {
        let state = Arc::new(AppState::new(&SpineConfig::default()));
        let req = ExecuteHlsReq {
            script: "a".repeat(MAX_HLS_SOURCE_BYTES + 1),
        };
        match execute_hls(State(state), Path(Uuid::new_v4()), Json(req)).await {
            Err((status, _)) => assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE),
            Ok(_) => panic!("expected 413"),
        }
    }

    #[tokio::test]
    async fn test_compile_small_source_still_works() {
        let state = Arc::new(AppState::new(&SpineConfig::default()));
        let req = CompileReq {
            source: "let x = 42".into(),
        };
        match compile_hls(State(state), Json(req)).await {
            Ok(Json(_)) => {}
            Err((status, _)) => panic!("unexpected {status}"),
        }
    }

    #[tokio::test]
    async fn test_cpu_job_503_when_no_permit_and_released_after() {
        let state = AppState::new(&SpineConfig::default());
        let held = Arc::clone(&state.cpu_permits)
            .try_acquire_many_owned(CPU_JOB_PERMITS as u32)
            .unwrap();
        match run_cpu_job(&state, || 1u32).await {
            Err((status, _)) => assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE),
            Ok(_) => panic!("expected 503"),
        }
        drop(held);
        match run_cpu_job(&state, || 7u32).await {
            Ok(v) => assert_eq!(v, 7),
            Err((status, _)) => panic!("unexpected {status}"),
        }
        // the permit moved into the job is returned when it ends
        assert_eq!(state.cpu_permits.available_permits(), CPU_JOB_PERMITS);
    }

    #[tokio::test]
    async fn test_cpu_job_panic_is_500() {
        let state = AppState::new(&SpineConfig::default());
        match run_cpu_job(&state, || -> u32 { panic!("boom") }).await {
            Err((status, Json(body))) => {
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
                assert_eq!(body.error, "internal error");
            }
            Ok(_) => panic!("expected 500"),
        }
    }

    #[test]
    fn test_max_sessions_from_config() {
        let mut config = SpineConfig::default();
        config.server.max_sessions = 100;
        let state = AppState::new(&config);
        assert_eq!(state.max_sessions, 100);
    }

    #[test]
    fn test_expired_session_ids() {
        let (a, b, c, d) = (
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
            Uuid::new_v4(),
        );
        // now = 1000, idle limit 100: a is 500 old, b exactly 100 old (kept),
        // c 101 old, d is "from the future" (clock skew cannot underflow).
        let last = [(a, 500), (b, 900), (c, 899), (d, 1200)];
        let expired = expired_session_ids(1000, 100, &last);
        assert_eq!(expired, vec![a, c]);
        assert!(expired_session_ids(1000, 100, &[]).is_empty());
    }

    #[test]
    fn test_parse_session_idle_secs() {
        assert_eq!(parse_session_idle_secs(None).unwrap(), 1800);
        assert_eq!(parse_session_idle_secs(Some("60")).unwrap(), 60);
        assert_eq!(parse_session_idle_secs(Some(" 86400 ")).unwrap(), 86_400);
        for bad in ["59", "86401", "0", "-5", "abc", "", "1.5"] {
            let e = parse_session_idle_secs(Some(bad)).unwrap_err().to_string();
            assert!(e.contains("SPINE_GATEWAY_SESSION_IDLE_SECS"), "{bad}: {e}");
        }
    }

    #[test]
    fn test_reap_idle_sessions_empty_is_noop() {
        let state = AppState::new(&SpineConfig::default());
        assert_eq!(reap_idle_sessions(&state), 0);
    }

    // -- router tests: the real router, served on a loopback port and driven
    // -- with reqwest. No backend daemon is needed by any of them.

    const TEST_TOKEN: &str = "test-token";

    /// Serve `build_router(state, Bearer(TEST_TOKEN))` on 127.0.0.1:0 and return
    /// the base URL. Building the router panics on an invalid route pattern.
    async fn serve_test_router(state: Arc<AppState>) -> String {
        let mode = auth::AuthMode::Bearer(auth::BearerConfig::from_token(TEST_TOKEN));
        let app = build_router(state, mode);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        format!("http://{addr}")
    }

    fn test_client() -> reqwest::Client {
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    #[tokio::test]
    async fn test_router_builds_and_health_needs_no_token() {
        let state = Arc::new(AppState::new(&SpineConfig::default()));
        let base = serve_test_router(state).await;
        let resp = test_client()
            .get(format!("{base}/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    #[tokio::test]
    async fn test_router_session_path_capture_and_auth() {
        let state = Arc::new(AppState::new(&SpineConfig::default()));
        let base = serve_test_router(state).await;
        let url = format!("{base}/api/sessions/{}/ur", Uuid::new_v4());
        let client = test_client();
        let authed = client
            .get(&url)
            .bearer_auth(TEST_TOKEN)
            .send()
            .await
            .unwrap();
        assert_eq!(authed.status().as_u16(), 404);
        let anon = client.get(&url).send().await.unwrap();
        assert_eq!(anon.status().as_u16(), 401);
    }

    #[tokio::test]
    async fn test_router_compile_authorised() {
        let state = Arc::new(AppState::new(&SpineConfig::default()));
        let base = serve_test_router(state).await;
        let resp = test_client()
            .post(format!("{base}/api/compile"))
            .bearer_auth(TEST_TOKEN)
            .header("content-type", "application/json")
            .body(r#"{"source":"let x = 42"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
    }

    #[tokio::test]
    async fn test_router_large_json_limit() {
        let state = Arc::new(AppState::new(&SpineConfig::default()));
        let base = serve_test_router(Arc::clone(&state)).await;
        let client = test_client();
        let url = format!("{base}/v1/names/publish");
        let send_post = |auth: bool| {
            let mut req = client
                .post(&url)
                .header("content-type", "application/json")
                .body("{}");
            if auth {
                req = req.bearer_auth(TEST_TOKEN);
            }
            req.send()
        };

        let held = Arc::clone(&state.json_permits)
            .try_acquire_many_owned(JSON_BODY_PERMITS as u32)
            .unwrap();
        // authorised: no permit free -> 503 with the ErrorResponse JSON
        let resp = send_post(true).await.unwrap();
        assert_eq!(resp.status().as_u16(), 503);
        let body: serde_json::Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert!(body["error"].is_string());
        // unauthenticated: refused by auth before it could take a permit
        assert_eq!(send_post(false).await.unwrap().status().as_u16(), 401);
        // outside the group
        let health = client.get(format!("{base}/health")).send().await.unwrap();
        assert_eq!(health.status().as_u16(), 200);

        drop(held);
        // with permits free the request reaches the handler (an empty object is
        // not a valid publish request, so anything but 503 will do) and its
        // permit is back by the time the response is seen
        let resp = send_post(true).await.unwrap();
        assert_ne!(resp.status().as_u16(), 503);
        assert_eq!(state.json_permits.available_permits(), JSON_BODY_PERMITS);
    }

    #[tokio::test]
    async fn test_router_json_body_item_bound() {
        let state = Arc::new(AppState::new(&SpineConfig::default()));
        let base = serve_test_router(state).await;
        let client = test_client();
        let url = format!("{base}/v1/names/publish");
        let post = |content_type: &'static str, body: Vec<u8>| {
            client
                .post(&url)
                .bearer_auth(TEST_TOKEN)
                .header("content-type", content_type)
                .body(body)
                .send()
        };

        // Far under the 8 MiB body limit, over the item bound.
        let mut big = br#"{"record":["#.to_vec();
        for _ in 0..bounded_json::MAX_JSON_BODY_ITEMS {
            big.extend_from_slice(b"0,");
        }
        big.extend_from_slice(b"0]}");
        assert!(big.len() < 1024 * 1024);
        let resp = post("application/json", big).await.unwrap();
        assert_eq!(resp.status().as_u16(), 413);
        let body: serde_json::Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert!(body["error"].is_string());

        // Well-formed JSON of the wrong shape is a client error, not a 413.
        let status = post("application/json", b"{}".to_vec())
            .await
            .unwrap()
            .status()
            .as_u16();
        assert!((400..500).contains(&status) && status != 413, "{status}");

        // Not JSON at all.
        assert_eq!(
            post("text/plain", b"{}".to_vec())
                .await
                .unwrap()
                .status()
                .as_u16(),
            415
        );
    }

    #[tokio::test]
    async fn test_delete_session_resource_route_validation_and_openapi() {
        let doc = ApiDoc::openapi();
        let spec = serde_json::to_string(&doc).unwrap();
        assert!(spec.contains("/api/sessions/{id}/resources/{hash}"));

        let raw = [0xABu8; 32];
        let encoded = encode_hex(&raw);
        assert_eq!(parse_fixed_hex::<32>(&encoded, "hash").unwrap(), raw);
        assert!(parse_fixed_hex::<32>("abcd", "hash").is_err());
        assert!(parse_fixed_hex::<32>(&"zz".repeat(32), "hash").is_err());

        let state = Arc::new(AppState::new(&SpineConfig::default()));
        let base = serve_test_router(state).await;
        let client = test_client();
        let req_body = serde_json::json!({
            "owner": "11".repeat(32),
            "nonce": "22".repeat(16),
            "proof": "33".repeat(64),
        });

        // Malformed hash -> 400 Bad Request
        let bad_hash = client
            .delete(format!(
                "{base}/api/sessions/{}/resources/not-hex",
                Uuid::new_v4()
            ))
            .bearer_auth(TEST_TOKEN)
            .json(&req_body)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_hash.status().as_u16(), 400);

        // Valid hex, unknown session -> 404 Not Found
        let missing = client
            .delete(format!(
                "{base}/api/sessions/{}/resources/{}",
                Uuid::new_v4(),
                "aa".repeat(32)
            ))
            .bearer_auth(TEST_TOKEN)
            .json(&req_body)
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status().as_u16(), 404);
    }
}
