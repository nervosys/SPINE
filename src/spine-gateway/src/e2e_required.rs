//! End-to-end test of the gateway's authorised path against a real node.
//!
//! Starts the built `spine-core` daemon as a child process in
//! `authority.mode = "required"` and drives the gateway's real router over HTTP
//! (bearer token and all), with and without the gateway's authority credentials.
//!
//! This module is compiled only without the `research` feature: a `research`
//! build of the *test* has no use for it, and a `research` build of the
//! *daemon* refuses mode `required` at start (`AuthorityConfig::validate_for_node`
//! in `spine-core`). The binary found on disk may nevertheless have been built
//! with other features than this test: if the daemon exits at start and its log
//! says `research`, the test is skipped with a printed line, not failed.
//!
//! The gateway is a binary-only crate, so `CARGO_BIN_EXE_spine-core` does not
//! exist here. The daemon is looked up next to the test executable instead
//! (`target[/<triple>]/<profile>/spine-core`). CI's `test` job builds the
//! workspace before it runs the tests, and the `coverage` job's `--tests` run
//! builds the binary for `spine-core`'s own integration tests, so the binary is
//! there in both and both set `SPINE_E2E_REQUIRE_DAEMON=1` (a skip fails). The
//! `research-feature-tests` job never compiles this module (see above). Where
//! the binary is missing and the variable is unset, the test skips with one
//! `SKIPPED:` line on stderr.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use spine_agent::authority::Credentials;
use spine_agent::AgentClient;
use spine_core::authority_files as files;
use spine_core::SpineConfig;
use spine_protocol::identify::SigningKey;
use tokio::net::TcpStream;

use crate::{auth, build_router, AppState, CREDENTIALS_PIN_REFUSED};

const TOKEN: &str = "e2e-token";
/// The whole test, daemon start included: a debug-build daemon on a loaded CI
/// runner can take a long time to start listening.
const DEADLINE: Duration = Duration::from_secs(120);
/// The node's key: the root of every grant. The daemon reads it from
/// `spine-node.key` as 64 hex characters, as `agent_web.rs` writes it.
const NODE_SEED: u8 = 9;

/// Where the daemon binary is: in the profile directory above this test
/// executable. How far above depends on cargo's layout (`debug/deps/`, or
/// `debug/build/<package>/<hash>/out/`), so each ancestor is tried; the first
/// that holds the binary wins. When none does, the path in the nearest
/// ancestor is returned and the caller reports it as missing.
fn daemon_binary() -> PathBuf {
    let name = format!("spine-core{}", std::env::consts::EXE_SUFFIX);
    let exe = std::env::current_exe().expect("the path of the test executable");
    let mut fallback = None;
    for dir in exe.ancestors().skip(1).take(6) {
        let candidate = dir.join(&name);
        if candidate.is_file() {
            return candidate;
        }
        fallback.get_or_insert(candidate);
    }
    fallback.expect("the test executable has a parent directory")
}

/// A running daemon. Killed, reaped and its directory removed on drop, so a
/// failing assertion does not leak the process.
struct Node {
    child: Child,
    dir: PathBuf,
    origin: u16,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // The node may still hold a file open for a moment on Windows.
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Free loopback ports for a daemon: the origin (which also takes `+1`, the
/// WebSocket listener, `+2`, QUIC, and `+1000`, the cluster listener) and the
/// metrics port.
fn free_ports() -> (u16, u16) {
    loop {
        let first = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let origin = first.local_addr().unwrap().port();
        if !(20_000..60_000).contains(&origin) {
            continue;
        }
        let held = (
            std::net::TcpListener::bind(("127.0.0.1", origin + 1)),
            std::net::TcpListener::bind(("127.0.0.1", origin + 1000)),
            std::net::UdpSocket::bind(("127.0.0.1", origin + 2)),
            std::net::TcpListener::bind(("127.0.0.1", 0)),
        );
        if let (Ok(_ws), Ok(_cluster), Ok(_quic), Ok(metrics)) = held {
            return (origin, metrics.local_addr().unwrap().port());
        }
    }
}

/// The daemon's configuration in mode `required` with every limit stated, as
/// `required_mode::config` and `prepare` in `spine-core/tests/agent_web.rs`
/// write it. Paths are relative to the daemon's working directory (the test's
/// directory), so nothing in the file needs escaping on Windows.
fn node_config(origin: u16, metrics: u16) -> String {
    format!(
        "[server]\n\
         host = \"127.0.0.1\"\n\
         port = {origin}\n\
         metrics_port = {metrics}\n\
         idle_timeout_secs = 120\n\
         max_sessions = 64\n\
         max_connections = 64\n\
         max_connections_per_ip = 64\n\
         \n\
         [namespace]\n\
         key_path = \"spine-node.key\"\n\
         records_path = \"spine-names.sqlite\"\n\
         \n\
         [authority]\n\
         mode = \"required\"\n\
         max_invocation_age_secs = 600\n\
         revocations_path = \"revocations\"\n\
         revocations_reload_secs = 1\n\
         revocations_max_age_secs = 30\n"
    )
}

/// A skipped test passes, and a pass in a log does not say which. CI's `test`
/// job builds the daemon first and sets `SPINE_E2E_REQUIRE_DAEMON=1`, so there
/// a skip is a failure and a pass means the test ran.
fn must_not_skip(why: &str) {
    if std::env::var_os("SPINE_E2E_REQUIRE_DAEMON").is_some_and(|v| v == "1") {
        panic!("SPINE_E2E_REQUIRE_DAEMON=1 and the end-to-end test would skip: {why}");
    }
}

/// Starts the daemon, or `None` (after printing why) when it cannot run here.
async fn start_node() -> Option<Node> {
    let binary = daemon_binary();
    if !binary.is_file() {
        eprintln!(
            "SKIPPED: spine-core binary not found at {}; build it first (`cargo build \
             --workspace`) to run the gateway's end-to-end test against a node in mode `required`",
            binary.display()
        );
        must_not_skip("the spine-core binary is missing");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("spine-gateway-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("revocations")).unwrap();
    std::fs::write(dir.join("spine-node.key"), files::to_hex(&[NODE_SEED; 32])).unwrap();
    let (origin, metrics) = free_ports();
    std::fs::write(dir.join("spine.toml"), node_config(origin, metrics)).unwrap();

    let log = std::fs::File::create(dir.join("server.log")).unwrap();
    let mut command = Command::new(&binary);
    command
        .current_dir(&dir)
        .stdin(Stdio::piped())
        .env("SPINE_MANAGED_CHILD", "1")
        .stdout(log.try_clone().unwrap())
        .stderr(log);
    for key in [
        "PORT",
        "SPINE_PORT",
        "SPINE_HOST",
        "SPINE_METRICS_PORT",
        "SPINE_SEEDS",
        "SPINE_TLS",
        "SPINE_CONFIG_PATH",
    ] {
        command.env_remove(key);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW
        command.creation_flags(0x0800_0000);
    }
    let mut node = Node {
        child: command.spawn().expect("starting the spine-core binary"),
        dir,
        origin,
    };

    // `AgentClient::connect` returns only after the handshake, so a connected
    // client means the accept loop runs. An attempt is not cut short early.
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(100) {
        if let Some(status) = node.child.try_wait().unwrap() {
            let log = std::fs::read_to_string(node.dir.join("server.log")).unwrap_or_default();
            if log.contains("research") {
                eprintln!(
                    "SKIPPED: the spine-core binary at {} was built with the `research` feature \
                     and refuses authority.mode = \"required\"",
                    binary.display()
                );
                must_not_skip("the spine-core binary is a `research` build");
                return None;
            }
            panic!("core exited {status}: {log}");
        }
        let attempt = tokio::time::timeout(
            Duration::from_secs(30),
            AgentClient::<TcpStream>::connect(&format!("127.0.0.1:{origin}")),
        )
        .await;
        if let Ok(Ok(client)) = attempt {
            drop(client);
            return Some(node);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "core did not become ready: {}",
        std::fs::read_to_string(node.dir.join("server.log")).unwrap_or_default()
    );
}

/// What a grant covers.
struct Grant {
    /// Seed of the gateway's key.
    seed: u8,
    areas: &'static [&'static str],
    actions: &'static str,
    effect: &'static str,
}

/// The paths of the key file and chain file of a gateway holding `grant`,
/// issued from the node's key with the operator tool's own functions.
fn issue(dir: &Path, label: &str, grant: &Grant) -> (String, String) {
    let node = SigningKey::from_bytes(&[NODE_SEED; 32]);
    let gateway = SigningKey::from_bytes(&[grant.seed; 32]);
    let key = dir.join(format!("{label}.key"));
    std::fs::write(&key, format!("{}\n", files::to_hex(&[grant.seed; 32]))).unwrap();
    let request = files::GrantRequest {
        audience: gateway.verifying_key().to_bytes(),
        role: "service".to_string(),
        areas: grant.areas.iter().map(|a| a.to_string()).collect(),
        actions: files::parse_actions(grant.actions).unwrap(),
        effect: files::parse_effect(grant.effect).unwrap(),
        delegable: 0,
        limits: files::limits(None, None, None, None),
        // The node tolerates no clock skew (`authority.skew_secs` is 0), so
        // the window starts in the past.
        now: files::unix_now() - 100,
        ttl_secs: 3_600,
        nonce: [grant.seed; 16],
    };
    let root = files::issue_root(&node, &request).unwrap();
    let chain = dir.join(format!("{label}.chain"));
    std::fs::write(&chain, files::chain_text(&[root.encode().unwrap()])).unwrap();
    (
        chain.to_str().unwrap().to_string(),
        key.to_str().unwrap().to_string(),
    )
}

/// The node's public key as the gateway's `SPINE_GATEWAY_AUTH_NODE_KEY` takes it.
fn node_key_hex(seed: u8) -> String {
    files::to_hex(
        &SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    )
}

/// The three settings for a chain file, a key file and a node key.
fn settings<'a>(
    issued: &'a (String, String),
    node_key: &'a str,
) -> Option<(&'a str, &'a str, &'a str)> {
    Some((issued.0.as_str(), issued.1.as_str(), node_key))
}

/// A gateway state for `node`, with the credentials the three settings name
/// (as `credentials_from_settings` reads them from files), or none.
fn gateway_state(node: &Node, settings: Option<(&str, &str, &str)>) -> Arc<AppState> {
    let mut config = SpineConfig::default();
    config.server.host = "127.0.0.1".into();
    config.server.port = node.origin;
    let mut state = AppState::new(&config);
    state.credentials = settings.map(|(chain, key, node_key)| -> Credentials {
        crate::credentials::credentials_from_settings(Some(chain), Some(key), Some(node_key))
            .expect("the credentials the files name")
            .expect("all three settings are given")
    });
    Arc::new(state)
}

/// The real router on a loopback port; the base URL.
async fn serve(state: Arc<AppState>) -> String {
    let mode = auth::AuthMode::Bearer(auth::BearerConfig::from_token(TOKEN));
    let app = build_router(state, mode);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

/// One HTTP exchange with the gateway: the status and the body text.
async fn http(
    base: &str,
    method: reqwest::Method,
    path: &str,
    body: Option<&str>,
) -> (u16, String) {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(40))
        .build()
        .unwrap();
    let mut request = client
        .request(method, format!("{base}{path}"))
        .bearer_auth(TOKEN);
    if let Some(body) = body {
        request = request
            .header("content-type", "application/json")
            .body(body.to_string());
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.text().await.unwrap())
}

/// The `error` of an `ErrorResponse` body.
fn error_of(status: u16, body: &str) -> String {
    let value: serde_json::Value = serde_json::from_str(body)
        .unwrap_or_else(|e| panic!("status {status}: the body is not JSON ({e}): {body}"));
    value["error"]
        .as_str()
        .unwrap_or_else(|| panic!("status {status}: no `error` in {body}"))
        .to_string()
}

/// Creates a session and returns its id.
async fn create_session(base: &str, node: &Node) -> String {
    let (status, body) = http(base, reqwest::Method::POST, "/api/sessions", Some("{}")).await;
    assert_eq!(status, 201, "create session: {body}");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        value["backend"].as_str().unwrap(),
        format!("127.0.0.1:{}", node.origin)
    );
    value["session_id"].as_str().unwrap().to_string()
}

/// A GET on a session: the status and the `error`, or an empty error text for
/// a success.
async fn get_session(base: &str, id: &str, what: &str) -> (u16, String) {
    let (status, body) = http(
        base,
        reqwest::Method::GET,
        &format!("/api/sessions/{id}/{what}"),
        None,
    )
    .await;
    let error = if status == 200 {
        String::new()
    } else {
        error_of(status, &body)
    };
    (status, error)
}

/// Navigation to a loopback address, which the node refuses to fetch: no test
/// reaches the network.
async fn navigate(base: &str, id: &str) -> (u16, String) {
    let (status, body) = http(
        base,
        reqwest::Method::POST,
        &format!("/api/sessions/{id}/navigate"),
        Some(r#"{"url":"http://127.0.0.1/"}"#),
    )
    .await;
    let error = if status == 200 {
        String::new()
    } else {
        error_of(status, &body)
    };
    (status, error)
}

/// The gateway's authorised path against a node in mode `required`, over HTTP.
///
/// One daemon serves all the cases; each case has a gateway state of its own.
/// A command that fails for its own reasons is a 502 carrying the node's code
/// (`backend_error` in `main.rs`: only an `authority_*` refusal is a 403, and
/// only with credentials). `get_raw_html` and `get_ur` on a session that has
/// loaded no page answer `no_page_loaded` (`handle_command` in
/// `spine-core/src/main.rs`): the command was authorised and executed.
#[tokio::test]
async fn gateway_authorised_path_against_a_node_in_mode_required() {
    tokio::time::timeout(DEADLINE, async {
        let Some(node) = start_node().await else {
            return;
        };

        // Two chains from the node's key. `wide` covers what the test sends: a
        // read of the session, and an irreversible invocation in `outbound`.
        // `narrow` covers reads of the session only.
        let wide = issue(
            &node.dir,
            "wide",
            &Grant {
                seed: 3,
                areas: &["session", "outbound"],
                actions: "read,invoke",
                effect: "irreversible",
            },
        );
        let narrow = issue(
            &node.dir,
            "narrow",
            &Grant {
                seed: 4,
                areas: &["session"],
                actions: "read",
                effect: "read",
            },
        );
        // `execute_binary` is an irreversible invocation of `node/binaries`
        // (`classify` in `spine-core/src/authority.rs`; spec 03, the command
        // table), which `wide` does not cover. `programs` covers it, and a
        // program of computation only (no `network`, `storage` or `search`).
        let programs = issue(
            &node.dir,
            "programs",
            &Grant {
                seed: 5,
                areas: &["binaries"],
                actions: "invoke",
                effect: "irreversible",
            },
        );
        let node_key = node_key_hex(NODE_SEED);

        // a. The covering chain: the commands reach the node and it answers
        // them itself.
        {
            let state = gateway_state(&node, settings(&wide, &node_key));
            let base = serve(state).await;
            let id = create_session(&base, &node).await;
            let (status, error) = get_session(&base, &id, "html").await;
            assert_eq!(status, 502, "html: {error}");
            assert!(error.contains("no_page_loaded"), "html: {error}");
            let (status, error) = get_session(&base, &id, "ur").await;
            assert_eq!(status, 502, "ur: {error}");
            assert!(error.contains("no_page_loaded"), "ur: {error}");
            let (status, error) = navigate(&base, &id).await;
            assert_eq!(status, 502, "navigate: {error}");
            assert!(
                error.contains("outbound_address_denied"),
                "navigate: {error}"
            );
            // Not an authority refusal, whatever the status.
            assert!(!error.contains("authority_"), "{error}");
        }

        // b. The narrow chain: a command outside it is a 403 with the node's
        // step 10; a command inside it still runs on the same session.
        {
            let state = gateway_state(&node, settings(&narrow, &node_key));
            let base = serve(state).await;
            let id = create_session(&base, &node).await;
            let (status, error) = get_session(&base, &id, "html").await;
            assert_eq!(status, 502, "html inside: {error}");
            assert!(error.contains("no_page_loaded"), "html inside: {error}");
            let (status, error) = navigate(&base, &id).await;
            assert_eq!(status, 403, "navigate outside: {error}");
            assert!(
                error.contains("authority_step_10"),
                "navigate outside: {error}"
            );
            let (status, error) = get_session(&base, &id, "html").await;
            assert_eq!(status, 502, "html after the refusal: {error}");
            assert!(
                error.contains("no_page_loaded"),
                "html after the refusal: {error}"
            );
        }

        // c. No credentials: the node refuses every command with
        // `authority_required`, and the gateway does not work around it. With
        // credentials off a refusal is a 502, as any backend failure.
        {
            let state = gateway_state(&node, None);
            let base = serve(state).await;
            let id = create_session(&base, &node).await;
            for what in ["html", "ur"] {
                let (status, error) = get_session(&base, &id, what).await;
                assert_eq!(status, 502, "{what} without credentials: {error}");
                assert!(
                    error.contains("authority_required"),
                    "{what} without credentials: {error}"
                );
            }
            let (status, error) = navigate(&base, &id).await;
            assert_eq!(status, 502, "navigate without credentials: {error}");
            assert!(
                error.contains("authority_required"),
                "navigate without credentials: {error}"
            );
        }

        // d. Credentials that name another node's key: the invocation is for a
        // recipient that is not the node, and its resources are owned by a key
        // that is not the root of the chain. The client signs and sends (it
        // cannot know the node's key from the connection) and the node refuses
        // it in its gate, which is a 403.
        {
            let wrong = node_key_hex(NODE_SEED + 1);
            let state = gateway_state(&node, settings(&wide, &wrong));
            let base = serve(state).await;
            let id = create_session(&base, &node).await;
            let (status, error) = get_session(&base, &id, "html").await;
            assert_eq!(status, 403, "html with the wrong node key: {error}");
            assert!(
                error.contains("authority_step_"),
                "html with the wrong node key: {error}"
            );
        }

        // e. With credentials a session may not name another backend.
        {
            let state = gateway_state(&node, settings(&wide, &node_key));
            let base = serve(state).await;
            let (status, body) = http(
                &base,
                reqwest::Method::POST,
                "/api/sessions",
                Some(r#"{"backend_addr":"127.0.0.1:1"}"#),
            )
            .await;
            assert_eq!(status, 403, "{body}");
            assert_eq!(error_of(status, &body), CREDENTIALS_PIN_REFUSED);
        }

        // f. An HLS program through `POST /api/sessions/{id}/execute`: the
        // gateway compiles it and sends `execute_binary`, which the `programs`
        // chain covers, and the node's reply carries the program's result.
        {
            let state = gateway_state(&node, settings(&programs, &node_key));
            let base = serve(state).await;
            let id = create_session(&base, &node).await;
            let (status, body) = http(
                &base,
                reqwest::Method::POST,
                &format!("/api/sessions/{id}/execute"),
                Some(r#"{"script":"text \"shown\"\nreturn 1 + 2\n"}"#),
            )
            .await;
            assert_eq!(status, 200, "execute: {body}");
            let value: serde_json::Value = serde_json::from_str(&body)
                .unwrap_or_else(|e| panic!("execute: the body is not JSON ({e}): {body}"));
            assert_eq!(value["result"]["value"].as_f64(), Some(3.0), "{body}");

            // The `wide` chain does not cover `node/binaries`: the same
            // request is refused by the node's gate, a 403.
            let state = gateway_state(&node, settings(&wide, &node_key));
            let base = serve(state).await;
            let id = create_session(&base, &node).await;
            let (status, body) = http(
                &base,
                reqwest::Method::POST,
                &format!("/api/sessions/{id}/execute"),
                Some(r#"{"script":"return 1\n"}"#),
            )
            .await;
            assert_eq!(status, 403, "execute outside the chain: {body}");
            assert!(
                error_of(status, &body).contains("authority_step_"),
                "execute outside the chain: {body}"
            );
        }
    })
    .await
    .expect("the gateway end-to-end test did not finish in time");
}
