//! End-to-end MCP stdio bridge acceptance test:
//! Launches a real `spine-wire v1` native origin socket backed by
//! `spine_core::tools`, spawns the real `spine mcp --addr ...` child process
//! over stdio pipes, and exercises MCP revision 2025-06-18 `initialize`,
//! `notifications/initialized`, `ping`, `tools/list`, `tools/call` (success +
//! unknown tool + invalid args), and clean EOF shutdown.

use serde_json::{json, Value};
use spine_protocol::{
    connection::Connection,
    frame::{Frame, FrameType},
    hello::LocalConfig,
    native, BrowserCommand, CapabilityAdvertisement, CapabilitySelector, ToolOutcome,
};
use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::time::Duration;
use tokio::net::TcpListener;

async fn spawn_native_tool_origin() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut conn = match Connection::server_handshake(
                    stream,
                    &LocalConfig::default(),
                    Duration::from_secs(10),
                )
                .await
                {
                    Ok(c) => c,
                    Err(_) => return,
                };
                while let Ok(Some(frame)) = conn.recv().await {
                    if frame.frame_type != FrameType::Request {
                        continue;
                    }
                    let reply_body = match native::decode_command(&frame.body) {
                        Ok(BrowserCommand::CapabilityQuery(q)) => {
                            let caps = spine_core::tools::capabilities()
                                .into_iter()
                                .filter(|c| match &q.selector {
                                    CapabilitySelector::All => true,
                                    CapabilitySelector::Exact(u) => &c.uri == u,
                                    CapabilitySelector::Prefix(p) => c.uri.starts_with(p),
                                    CapabilitySelector::Semantic { .. } => false,
                                })
                                .collect();
                            let ad = CapabilityAdvertisement {
                                agent_id: "spine-core:mcp-e2e".into(),
                                capabilities: caps,
                            };
                            spine_protocol::cbor::to_vec(&spine_protocol::Reply::Ok(ad)).unwrap()
                        }
                        Ok(BrowserCommand::ToolCall(call)) => {
                            let outcome = spine_core::tools::invoke(call);
                            match outcome {
                                ToolOutcome::Ok { content } => spine_protocol::cbor::to_vec(
                                    &spine_protocol::Reply::Ok(content),
                                )
                                .unwrap(),
                                ToolOutcome::Err {
                                    code,
                                    message,
                                    details,
                                } => {
                                    let mut err = spine_protocol::WireError::new(code, message);
                                    if let Some(d) = details {
                                        err = err.with_details(d);
                                    }
                                    spine_protocol::cbor::to_vec(
                                        &spine_protocol::Reply::<Value>::Err(err),
                                    )
                                    .unwrap()
                                }
                            }
                        }
                        Ok(_) => spine_protocol::cbor::to_vec(
                            &spine_protocol::Reply::<Value>::Err(spine_protocol::WireError::new(
                                "unsupported",
                                "test origin serves tools only",
                            )),
                        )
                        .unwrap(),
                        Err(e) => spine_protocol::cbor::to_vec(
                            &spine_protocol::Reply::<Value>::Err(e.to_wire()),
                        )
                        .unwrap(),
                    };
                    let resp = Frame {
                        frame_type: FrameType::Response,
                        request_id: frame.request_id,
                        body: reply_body,
                    };
                    if native::send_bounded(&mut conn, resp).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

fn send_and_recv(stdin: &mut ChildStdin, reader: &mut BufReader<ChildStdout>, req: Value) -> Value {
    writeln!(stdin, "{}", serde_json::to_string(&req).unwrap()).unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    let n = reader.read_line(&mut line).unwrap();
    assert!(n > 0, "unexpected EOF waiting for MCP response to {req}");
    serde_json::from_str(&line).expect("valid JSON-RPC response")
}

#[tokio::test]
async fn mcp_stdio_end_to_end_discovery_calls_errors_and_shutdown() {
    let origin_addr = spawn_native_tool_origin().await;

    let mut child = Command::new(env!("CARGO_BIN_EXE_spine"))
        .args(["mcp", "--addr", &origin_addr.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn spine mcp");

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();

    // Drive synchronous JSON-RPC stdio round-trips on a blocking task so the
    // Tokio runtime continues driving our in-process native origin concurrently.
    let result = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);

        // 1. initialize
        let init = send_and_recv(
            &mut stdin,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "mcp-e2e-test", "version": "1.0" }
                }
            }),
        );
        assert_eq!(init["id"], 1);
        assert_eq!(init["result"]["serverInfo"]["name"], "spine-core-tools");

        // 2. Notification produces no response; follow immediately with ping.
        writeln!(
            stdin,
            "{}",
            serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .unwrap()
        )
        .unwrap();
        stdin.flush().unwrap();

        let ping = send_and_recv(
            &mut stdin,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "ping"
            }),
        );
        assert_eq!(ping["id"], 2);
        assert!(ping.get("error").is_none());

        // 3. tools/list discovers only the two read-only aliased tools (not spine.wasm/execute).
        let list = send_and_recv(
            &mut stdin,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/list"
            }),
        );
        let tools = list["result"]["tools"].as_array().unwrap();
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert_eq!(names.len(), 2, "expected 2 read-only MCP tools: {names:?}");
        assert!(names.contains(&"spine_content_hash"));
        assert!(names.contains(&"spine_html_parse"));

        // 4. tools/call — spine_content_hash success.
        let hash_resp = send_and_recv(
            &mut stdin,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "spine_content_hash",
                    "arguments": { "text": "hello mcp" }
                }
            }),
        );
        assert_eq!(hash_resp["id"], 4);
        assert_eq!(hash_resp["result"]["isError"], Value::Bool(false));
        let text = hash_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("sha256"), "unexpected hash payload: {text}");

        // 5. tools/call — spine_html_parse success.
        let parse_resp = send_and_recv(
            &mut stdin,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "spine_html_parse",
                    "arguments": { "text": "<html><head><title>MCP</title></head><body><p>hi</p></body></html>" }
                }
            }),
        );
        assert_eq!(parse_resp["id"], 5);
        assert_eq!(parse_resp["result"]["isError"], Value::Bool(false));
        let parsed_text = parse_resp["result"]["content"][0]["text"].as_str().unwrap();
        assert!(parsed_text.contains("MCP"));

        // 6. tools/call — unknown tool returns JSON-RPC error or tool error cleanly.
        let unknown = send_and_recv(
            &mut stdin,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "spine_shell_exec",
                    "arguments": {}
                }
            }),
        );
        assert_eq!(unknown["id"], 6);
        assert!(
            unknown.get("error").is_some()
                || unknown["result"]["isError"] == Value::Bool(true),
            "expected error for unknown tool, got {unknown}"
        );

        // 7. tools/call — invalid args returns structured tool error.
        let bad_args = send_and_recv(
            &mut stdin,
            &mut reader,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "spine_content_hash",
                    "arguments": {}
                }
            }),
        );
        assert_eq!(bad_args["id"], 7);
        assert!(
            bad_args.get("error").is_some()
                || bad_args["result"]["isError"] == Value::Bool(true),
            "expected error for missing args, got {bad_args}"
        );

        // 8. Close stdin EOF and verify clean exit.
        drop(stdin);
        let status = child.wait().unwrap();
        assert!(status.success(), "spine mcp exited with {status}");
    })
    .await;

    result.unwrap();
}
