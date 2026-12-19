//! End-to-end gRPC: spin up the tonic `AgentService` on a real localhost
//! socket, then drive it with the generated client over HTTP/2. Proves the
//! actual wire path — protobuf encode/decode, selector filtering, structured
//! tool errors, streaming chunks, mid-stream client cancellation, and upstream
//! error propagation — not just unit-level method calls.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};

use serde_json::json;
use spine_grpc::{
    model::{ChatError, ChatStream},
    AgentServiceClient, AgentServiceServer, CallToolRequest, ChatDelta, ChatModel, ChatRequest,
    ListCapabilitiesRequest, SpineAgent, StreamChatRequest,
};
use spine_protocol::{Capability, CapabilityAdvertisement, EffectClass, ToolCall, ToolOutcome};
use tokio_stream::wrappers::TcpListenerStream;
use tokio_stream::StreamExt;
use tonic::transport::Server;

fn agent() -> SpineAgent {
    let ad = CapabilityAdvertisement {
        agent_id: "did:spine:e2e".into(),
        capabilities: vec![
            Capability {
                uri: "agent.math/add".into(),
                description: "Add two integers.".into(),
                input_schema: json!({"type": "object"}),
                output_schema: json!({"type": "object"}),
                embedding: None,
                effect: Some(EffectClass::Read),
                idempotent: Some(true),
                estimated_cost: Some(1),
            },
            Capability {
                uri: "agent.text/echo".into(),
                description: "Echo text.".into(),
                input_schema: json!({"type": "object"}),
                output_schema: json!({"type": "object"}),
                embedding: None,
                effect: Some(EffectClass::Read),
                idempotent: Some(true),
                estimated_cost: Some(1),
            },
        ],
    };
    SpineAgent::new(ad, |call: ToolCall| match call.name.as_str() {
        "agent.math/add" => {
            let a = call.args.get("a").and_then(|v| v.as_i64()).unwrap_or(0);
            let b = call.args.get("b").and_then(|v| v.as_i64()).unwrap_or(0);
            ToolOutcome::Ok {
                content: json!({"sum": a + b}),
            }
        }
        "agent.text/echo" => ToolOutcome::Ok {
            content: json!({"echo": call.args}),
        },
        other => ToolOutcome::Err {
            code: "tool_not_found".into(),
            message: format!("unknown tool: {other}"),
            details: Some(json!({"requested": other})),
        },
    })
}

/// Model that counts emitted chunks and optionally fails on a specific prompt.
struct ControlledModel {
    emitted: Arc<AtomicUsize>,
}

impl ChatModel for ControlledModel {
    fn stream(&self, req: ChatRequest) -> ChatStream {
        let emitted = Arc::clone(&self.emitted);
        Box::pin(async_stream::stream! {
            if req.prompt == "FAIL" {
                yield Err(ChatError::Transport("upstream inference error".into()));
                return;
            }
            for i in 0..50usize {
                emitted.fetch_add(1, Ordering::SeqCst);
                yield Ok(ChatDelta {
                    text: format!("tok-{i} "),
                    done: false,
                    finish_reason: None,
                    tool_calls: Vec::new(),
                });
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            }
            yield Ok(ChatDelta {
                text: String::new(),
                done: true,
                finish_reason: Some("stop".into()),
                tool_calls: Vec::new(),
            });
        })
    }
}

async fn serve_agent(agent: SpineAgent) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        Server::builder()
            .add_service(AgentServiceServer::new(agent))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .unwrap();
    });
    addr
}

#[tokio::test]
async fn grpc_over_the_wire() {
    let addr = serve_agent(agent()).await;

    let mut client = AgentServiceClient::connect(format!("http://{addr}"))
        .await
        .expect("client connects to the SPINE gRPC service");

    // ListCapabilities — all, exact, prefix, and empty match.
    let all = client
        .list_capabilities(ListCapabilitiesRequest {
            selector: "all".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(all.agent_id, "did:spine:e2e");
    assert_eq!(all.capabilities.len(), 2);

    let exact = client
        .list_capabilities(ListCapabilitiesRequest {
            selector: "exact:agent.math/add".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(exact.capabilities.len(), 1);
    assert_eq!(exact.capabilities[0].uri, "agent.math/add");

    let prefix = client
        .list_capabilities(ListCapabilitiesRequest {
            selector: "prefix:agent.text/".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(prefix.capabilities.len(), 1);
    assert_eq!(prefix.capabilities[0].uri, "agent.text/echo");

    let empty = client
        .list_capabilities(ListCapabilitiesRequest {
            selector: "exact:agent.none/missing".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(empty.capabilities.is_empty());

    // CallTool — success round-trip.
    let resp = client
        .call_tool(CallToolRequest {
            id: "c1".into(),
            name: "agent.math/add".into(),
            args_json: json!({"a": 2, "b": 40}).to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(resp.ok);
    assert_eq!(resp.id, "c1");
    assert_eq!(resp.content_json, "{\"sum\":42}");

    // CallTool — structured error round-trip preserves code, message, and details.
    let err_resp = client
        .call_tool(CallToolRequest {
            id: "c2".into(),
            name: "agent.unknown/op".into(),
            args_json: "{}".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!err_resp.ok);
    assert_eq!(err_resp.id, "c2");
    assert_eq!(err_resp.error_code, "tool_not_found");
    assert!(err_resp.error_message.contains("agent.unknown/op"));
    assert!(err_resp.content_json.contains("agent.unknown/op"));

    // StreamChat — server-streaming over HTTP/2.
    let mut stream = client
        .stream_chat(StreamChatRequest {
            model: "demo".into(),
            prompt: "one two".into(),
        })
        .await
        .unwrap()
        .into_inner();
    let mut texts = Vec::new();
    let mut saw_done = false;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.unwrap();
        if chunk.done {
            saw_done = true;
            assert_eq!(chunk.finish_reason, "stop");
        } else {
            texts.push(chunk.text);
        }
    }
    assert_eq!(texts, vec!["one".to_string(), " two".to_string()]);
    assert!(saw_done);
}

#[tokio::test]
async fn grpc_stream_chat_propagates_errors_and_honours_client_cancellation() {
    let emitted = Arc::new(AtomicUsize::new(0));
    let model = Arc::new(ControlledModel {
        emitted: Arc::clone(&emitted),
    });
    let addr = serve_agent(agent().with_model(model)).await;

    let mut client = AgentServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    // 1. Upstream model error propagates as tonic::Code::Internal.
    let mut err_stream = client
        .stream_chat(StreamChatRequest {
            model: "controlled".into(),
            prompt: "FAIL".into(),
        })
        .await
        .unwrap()
        .into_inner();
    let status = err_stream.next().await.unwrap().unwrap_err();
    assert_eq!(status.code(), tonic::Code::Internal);
    assert!(status.message().contains("upstream inference error"));

    // 2. Client drops stream after receiving the first chunk; lazy producer stops well before 50.
    let mut stream = client
        .stream_chat(StreamChatRequest {
            model: "controlled".into(),
            prompt: "generate".into(),
        })
        .await
        .unwrap()
        .into_inner();
    let first = stream.next().await.unwrap().unwrap();
    assert_eq!(first.seq, 0);
    assert_eq!(first.text, "tok-0 ");
    drop(stream);

    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let total_emitted = emitted.load(Ordering::SeqCst);
    assert!(
        total_emitted < 25,
        "expected cancelled stream producer to stop early, emitted {total_emitted}/50"
    );
}

#[tokio::test]
async fn grpc_openai_http_model_streams_sse_enforces_bounds_and_cancels_upstream() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let cancel_tx = Arc::new(tokio::sync::Mutex::new(Some(cancel_tx)));

    let cancel_tx_srv = Arc::clone(&cancel_tx);
    let http_server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let cancel_tx_conn = Arc::clone(&cancel_tx_srv);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("\"HTTP_ERR\"") {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nupstream502",
                        )
                        .await;
                } else if req.contains("\"OVERSIZED\"") {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let chunk = vec![b'a'; 65536];
                    for _ in 0..20 {
                        if socket.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                } else if req.contains("\"CANCEL_ME\"") {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let first = b"data: {\"choices\":[{\"delta\":{\"content\":\"first\"}}]}\n\n";
                    let _ = socket.write_all(first).await;
                    let pad = format!(
                        "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{}\"}}}}]}}\n\n",
                        "z".repeat(4096)
                    );
                    for _ in 0..500 {
                        if socket.write_all(pad.as_bytes()).await.is_err() {
                            if let Some(tx) = cancel_tx_conn.lock().await.take() {
                                let _ = tx.send(());
                            }
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                } else {
                    let body = concat!(
                        "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"}}]}\n\n",
                        "data: {\"choices\":[{\"delta\":{\"content\":\" world\"},\"finish_reason\":\"stop\"}]}\n\n",
                        "data: [DONE]\n\n"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let model = Arc::new(
        spine_grpc::OpenAiChatModel::new(format!("http://{http_addr}/v1"))
            .with_api_key("local-test-key"),
    );
    let grpc_addr = serve_agent(agent().with_model(model)).await;
    let mut client = AgentServiceClient::connect(format!("http://{grpc_addr}"))
        .await
        .unwrap();

    // 1. Happy path SSE -> gRPC StreamChat.
    let mut stream = client
        .stream_chat(StreamChatRequest {
            model: "local-openai".into(),
            prompt: "OK".into(),
        })
        .await
        .unwrap()
        .into_inner();
    let mut out = String::new();
    let mut done = false;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.unwrap();
        if chunk.done {
            done = true;
            assert_eq!(chunk.finish_reason, "stop");
        } else {
            out.push_str(&chunk.text);
        }
    }
    assert_eq!(out, "hello world");
    assert!(done);

    // 2. HTTP 502 surfaces as tonic::Code::Internal.
    let mut err_stream = client
        .stream_chat(StreamChatRequest {
            model: "local-openai".into(),
            prompt: "HTTP_ERR".into(),
        })
        .await
        .unwrap()
        .into_inner();
    let status = err_stream.next().await.unwrap().unwrap_err();
    assert_eq!(status.code(), tonic::Code::Internal);
    assert!(status.message().contains("502"));

    // 3. Oversized unterminated SSE line is refused by the bounded decoder.
    let mut big_stream = client
        .stream_chat(StreamChatRequest {
            model: "local-openai".into(),
            prompt: "OVERSIZED".into(),
        })
        .await
        .unwrap()
        .into_inner();
    let big_status = big_stream.next().await.unwrap().unwrap_err();
    assert_eq!(big_status.code(), tonic::Code::Internal);
    assert!(big_status.message().contains("buffer bound"));

    // 4. Dropping the gRPC stream closes the upstream HTTP SSE socket.
    let mut cancel_stream = client
        .stream_chat(StreamChatRequest {
            model: "local-openai".into(),
            prompt: "CANCEL_ME".into(),
        })
        .await
        .unwrap()
        .into_inner();
    let first = cancel_stream.next().await.unwrap().unwrap();
    assert_eq!(first.text, "first");
    drop(cancel_stream);
    tokio::time::timeout(std::time::Duration::from_secs(5), cancel_rx)
        .await
        .expect("upstream HTTP stream must close after gRPC cancel")
        .unwrap();

    http_server.abort();
}
