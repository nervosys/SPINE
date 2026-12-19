//! Stage 11 operability & observability acceptance tests:
//! - SQLite durability across close/reopen covering names, succession logs,
//!   resources, authority usage ledger + receipts, and tasks.
//! - Storage schema migration (legacy v0 -> v2, idempotency, downgrade refusal).
//! - Authenticated encrypted backup/restore across all node namespaces + tamper
//!   and wrong-key rejection.
//! - Sustained multi-client load, `/ready` + `/metrics` verification (including
//!   publisher resource gauges and zero key-label leakage), W3C `traceparent`
//!   propagation, and crash/restart recovery over a real `spine-core` process.

use ed25519_dalek::SigningKey;
use spine_agent::AgentClient;
use spine_authority::{Decision, Effect, LedgerConfig, Limits, UsageLedger};
use spine_core::authority_ledger::{DurableLedger, ReceiptStore};
use spine_core::backup::{
    export_encrypted_backup, restore_encrypted_backup, verify_encrypted_backup, ALL_NODE_NAMESPACES,
};
use spine_core::resources::{publisher_of, ResourceStore};
use spine_name::{
    resource_id, verify_resource, Endpoint, LocalResolver, NameRecord, Resolver, SpineUri,
    SuccessionLog,
};
use spine_protocol::{ToolOutcome, TraceContext};
use spine_storage::{
    migrate_storage, schema_version, sqlite::SqliteBackend, StorageBackend, CURRENT_SCHEMA_VERSION,
};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static PROCESS_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Reserve a base port where `port`, `port+1` (WS), `port+2` (QUIC), and
/// `port+1000` (cluster port-offset validation) are simultaneously free.
/// Probes `20_000..30_990` (below Linux/macOS/Windows OS ephemeral ranges) so
/// high OS ephemeral counters never exhaust the retry budget.
fn free_origin_port() -> u16 {
    use std::sync::atomic::{AtomicU16, Ordering};
    static CURSOR: AtomicU16 = AtomicU16::new(0);
    const RANGE_START: u16 = 20_000;
    const RANGE_LEN: u16 = 10_980;
    let seed = ((std::process::id() as u16).wrapping_mul(137)) % RANGE_LEN;
    for _ in 0..2_500 {
        let step = CURSOR.fetch_add(4, Ordering::Relaxed);
        let p = RANGE_START + (seed.wrapping_add(step) % RANGE_LEN);
        if let (Ok(_a), Ok(_b), Ok(_c), Ok(_d)) = (
            std::net::TcpListener::bind(("127.0.0.1", p)),
            std::net::TcpListener::bind(("127.0.0.1", p + 1)),
            std::net::TcpListener::bind(("127.0.0.1", p + 2)),
            std::net::TcpListener::bind(("127.0.0.1", p + 1000)),
        ) {
            return p;
        }
    }
    panic!("could not reserve a contiguous origin port triple");
}

struct NodeGuard {
    child: Child,
    log_path: std::path::PathBuf,
}

impl NodeGuard {
    fn launch(dir: &Path) -> Self {
        let log_path = dir.join("server.log");
        let log = std::fs::File::create(&log_path).expect("create server.log");
        let bin = env!("CARGO_BIN_EXE_spine-core");
        let mut command = Command::new(bin);
        command
            .current_dir(dir)
            .stdin(Stdio::piped())
            .env("SPINE_MANAGED_CHILD", "1")
            .stdout(log.try_clone().expect("clone server.log"))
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
            command.creation_flags(0x08000000);
        }
        let child = command.spawn().expect("spawn spine-core");
        Self { child, log_path }
    }

    fn crash(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for NodeGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn connect_node(node: &mut NodeGuard, port: u16) -> AgentClient<tokio::net::TcpStream> {
    let addr = format!("127.0.0.1:{port}");
    for _ in 0..300 {
        if let Some(status) = node.child.try_wait().unwrap() {
            panic!(
                "spine-core exited prematurely ({status}): {}",
                std::fs::read_to_string(&node.log_path).unwrap_or_default()
            );
        }
        if let Ok(client) = AgentClient::connect(&addr).await {
            return client;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "spine-core on {addr} did not accept connections: {}",
        std::fs::read_to_string(&node.log_path).unwrap_or_default()
    );
}

async fn connect_retry(port: u16) -> AgentClient<tokio::net::TcpStream> {
    let addr = format!("127.0.0.1:{port}");
    for _ in 0..100 {
        if let Ok(client) = AgentClient::connect(&addr).await {
            return client;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("spine-core on {addr} did not accept connections within 10s");
}

#[tokio::test]
async fn sqlite_durability_migration_and_encrypted_backup_restore() {
    let dir = tempfile::tempdir().unwrap();
    let src_path = dir.path().join("node-src.db");
    let dst_path = dir.path().join("node-dst.db");
    let now = 1_750_000_000u64;

    // 1. Populate a legacy v0 SQLite database (no schema_version row yet) across
    // names, succession logs, resources, authority ledger + receipts, and tasks.
    let k1 = SigningKey::from_bytes(&[11; 32]);
    let k2 = SigningKey::from_bytes(&[12; 32]);
    let k3 = SigningKey::from_bytes(&[13; 32]);
    let k1_pub = k1.verifying_key().to_bytes();
    let k2_pub = k2.verifying_key().to_bytes();
    let k3_pub = k3.verifying_key().to_bytes();
    let name = SpineUri::did(k1_pub).with_path("/durable");
    let body = b"durable sqlite state payload".to_vec();
    let res_id = resource_id("text/plain", &body).unwrap();

    let invoker = [0x22u8; 32];
    let nonce = [0x33u8; 16];
    let grant_id = [0x44u8; 32];
    let inv_id = [0x55u8; 32];
    let receipt_bytes = b"cbor-receipt-sample-v1".to_vec();

    {
        let backend: Arc<dyn StorageBackend> =
            Arc::new(SqliteBackend::open(src_path.to_str().unwrap()).unwrap());
        assert_eq!(schema_version(backend.as_ref()).unwrap(), 0);

        // Names + succession log.
        let resolver = LocalResolver::persistent(move || now, backend.clone()).unwrap();
        let log = SuccessionLog::default()
            .rotated(&k1_pub, &k1, &k2_pub, &k3_pub, now)
            .unwrap();
        let state = log.verify(&k1_pub).unwrap();
        resolver.offer_log(log).unwrap();

        let mut rec = NameRecord::new(name.clone(), 1, now)
            .unwrap()
            .with_content_hash(res_id)
            .with_endpoint(Endpoint::new("tcp", "127.0.0.1:9000"));
        rec.sign_current(&k2, &state).unwrap();
        resolver.publish(rec.clone()).unwrap();

        // Resource store (judged by the rotated name's succession log).
        let resources = ResourceStore::new(backend.clone()).with_record_authority({
            let resolver_ref =
                Arc::new(LocalResolver::persistent(move || now, backend.clone()).unwrap());
            move |r| resolver_ref.authorise(r).map_err(anyhow::Error::from)
        });
        let stored_hash = resources
            .put_as(publisher_of(&rec), &rec, "text/plain", &body)
            .unwrap()
            .0;
        assert_eq!(stored_hash, res_id);

        // Authority durable ledger + receipt store.
        let mut ledger =
            DurableLedger::open(backend.clone(), LedgerConfig::default(), now).unwrap();
        let decision = Decision {
            chain_ids: vec![grant_id],
            chain_limits: vec![Limits {
                calls: Some(100),
                cost: Some(10_000),
                bytes: Some(1_000_000),
                rate: Some(60),
            }],
            chain_expiries: vec![now + 3600],
            invocation_time: now,
            floor: now.saturating_sub(60),
            invoker,
            nonce,
            now,
            effect: Effect::Reversible,
            cost: 10,
            bytes: 128,
        };
        ledger.charge(&decision).unwrap();

        let mut receipts = ReceiptStore::open(backend.clone()).unwrap();
        receipts.record(inv_id, &receipt_bytes).unwrap();

        // Task namespace row.
        backend
            .put(
                "spine-tasks-v1",
                b"task-owner-1",
                b"{\"state\":\"completed\"}",
            )
            .unwrap();
    }

    // 2. Reopen SQLite from disk, migrate v0 -> v2, verify idempotency & export backup.
    let key = [0xABu8; 32];
    let backup_blob = {
        let backend: Arc<dyn StorageBackend> =
            Arc::new(SqliteBackend::open(src_path.to_str().unwrap()).unwrap());
        let first = migrate_storage(backend.as_ref()).unwrap();
        assert!(first.migrated);
        assert_eq!(first.from_version, 0);
        assert_eq!(first.to_version, CURRENT_SCHEMA_VERSION);

        let second = migrate_storage(backend.as_ref()).unwrap();
        assert!(!second.migrated);
        assert_eq!(second.to_version, CURRENT_SCHEMA_VERSION);

        let (blob, summary) =
            export_encrypted_backup(backend.as_ref(), ALL_NODE_NAMESPACES, &key).unwrap();
        assert_eq!(summary.schema_version, CURRENT_SCHEMA_VERSION);
        assert!(
            summary.entries >= 6,
            "expected >= 6 rows, got {}",
            summary.entries
        );
        blob
    };

    // 3. Wrong key and tampered ciphertext must fail closed before writing.
    assert!(verify_encrypted_backup(&backup_blob, &[0xCDu8; 32]).is_err());
    let mut tampered = backup_blob.clone();
    tampered[20] ^= 0x80;
    assert!(verify_encrypted_backup(&tampered, &key).is_err());

    // 4. Restore into a fresh SQLite DB and verify EVERY subsystem reloads cleanly.
    {
        let dst: Arc<dyn StorageBackend> =
            Arc::new(SqliteBackend::open(dst_path.to_str().unwrap()).unwrap());
        let restored = restore_encrypted_backup(dst.as_ref(), &backup_blob, &key).unwrap();
        assert_eq!(restored.schema_version, CURRENT_SCHEMA_VERSION);
        assert!(restored.entries >= 6);

        // Names + succession log survive restore.
        let resolver = LocalResolver::persistent(move || now, dst.clone()).unwrap();
        let resolved = resolver.resolve(&name).await.unwrap();
        assert_eq!(resolved.record.content_hash, Some(res_id));
        assert!(resolver.succession_log(&k1_pub).is_some());

        // Resource bytes + accounting survive restore.
        let resources = ResourceStore::new(dst.clone());
        let chunk = resources.read(res_id, 0, 1024).unwrap();
        assert_eq!(chunk.data, body);
        let usage = resources.usage().unwrap();
        assert_eq!(usage.blobs, 1);
        assert_eq!(usage.publishers, 1);
        assert!(usage.top_publisher_bytes > 0);

        // Authority ledger replay nonce + spent counters survive restore.
        let ledger = DurableLedger::open(dst.clone(), LedgerConfig::default(), now).unwrap();
        let report = ledger.open_report();
        assert_eq!(report.nonces_restored, 1);
        assert_eq!(report.usage_restored, 1);
        assert!(ledger.nonce_seen(&invoker, &nonce));
        let spent = ledger.spent(&grant_id, now).unwrap();
        assert_eq!(spent.calls, 1);
        assert_eq!(spent.cost, 10);
        assert_eq!(spent.bytes, 128);

        // Receipts & task rows survive restore.
        let receipts = ReceiptStore::open(dst.clone()).unwrap();
        assert_eq!(
            receipts.get_by_invocation(&inv_id).unwrap(),
            Some(receipt_bytes)
        );
        assert_eq!(
            dst.get("spine-tasks-v1", b"task-owner-1").unwrap(),
            Some(b"{\"state\":\"completed\"}".to_vec())
        );
    }
}

#[tokio::test]
async fn sustained_load_metrics_and_crash_recovery_over_real_process() {
    let _isolated = PROCESS_TEST.lock().await;
    tokio::time::timeout(Duration::from_secs(180), async {
        let dir = tempfile::tempdir().unwrap();
        let origin_port = free_origin_port();
        let mut metrics_port = free_port();
        while (origin_port..=origin_port + 2).contains(&metrics_port) {
            metrics_port = free_port();
        }
        let db_path = dir.path().join("spine-state.db");

        let mut config = spine_core::SpineConfig::default();
        config.server.host = "127.0.0.1".into();
        config.server.port = origin_port;
        config.server.metrics_port = metrics_port;
        config.namespace.enabled = false;
        config.namespace.records_path = db_path.to_string_lossy().into_owned();
        std::fs::write(
            dir.path().join("spine.toml"),
            toml::to_string(&config).unwrap(),
        )
        .unwrap();

        let mut node = NodeGuard::launch(dir.path());
        let _warmup = connect_node(&mut node, origin_port).await;
        drop(_warmup);

        // Drive 4 concurrent clients x 30 operations = 120 real native operations
        // across 4 distinct publishers, including W3C traceparent propagation.
        let mut handles = Vec::new();
        let now = unix_now();
        for worker in 0..4u8 {
            handles.push(tokio::spawn(async move {
                let mut client = connect_retry(origin_port).await;
                let key = SigningKey::from_bytes(&[200 + worker; 32]);
                let pubkey = key.verifying_key().to_bytes();
                let mut published = Vec::new();

                for idx in 0..10u64 {
                    let payload = format!(
                        "worker-{worker}-resource-{idx}-{}",
                        "x".repeat(worker as usize * 32 + 16)
                    )
                    .into_bytes();
                    let hash = resource_id("text/plain", &payload).unwrap();
                    let name = SpineUri::did(pubkey).with_path(&format!("/item/{idx}"));
                    let mut record = NameRecord::new(name.clone(), 1, now)
                        .unwrap()
                        .with_content_hash(hash)
                        .with_endpoint(Endpoint::new("tcp", format!("127.0.0.1:{origin_port}")));
                    record.sign(&key).unwrap();
                    client
                        .publish_resource(&record, "text/plain", payload.clone())
                        .await
                        .unwrap();

                    // Resolve back and invoke a tool with W3C TraceContext.
                    let res = client.resolve_name(&name.to_string(), None).await.unwrap();
                    assert!(matches!(
                        res,
                        spine_protocol::NameResolution::Resolved { .. }
                    ));

                    let trace = TraceContext::from_traceparent(
                        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                    )
                    .unwrap();
                    let outcome = client
                        .call_tool_with_trace(
                            "spine.html/parse",
                            serde_json::json!({"text": "<title>Load</title><p>ok</p>"}),
                            None,
                            false,
                            Some(trace),
                        )
                        .await
                        .unwrap();
                    assert!(
                        matches!(outcome, ToolOutcome::Ok { .. }),
                        "unexpected tool outcome: {outcome:?}"
                    );
                    published.push((name.to_string(), hash, payload));
                }
                published
            }));
        }

        let mut all_published = Vec::new();
        for h in handles {
            all_published.extend(h.await.unwrap());
        }
        assert_eq!(all_published.len(), 40);

        // Verify /ready and /metrics reflect all 4 publishers and 40 blobs with
        // zero publisher-key label leakage.
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let ready: serde_json::Value = http
            .get(format!("http://127.0.0.1:{metrics_port}/ready"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ready["ready"], true);
        assert_eq!(ready["warnings"], serde_json::json!([]));

        let metrics_text = http
            .get(format!("http://127.0.0.1:{metrics_port}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(
            metrics_text.contains("spine_resource_store_blobs 40\n"),
            "expected 40 blobs in metrics:\n{metrics_text}"
        );
        assert!(
            metrics_text.contains("spine_resource_store_publishers 4\n"),
            "expected 4 publishers in metrics:\n{metrics_text}"
        );
        assert!(
            metrics_text.contains("spine_resource_store_top_publisher_bytes "),
            "missing top_publisher_bytes metric"
        );
        assert!(
            metrics_text.contains("spine_namespace_records_held 40\n"),
            "expected 40 held name records in metrics"
        );
        // Ensure no publisher hex key leaked into Prometheus label lines.
        let sample_pub_hex: String = SigningKey::from_bytes(&[200; 32])
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(!metrics_text.contains(&sample_pub_hex));

        // Simulate abrupt crash (SIGKILL / TerminateProcess) with no graceful drain.
        node.crash();

        // Restart a fresh process on the exact same state directory and SQLite DB.
        let mut restarted = NodeGuard::launch(dir.path());
        let mut verify_client = connect_node(&mut restarted, origin_port).await;

        let ready_after: serde_json::Value = http
            .get(format!("http://127.0.0.1:{metrics_port}/ready"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ready_after["ready"], true);

        // Verify all 40 published names and their content-addressed blobs survived crash/restart.
        for (name, hash, expected_bytes) in &all_published {
            let res = verify_client.resolve_name(name, None).await.unwrap();
            let parsed: NameRecord = match res {
                spine_protocol::NameResolution::Resolved { record, .. } => {
                    let parsed: NameRecord = serde_json::from_value(record).unwrap();
                    assert_eq!(parsed.content_hash, Some(*hash));
                    parsed
                }
                other => panic!("name {name} did not survive crash/restart: {other:?}"),
            };
            let retrieved = verify_client.read_resource(parsed).await.unwrap();
            assert_eq!(&retrieved.data, expected_bytes);
            assert!(verify_resource(hash, &retrieved.content_type, &retrieved.data).is_ok());
        }
    })
    .await
    .expect("sustained load & crash recovery test timed out");
}

#[tokio::test]
async fn native_edge_cases_malformed_frames_interrupted_chunks_and_consumer_cancel() {
    let _isolated = PROCESS_TEST.lock().await;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let origin_port = free_origin_port();
        let mut metrics_port = free_port();
        while (origin_port..=origin_port + 2).contains(&metrics_port) {
            metrics_port = free_port();
        }
        let db_path = dir.path().join("edge-cases.db");

        let mut config = spine_core::SpineConfig::default();
        config.server.host = "127.0.0.1".into();
        config.server.port = origin_port;
        config.server.metrics_port = metrics_port;
        config.namespace.enabled = false;
        config.namespace.records_path = db_path.to_string_lossy().into_owned();
        std::fs::write(
            dir.path().join("spine.toml"),
            toml::to_string(&config).unwrap(),
        )
        .unwrap();

        let mut node = NodeGuard::launch(dir.path());
        let mut publisher = connect_node(&mut node, origin_port).await;

        // 1. Malformed frame (invalid protocol version 0xFF) is closed cleanly without harming the server.
        {
            let mut raw = tokio::net::TcpStream::connect(("127.0.0.1", origin_port))
                .await
                .unwrap();
            // length = 11 (header only), version = 0xFF, type = HELLO (0x01), flags = 0, req_id = 0
            let bad_header: [u8; 15] = [0, 0, 0, 11, 0xFF, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
            raw.write_all(&bad_header).await.unwrap();
            let mut buf = [0u8; 256];
            let n = tokio::time::timeout(Duration::from_secs(5), raw.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            // Server replies with CLOSE (frame_type == 0x03) or closes EOF cleanly.
            if n >= 6 {
                assert_eq!(buf[5], 0x03, "expected CLOSE frame for unsupported version");
            }
        }

        // 2. Publish a multi-chunk (>150 KiB) resource, interrupt transfer after chunk 0,
        //    then verify a new client downloads and verifies all chunks intact.
        let key = SigningKey::from_bytes(&[240; 32]);
        let pubkey = key.verifying_key().to_bytes();
        let big_payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
        let big_hash = resource_id("application/octet-stream", &big_payload).unwrap();
        let big_name = SpineUri::did(pubkey).with_path("/large.bin");
        let mut record = NameRecord::new(big_name.clone(), 1, unix_now())
            .unwrap()
            .with_content_hash(big_hash)
            .with_endpoint(Endpoint::new("tcp", format!("127.0.0.1:{origin_port}")));
        record.sign(&key).unwrap();
        publisher
            .publish_resource(&record, "application/octet-stream", big_payload.clone())
            .await
            .unwrap();

        // Client A reads ONLY the first 16 KiB chunk over raw spine-wire and drops the socket mid-transfer.
        {
            let stream = tokio::net::TcpStream::connect(("127.0.0.1", origin_port))
                .await
                .unwrap();
            let mut conn = spine_protocol::native::client_connect(stream)
                .await
                .unwrap();
            let req = spine_protocol::frame::Frame {
                frame_type: spine_protocol::frame::FrameType::Request,
                request_id: 1,
                body: spine_protocol::native::encode_command(
                    &spine_protocol::BrowserCommand::ReadResource {
                        hash: big_hash,
                        offset: 0,
                        max_bytes: 16_384,
                    },
                )
                .unwrap(),
            };
            spine_protocol::native::send_bounded(&mut conn, req)
                .await
                .unwrap();
            let reply_frame = conn.recv().await.unwrap().unwrap();
            let reply: spine_protocol::body::Reply<spine_protocol::resource::ResourceChunk> =
                spine_protocol::native::decode_reply(&reply_frame.body).unwrap();
            let chunk = match reply {
                spine_protocol::body::Reply::Ok(c) => c,
                other => panic!("expected first chunk, got {other:?}"),
            };
            assert_eq!(chunk.data.len(), 16_384);
            assert!(!chunk.complete);
            // Send StreamCancel for an in-flight/cancelled id and drop connection abruptly.
            let cancel = spine_protocol::frame::Frame {
                frame_type: spine_protocol::frame::FrameType::StreamCancel,
                request_id: 1,
                body: spine_protocol::cbor::to_vec(&spine_protocol::StreamCancel {
                    reason: Some("consumer cancelled".into()),
                })
                .unwrap(),
            };
            let _ = spine_protocol::native::send_bounded(&mut conn, cancel).await;
            drop(conn);
        }

        // Client B connects cleanly and retrieves the complete multi-chunk resource intact.
        let mut reader = connect_retry(origin_port).await;
        let full = reader.read_resource(record).await.unwrap();
        assert_eq!(full.data.len(), big_payload.len());
        assert_eq!(full.data, big_payload);
        assert!(verify_resource(&big_hash, &full.content_type, &full.data).is_ok());

        // 3. Server stays healthy after malformed frames, cancelled transfers, and dropped sockets.
        assert!(reader.ping().await.is_ok());
    })
    .await
    .expect("native edge cases test timed out");
}

/// Stage 13 `2.0.x -> 3.0.0` upgrade verification:
/// 1. Legacy 2.0.x `spine-mesh-hs-v1` handshake messages are cleanly refused by
///    the 3.0.0 `spine-mesh-noise-v2\0` responder (explicit breaking wire upgrade).
/// 2. Legacy 2.0.x unversioned SQLite databases (v0, no `spine-meta-v1` row)
///    migrate cleanly to schema v2 on `spine-core` 3.0.0 startup without losing
///    persisted name records or content-addressed resources.
#[tokio::test]
async fn upgrade_from_2_0_x_rejects_legacy_v1_handshake_and_preserves_state() {
    let _isolated = PROCESS_TEST.lock().await;

    // 1. Legacy 2.0.x mesh handshake (`spine-mesh-hs-v1`) is cleanly rejected.
    let mut legacy_v1_msg = Vec::new();
    legacy_v1_msg.extend_from_slice(b"spine-mesh-hs-v1");
    legacy_v1_msg.extend_from_slice(&[0u8; 64]);
    let responder_key = SigningKey::from_bytes(&[250; 32]);
    let err = spine_session::handshake::Responder::accept(&responder_key, &legacy_v1_msg)
        .expect_err("3.0.0 noise-v2 responder must reject legacy 2.0.x spine-mesh-hs-v1 frames");
    assert!(
        matches!(
            err,
            spine_session::handshake::HandshakeError::WrongProtocol
                | spine_session::handshake::HandshakeError::Malformed
        ),
        "unexpected error for legacy v1 handshake: {err:?}"
    );

    // 2. Seed an unversioned 2.0.x SQLite database (no `spine-meta-v1` table),
    //    then boot a real `spine-core` 3.0.0 daemon on it and verify migration + data.
    tokio::time::timeout(Duration::from_secs(120), async {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("legacy-2-0-x.db");
        let now = unix_now();

        let pub_key = SigningKey::from_bytes(&[251; 32]);
        let pub_bytes = pub_key.verifying_key().to_bytes();
        let legacy_name = SpineUri::did(pub_bytes).with_path("/legacy-2-0-2");
        let legacy_payload = b"persisted under 2.0.2 unversioned sqlite".to_vec();
        let legacy_hash = resource_id("text/plain", &legacy_payload).unwrap();
        let mut legacy_rec = NameRecord::new(legacy_name.clone(), 1, now)
            .unwrap()
            .with_content_hash(legacy_hash)
            .with_endpoint(Endpoint::new("tcp", "127.0.0.1:8080"));
        legacy_rec.sign(&pub_key).unwrap();

        {
            let backend: Arc<dyn StorageBackend> =
                Arc::new(SqliteBackend::open(db_path.to_str().unwrap()).unwrap());
            assert_eq!(schema_version(backend.as_ref()).unwrap(), 0);
            let resolver = LocalResolver::persistent(move || now, backend.clone()).unwrap();
            resolver.publish(legacy_rec.clone()).unwrap();
            let resources = ResourceStore::new(backend.clone());
            resources
                .put_as(
                    publisher_of(&legacy_rec),
                    &legacy_rec,
                    "text/plain",
                    &legacy_payload,
                )
                .unwrap();
            // Confirm schema is still legacy unversioned (0) before 3.0.0 boots.
            assert_eq!(schema_version(backend.as_ref()).unwrap(), 0);
        }

        let origin_port = free_origin_port();
        let mut metrics_port = free_port();
        while (origin_port..=origin_port + 2).contains(&metrics_port) {
            metrics_port = free_port();
        }
        let mut config = spine_core::SpineConfig::default();
        config.server.host = "127.0.0.1".into();
        config.server.port = origin_port;
        config.server.metrics_port = metrics_port;
        config.namespace.enabled = false;
        config.namespace.records_path = db_path.to_string_lossy().into_owned();
        std::fs::write(
            dir.path().join("spine.toml"),
            toml::to_string(&config).unwrap(),
        )
        .unwrap();

        let mut node = NodeGuard::launch(dir.path());
        let mut client = connect_node(&mut node, origin_port).await;

        let res = client
            .resolve_name(&legacy_name.to_string(), None)
            .await
            .unwrap();
        let resolved_rec = match res {
            spine_protocol::NameResolution::Resolved { record, .. } => {
                serde_json::from_value::<NameRecord>(record).unwrap()
            }
            other => panic!("legacy 2.0.x record did not survive upgrade: {other:?}"),
        };
        assert_eq!(resolved_rec.content_hash, Some(legacy_hash));
        let retrieved = client.read_resource(resolved_rec).await.unwrap();
        assert_eq!(retrieved.data, legacy_payload);

        drop(client);
        node.crash();

        // Confirm the SQLite DB was upgraded to CURRENT_SCHEMA_VERSION (2) on disk.
        let reopened = SqliteBackend::open(db_path.to_str().unwrap()).unwrap();
        assert_eq!(schema_version(&reopened).unwrap(), CURRENT_SCHEMA_VERSION);
    })
    .await
    .expect("2.0.x -> 3.0.0 upgrade test timed out");
}
