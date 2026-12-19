# SPINE 3.0.0 Benchmarks & Regression Baseline

**Date:** 2026-12-17  
**Commit (benches & examples):** `7a3a0aa` (`completion/agent-web`, workspace `3.0.0`)  
**Machine-readable Criterion baseline:** [`docs/benchmarks_baseline.json`](benchmarks_baseline.json) (80 benchmarks)  
**Regression checker:** [`scripts/bench_regression.py`](../scripts/bench_regression.py)  
**Historical / retracted figures:** [`LEGACY.md`](../LEGACY.md) and [`BENCHMARK_REPORT.md`](../BENCHMARK_REPORT.md)

---

## 1. Environment & Methodology

- **CPU:** AMD Ryzen 9 9900X (12 cores / 24 logical processors, x86_64)
- **Memory:** 93.6 GiB RAM
- **OS:** Windows x86_64 (loopback TCP `127.0.0.1` for real-network suites)
- **Toolchain:** `rustc 1.100.0 (0ef1bc386 2026-11-09)`, `cargo 1.100.0`
- **Build profiles:**
  - Criterion suites: `cargo bench --locked` (`[profile.bench]`: optimized + debuginfo), Criterion `0.8.2`, warm-up `3.0 s`, measurement window `2.0 s`, `30` samples (`20` for `concurrent_connections`, `50` for `e2e_latency`)
  - Session timing & wire sizes: `cargo run --release --locked`
- **Security, compression, and concurrency settings:**
  - Wire codec (`hot_path_bench`, `wire_sizes`): plaintext CBOR (default hot path, no compression) vs `serde_json`; `cbor+zstd` opt-in compression reported separately (`wire_sizes` skips compression below 1 KiB).
  - Session cryptography (`measure_session`): hybrid signed handshake `spine-mesh-noise-v2\0` (SIGMA-I style, not the Noise XX pattern) (ephemeral X25519 + ephemeral ML-KEM-768 + mutual Ed25519 signatures + identity hiding + Msg 3 key confirmation) and directional AES-256-GCM records (`rekey_interval = 2^20`).
  - Real loopback TCP (`network_realistic`): plaintext `TCP_NODELAY` over `127.0.0.1` ephemeral ports; `concurrent_connections` measures `N = 4, 16, 64` pre-established persistent connections executing parallel 1 KiB roundtrips.
- **Measurement discipline:**
  - **Token transport speed is strictly separate from LLM model generation speed.** Every streaming metric below measures SPINE wire framing, flow control, cancellation, resumption, and codec serialization — never model inference throughput, which is bounded by external inference servers / accelerators.
  - **Distributions are reported separately from peaks.** Every table reports median with 95% confidence interval (`[lo, hi]`), mean, and standard deviation (`stddev`), or explicit percentiles (`p50`, `p95`, `p99`, `min`, `max`) rather than single best-run peaks.

### Reproduction Commands

```bash
# Criterion suites (populates target/criterion/)
cargo bench --locked -p spine-protocol --bench hot_path_bench -- --sample-size 30 --measurement-time 2
cargo bench --locked -p spine-transport --bench transport_bench -- --sample-size 30 --measurement-time 2
cargo bench --locked -p spine-transport --bench network_realistic -- --sample-size 20 --measurement-time 2
cargo bench --locked -p spine-stream --bench stream_bench -- --sample-size 30 --measurement-time 2

# Standalone release measurements
cargo run --release --locked -p spine-session --example measure_session
cargo run --release --locked -p spine-protocol --example wire_sizes

# Regression check against committed baseline (80 Criterion medians)
python scripts/bench_regression.py \
  --criterion-dir target/criterion \
  --baseline docs/benchmarks_baseline.json \
  --max-regression-pct 15.0
```

---

## 2. Headline Agent-Web Measurements (Stage 8)

All stream measurements exercise `NativeStreamController` and `StreamResumeToken` (`spine-stream` wired onto `spine-protocol` `STREAM_*` CBOR frames, excluding model generation time). Session measurements run both initiator and responder sides in process.

| Headline Metric | Median (p50) | 95% CI / Tail | Mean | Std Dev | Wire Size / Notes |
| --- | ---: | --- | ---: | ---: | --- |
| **Time to first token** (`open_stream` + `enqueue_token` + `poll_next_frame`) | **1.30 µs** | `[1.28 µs, 1.32 µs]` | 1.32 µs | 94.3 ns | Transport framing + credit window only; excludes LLM generation |
| **Cooperative cancel latency** (`cancel` clearing 8 queued tokens + `STREAM_END`) | **1.31 µs** | `[1.29 µs, 1.40 µs]` | 1.38 µs | 155.8 ns | Drops queued chunks, encodes `StreamEndReason::Cancelled` |
| **Stream resumption time** (`StreamResumeToken` -> `resume_stream` -> next token) | **1.31 µs** | `[1.30 µs, 1.33 µs]` | 1.37 µs | 139.9 ns | Preserves exact monotonic `seq` and `byte_offset` |
| **1536-dim f32 tensor roundtrip** (`LatentVector` `to_bytes` + `from_bytes`) | **1.45 µs** | `[1.40 µs, 1.49 µs]` | 1.45 µs | 79.2 ns | **6,156 B** on wire (`4.008 B/f32`; 3.87 GiB/s sustained) |
| **Hybrid handshake** (full 3-msg X25519 + ML-KEM-768 + Ed25519, `n=200`) | **384.60 µs** | `p95=450.50 µs`, `p99=567.70 µs` | 374.06 µs | 57.81 µs | **2,670 B total** (`msg1=1,242 B`, `msg2=1,260 B`, `msg3=168 B`); `min=291.60 µs`, `max=612.80 µs` |
| **AES-256-GCM record `seal` + `open` (64 B)** (`n=10,000`) | **0.60 µs** | `p95=0.60 µs`, `p99=0.70 µs` | 0.57 µs | 0.76 µs | `min=0.50 µs`, `max=74.20 µs` |
| **AES-256-GCM record `seal` + `open` (1 KiB)** (`n=10,000`) | **1.80 µs** | `p95=2.00 µs`, `p99=2.10 µs` | 1.84 µs | 0.49 µs | `min=1.70 µs`, `max=30.10 µs` |
| **AES-256-GCM record `seal` + `open` (16 KiB)** (`n=10,000`) | **21.70 µs** | `p95=24.30 µs`, `p99=37.80 µs` | 22.18 µs | 6.75 µs | `min=19.50 µs`, `max=554.20 µs` |

### Wire Bytes per Message (`spine-protocol` v1 `wire_sizes`)

Body sizes below exclude the fixed 15-byte `spine-wire v1` frame header. `cbor` is the default hot path; `cbor+zstd` compresses bodies `>= 1 KiB` on bandwidth-bound paths only.

| Frame Body | JSON | CBOR (default) | Saved vs JSON | CBOR + zstd | Saved vs JSON |
| --- | ---: | ---: | ---: | ---: | ---: |
| `tool_call` | 280 B | 236 B | 16% | 236 B | 16% |
| `StreamToken/text` | 97 B | 87 B | 10% | 87 B | 10% |
| `StreamToken/emb` (256-dim f32) | 3,673 B | 1,045 B | 72% | 295 B | 92% |
| `CapabilityAd` | 782 B | 621 B | 21% | 621 B | 21% |
| `Ping` | 10 B | 5 B | 50% | 5 B | 50% |

---

## 3. Native Wire Codec vs JSON (`hot_path_bench`)

| Benchmark | Median | 95% CI | Mean | Std Dev |
| --- | ---: | --- | ---: | ---: |
| `wire_codec/encode_wire/embedding_1kib` | **736.4 ns** | `[651.5 ns, 763.2 ns]` | 725.2 ns | 87.8 ns |
| `wire_codec/encode_json/embedding_1kib` | 5.13 µs | `[5.07 µs, 5.18 µs]` | 5.14 µs | 139.7 ns |
| `wire_codec/decode_wire/embedding_1kib` | **703.1 ns** | `[683.0 ns, 730.9 ns]` | 705.9 ns | 43.9 ns |
| `wire_codec/decode_json/embedding_1kib` | 10.59 µs | `[10.05 µs, 11.98 µs]` | 10.98 µs | 1.87 µs |
| `wire_codec/encode_wire/tool_call` | 2.40 µs | `[2.30 µs, 2.50 µs]` | 2.40 µs | 166.7 ns |
| `wire_codec/encode_json/tool_call` | **291.9 ns** | `[274.3 ns, 314.3 ns]` | 306.2 ns | 58.7 ns |
| `wire_codec/decode_wire/tool_call` | 2.23 µs | `[2.19 µs, 2.25 µs]` | 2.23 µs | 104.8 ns |
| `wire_codec/decode_json/tool_call` | **736.0 ns** | `[715.1 ns, 751.8 ns]` | 738.1 ns | 53.0 ns |
| `protocol_serde/serialize_navigate` | 69.8 ns | `[68.1 ns, 72.0 ns]` | 70.6 ns | 5.0 ns |
| `protocol_serde/deserialize_navigate` | 109.2 ns | `[107.8 ns, 111.3 ns]` | 112.4 ns | 9.4 ns |
| `protocol_serde/serialize_response` | 192.1 ns | `[177.9 ns, 197.3 ns]` | 194.8 ns | 39.5 ns |
| `protocol_serde/deserialize_response` | 485.4 ns | `[465.5 ns, 509.1 ns]` | 498.0 ns | 65.9 ns |
| `protocol_roundtrip/handshake_and_request_duplex` | 12.50 µs | `[12.19 µs, 12.83 µs]` | 12.44 µs | 910.2 ns |
| `protocol_roundtrip/10_request_burst_on_one_connection` | 37.08 µs | `[35.84 µs, 37.55 µs]` | 37.03 µs | 2.76 µs |

**Interpretation:** For binary tensor/embedding payloads (`embedding_1kib`), CBOR wire framing avoids JSON decimal-float expansion and is **6.97× faster to encode** and **15.07× faster to decode** while cutting wire size by **72%**. For small text-heavy `tool_call` maps, `serde_json` is currently faster than `ciborium` (`291.9 ns` vs `2.40 µs` encode; `736.0 ns` vs `2.23 µs` decode) even though CBOR is 16% smaller on the wire — optimizing map serialization in `spine-cbor` is a straightforward future speedup, not a hidden claim.

---

## 4. Real Loopback Network Benchmarks (`network_realistic`)

Real TCP socket I/O over `127.0.0.1` (`TCP_NODELAY`, no TLS, no compression) comparing raw TCP echo against SPINE 12-byte binary frame encoding/decoding:

| Benchmark | Median | 95% CI | Mean | Std Dev | Notes |
| --- | ---: | --- | ---: | ---: | --- |
| `e2e_latency/standard_tcp/64` | 53.26 µs | `[41.83 µs, 60.10 µs]` | 58.74 µs | 32.36 µs | Raw TCP echo |
| `e2e_latency/spine_framed_tcp/64` | 56.88 µs | `[49.20 µs, 60.24 µs]` | 58.35 µs | 24.01 µs | +6.8% median overhead vs raw TCP |
| `e2e_latency/standard_tcp/512` | 52.90 µs | `[38.53 µs, 56.82 µs]` | 51.70 µs | 20.68 µs | Raw TCP echo |
| `e2e_latency/spine_framed_tcp/512` | 56.30 µs | `[46.29 µs, 62.29 µs]` | 61.57 µs | 43.48 µs | +6.4% median overhead vs raw TCP |
| `e2e_latency/standard_tcp/4096` | 35.23 µs | `[33.09 µs, 36.43 µs]` | 35.61 µs | 6.61 µs | Raw TCP echo |
| `e2e_latency/spine_framed_tcp/4096` | 37.59 µs | `[35.98 µs, 39.99 µs]` | 38.27 µs | 4.83 µs | +6.7% median overhead vs raw TCP |
| `e2e_throughput/standard_tcp/1024` | 35.25 µs | `[33.74 µs, 36.24 µs]` | 35.24 µs | 3.58 µs | ~27.7 MiB/s |
| `e2e_throughput/spine_framed/1024` | 35.28 µs | `[34.36 µs, 36.90 µs]` | 35.94 µs | 2.64 µs | ~27.2 MiB/s (parity) |
| `e2e_throughput/standard_tcp/8192` | 54.44 µs | `[51.61 µs, 61.91 µs]` | 57.77 µs | 10.99 µs | ~143.2 MiB/s |
| `e2e_throughput/spine_framed/8192` | 56.52 µs | `[50.78 µs, 60.56 µs]` | 58.86 µs | 12.91 µs | ~137.0 MiB/s (within noise) |
| `e2e_throughput/standard_tcp/65536` | 85.04 µs | `[82.30 µs, 88.68 µs]` | 91.71 µs | 21.70 µs | ~724.8 MiB/s |
| `e2e_throughput/spine_framed/65536` | 85.56 µs | `[80.65 µs, 90.09 µs]` | 89.04 µs | 22.60 µs | ~763.2 MiB/s slope (parity) |
| `concurrent_connections/parallel_requests/4` | 374.33 µs | `[363.33 µs, 396.21 µs]` | 382.99 µs | 38.93 µs | 4 persistent loopback sockets × 1 KiB |
| `concurrent_connections/parallel_requests/16` | 1.16 ms | `[1.12 ms, 1.22 ms]` | 1.21 ms | 157.42 µs | 16 persistent loopback sockets × 1 KiB |
| `concurrent_connections/parallel_requests/64` | 4.76 ms | `[4.37 ms, 4.98 ms]` | 4.80 ms | 588.81 µs | 64 persistent loopback sockets × 1 KiB |

**Interpretation:** Loopback TCP roundtrips are dominated by OS kernel socket scheduling (~35–55 µs on Windows). SPINE binary framing tracks raw TCP within ~0–7% across all payload sizes from 64 B to 64 KiB.

---

## 5. Transport & Streaming Primitives (`transport_bench`, `stream_bench`)

### Transport Layer (`transport_bench`)

| Benchmark | Median | 95% CI | Mean | Std Dev |
| --- | ---: | --- | ---: | ---: |
| `frame_codec/encode/64` | 48.2 ns | `[47.4 ns, 48.5 ns]` | 48.2 ns | 1.8 ns |
| `frame_codec/encode/256` | 51.0 ns | `[50.1 ns, 52.6 ns]` | 51.7 ns | 3.3 ns |
| `frame_codec/encode/1024` | 52.9 ns | `[49.8 ns, 54.6 ns]` | 52.0 ns | 4.0 ns |
| `frame_codec/encode/8192` | 82.6 ns | `[82.3 ns, 85.1 ns]` | 84.7 ns | 4.6 ns |
| `frame_codec/decode/64` | 37.4 ns | `[36.7 ns, 37.9 ns]` | 37.3 ns | 1.9 ns |
| `frame_codec/decode/256` | 42.1 ns | `[41.3 ns, 43.7 ns]` | 42.7 ns | 2.7 ns |
| `frame_codec/decode/1024` | 40.3 ns | `[38.4 ns, 42.5 ns]` | 42.0 ns | 4.9 ns |
| `frame_codec/decode/8192` | 68.0 ns | `[64.7 ns, 73.6 ns]` | 71.1 ns | 9.1 ns |
| `batch_encode/64_frames` | 3.45 µs | `[3.28 µs, 3.55 µs]` | 3.40 µs | 304.8 ns |
| `frame_aggregator/aggregate_16_frames` | 270.1 ns | `[268.8 ns, 276.1 ns]` | 273.1 ns | 10.4 ns |
| `frame_fragmenter/fragment/4096` | 77.5 ns | `[76.7 ns, 78.3 ns]` | 79.4 ns | 7.0 ns |
| `frame_fragmenter/fragment/16384` | 294.9 ns | `[291.1 ns, 302.7 ns]` | 300.3 ns | 18.8 ns |
| `frame_fragmenter/fragment/65536` | 886.1 ns | `[878.2 ns, 894.9 ns]` | 908.7 ns | 104.1 ns |
| `ring_buffer/write_read/64` | 41.0 ns | `[40.6 ns, 41.5 ns]` | 41.5 ns | 2.1 ns |
| `ring_buffer/write_read/256` | 49.9 ns | `[48.9 ns, 51.6 ns]` | 51.4 ns | 5.8 ns |
| `ring_buffer/write_read/1024` | 64.0 ns | `[63.0 ns, 66.0 ns]` | 64.9 ns | 3.1 ns |
| `ring_buffer/write_read/4096` | 127.1 ns | `[125.2 ns, 129.2 ns]` | 127.3 ns | 7.5 ns |
| `ring_buffer/write_read/16384` | 427.0 ns | `[425.0 ns, 430.3 ns]` | 428.2 ns | 19.4 ns |
| `slab_allocator/borrow_return_cycle` | 20.0 ns | `[19.8 ns, 20.4 ns]` | 20.1 ns | 0.6 ns |
| `slab_allocator/burst_borrow` | 806.7 ns | `[795.7 ns, 822.1 ns]` | 816.0 ns | 50.7 ns |
| `hierarchical_allocator/alloc/512` | 45.7 ns | `[44.5 ns, 47.1 ns]` | 46.1 ns | 7.3 ns |
| `hierarchical_allocator/alloc/4096` | 45.6 ns | `[44.5 ns, 47.0 ns]` | 46.3 ns | 3.1 ns |
| `hierarchical_allocator/alloc/32768` | 288.7 ns | `[276.7 ns, 298.5 ns]` | 291.1 ns | 27.6 ns |
| `hierarchical_allocator/alloc/262144` | 576.0 ns | `[559.8 ns, 597.7 ns]` | 598.6 ns | 80.2 ns |
| `vectored_buffer/add_chunks` | 657.5 ns | `[641.5 ns, 672.2 ns]` | 646.4 ns | 62.2 ns |
| `vectored_buffer/flatten` | 89.1 ns | `[85.4 ns, 91.0 ns]` | 87.0 ns | 9.5 ns |
| `bbr/on_ack` | 116.9 ns | `[115.8 ns, 118.4 ns]` | 118.4 ns | 5.7 ns |
| `bbr/pacing_decisions` | 0.2 ns | `[0.2 ns, 0.2 ns]` | 0.2 ns | 0.0 ns |
| `rate_limiter/try_consume` | 33.7 ns | `[33.5 ns, 33.9 ns]` | 34.0 ns | 1.1 ns |
| `coalescer/coalesce_batch` | 224.61 µs | `[213.77 µs, 231.68 µs]` | 226.88 µs | 18.34 µs |
| `coalescer/coalesce_with_compression` | 222.65 µs | `[216.91 µs, 238.67 µs]` | 234.04 µs | 29.74 µs |

### Streaming Layer (`stream_bench`)

| Benchmark | Median | 95% CI | Mean | Std Dev |
| --- | ---: | --- | ---: | ---: |
| `flow_control/acquire_release` | 45.6 ns | `[45.2 ns, 46.6 ns]` | 46.0 ns | 1.4 ns |
| `chunking/chunk_send/1024` | 785.0 ns | `[771.8 ns, 829.6 ns]` | 810.9 ns | 57.3 ns |
| `chunking/chunk_send/10240` | 3.88 µs | `[3.84 µs, 3.91 µs]` | 3.92 µs | 187.1 ns |
| `chunking/chunk_send/102400` | 37.57 µs | `[36.17 µs, 39.02 µs]` | 37.96 µs | 2.41 µs |
| `backpressure_stream/send_recv/100` | 32.35 µs | `[31.46 µs, 34.06 µs]` | 33.10 µs | 3.73 µs |
| `backpressure_stream/send_recv/1000` | 253.31 µs | `[241.62 µs, 263.70 µs]` | 252.97 µs | 28.59 µs |
| `backpressure_stream/send_recv/10000` | 2.56 ms | `[2.40 ms, 2.71 ms]` | 2.62 ms | 416.80 µs |
| `priority_queue/push_pop/100` | 13.22 µs | `[13.15 µs, 13.37 µs]` | 13.36 µs | 400.5 ns |
| `priority_queue/push_pop/1000` | 160.01 µs | `[156.39 µs, 165.79 µs]` | 160.92 µs | 9.86 µs |
| `priority_queue/push_pop/10000` | 2.21 ms | `[2.15 ms, 2.29 ms]` | 2.25 ms | 164.28 µs |
| `latent_vectors/serialize/128` | 223.9 ns | `[211.7 ns, 233.3 ns]` | 222.5 ns | 19.3 ns |
| `latent_vectors/serialize/512` | 634.0 ns | `[605.8 ns, 663.3 ns]` | 639.6 ns | 62.9 ns |
| `latent_vectors/serialize/1024` | 1.21 µs | `[1.17 µs, 1.22 µs]` | 1.20 µs | 93.4 ns |
| `latent_vectors/cosine_similarity/128` | 63.0 ns | `[62.1 ns, 63.9 ns]` | 63.4 ns | 3.6 ns |
| `latent_vectors/cosine_similarity/512` | 250.3 ns | `[246.5 ns, 252.9 ns]` | 255.0 ns | 35.1 ns |
| `latent_vectors/cosine_similarity/1024` | 491.9 ns | `[481.8 ns, 498.1 ns]` | 491.7 ns | 26.3 ns |

---

## 6. Regression Thresholds from Measured Variance

Observed coefficient of variation (`stddev / mean`) across the 80 Criterion runs falls into two clear regimes:

- **In-process codec, stream, and transport micro-benchmarks (65 benchmarks):** typical `stddev / mean` is `2%–11%` (95% CI half-width `1%–6%`). The default `scripts/bench_regression.py` threshold of **`+15.0%`** median increase cleanly separates genuine regressions from single-host scheduling jitter.
- **Real loopback TCP benchmarks (`e2e_latency`, `e2e_throughput`, `concurrent_connections`, 15 benchmarks):** OS loopback socket variance reaches `10%–40%` on Windows, so loopback benches should be gated with `--max-regression-pct 35.0` or compared on dedicated quiet Linux runners.

Publishing benchmark history to a public `gh-pages` branch remains an external repository policy decision for the project owner.
