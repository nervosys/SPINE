//! Measure Noise XX hybrid X25519 + ML-KEM-768 + Ed25519 handshake and
//! AES-256-GCM record seal/open distributions in release mode.
//!
//! Run with:
//!   cargo run --release --locked -p spine-session --example measure_session

use std::hint::black_box;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use spine_session::handshake::{Initiator, Responder};

fn summarize(label: &str, samples_ns: &mut [u64]) {
    samples_ns.sort_unstable();
    let n = samples_ns.len();
    let sum: u128 = samples_ns.iter().map(|&v| v as u128).sum();
    let mean = (sum as f64) / (n as f64);
    let p50 = samples_ns[n / 2] as f64;
    let p95 = samples_ns[(n * 95) / 100] as f64;
    let p99 = samples_ns[((n * 99) / 100).min(n - 1)] as f64;
    let min = samples_ns[0] as f64;
    let max = samples_ns[n - 1] as f64;
    let variance = samples_ns
        .iter()
        .map(|&v| {
            let d = (v as f64) - mean;
            d * d
        })
        .sum::<f64>()
        / (n as f64);
    let stddev = variance.sqrt();

    println!(
        "{label}: n={n}  p50={:.2}us  p95={:.2}us  p99={:.2}us  mean={:.2}us  stddev={:.2}us  min={:.2}us  max={:.2}us",
        p50 / 1_000.0,
        p95 / 1_000.0,
        p99 / 1_000.0,
        mean / 1_000.0,
        stddev / 1_000.0,
        min / 1_000.0,
        max / 1_000.0
    );
}

fn main() {
    let mut init_secret = [0u8; 32];
    let mut resp_secret = [0u8; 32];
    OsRng.fill_bytes(&mut init_secret);
    OsRng.fill_bytes(&mut resp_secret);
    let init_key = SigningKey::from_bytes(&init_secret);
    let resp_key = SigningKey::from_bytes(&resp_secret);
    let init_pub = init_key.verifying_key().to_bytes();
    let resp_pub = resp_key.verifying_key().to_bytes();

    // Measure exact wire sizes once.
    let (init0, msg1) = Initiator::start(&init_key);
    let reply = Responder::accept(&resp_key, &msg1).expect("accept");
    let fin = init0
        .respond(&reply.reply, Some(&resp_pub))
        .expect("respond");
    let mut resp_sess = reply
        .pending
        .finish(&fin.confirm, Some(&init_pub))
        .expect("finish");
    let mut init_sess = fin.session;

    println!(
        "wire_sizes: msg1={}B  msg2={}B  msg3={}B  total={}B",
        msg1.len(),
        reply.reply.len(),
        fin.confirm.len(),
        msg1.len() + reply.reply.len() + fin.confirm.len()
    );

    // Warmup + measure full 3-message Noise XX hybrid handshake (both sides).
    const HS_WARMUP: usize = 10;
    const HS_ITERS: usize = 200;
    for _ in 0..HS_WARMUP {
        let (i, m1) = Initiator::start(&init_key);
        let r = Responder::accept(&resp_key, &m1).unwrap();
        let f = i.respond(&r.reply, Some(&resp_pub)).unwrap();
        let rs = r.pending.finish(&f.confirm, Some(&init_pub)).unwrap();
        black_box((f.session, rs));
    }

    let mut hs_samples = Vec::with_capacity(HS_ITERS);
    for _ in 0..HS_ITERS {
        let t0 = Instant::now();
        let (i, m1) = Initiator::start(&init_key);
        let r = Responder::accept(&resp_key, &m1).unwrap();
        let f = i.respond(&r.reply, Some(&resp_pub)).unwrap();
        let rs = r.pending.finish(&f.confirm, Some(&init_pub)).unwrap();
        let elapsed = t0.elapsed().as_nanos() as u64;
        black_box((f.session, rs));
        hs_samples.push(elapsed);
    }
    summarize("noise_xx_hybrid_handshake_full", &mut hs_samples);

    // Measure AES-256-GCM record seal + open across payload sizes.
    const REC_WARMUP: usize = 200;
    const REC_ITERS: usize = 10_000;
    for &size in &[64usize, 1024, 16384] {
        let payload = vec![0x5Au8; size];
        for _ in 0..REC_WARMUP {
            let ct = init_sess.seal(&payload).unwrap();
            let pt = resp_sess.open(&ct).unwrap();
            black_box(pt);
        }

        let mut samples = Vec::with_capacity(REC_ITERS);
        for _ in 0..REC_ITERS {
            let t0 = Instant::now();
            let ct = init_sess.seal(&payload).unwrap();
            let pt = resp_sess.open(&ct).unwrap();
            let elapsed = t0.elapsed().as_nanos() as u64;
            black_box(pt);
            samples.push(elapsed);
        }
        summarize(&format!("aes256gcm_seal_open_{size}B"), &mut samples);
    }
}
