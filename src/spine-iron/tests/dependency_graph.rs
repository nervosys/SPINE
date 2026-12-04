//! The default build links no cryptography but IronCrypto's: `ring`,
//! `aws-lc-rs`, `ed25519-dalek`, `sha2`, `rcgen`, and the mesh handshake's
//! former `ml-kem` and `aes-gcm` are absent from the workspace's normal
//! dependency graph with default features (README, "Cryptography"). This asks Cargo itself, so a dependency that brings one
//! back fails here even if no SPINE code names it.
//!
//! The opt-in `quic` features (quinn) and the gateway's `fips` feature
//! (aws-lc-rs) are outside the default build and outside this check.

use std::path::PathBuf;
use std::process::Command;

const ABSENT: &[&str] = &[
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "ed25519-dalek",
    "sha2",
    "rcgen",
    "ml-kem",
    "aes-gcm",
];

fn workspace_root() -> PathBuf {
    // src/spine-iron -> the workspace root.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

/// `Some(tree)` if `krate` is in the default normal graph, `None` if not.
/// Anything else Cargo says is a test failure, never a pass.
fn inverted_tree(krate: &str) -> Option<String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let out = Command::new(cargo)
        .current_dir(workspace_root())
        .args(["tree", "--workspace", "-e", "normal", "-i", krate])
        .output()
        .expect("cargo runs");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    if out.status.success() {
        // A crate in Cargo.lock but not in this graph prints nothing.
        return (!stdout.trim().is_empty()).then_some(stdout);
    }
    if stderr.contains("did not match any packages") {
        return None;
    }
    panic!("cargo tree -i {krate} failed: {stderr}");
}

#[test]
fn no_other_cryptography_in_the_default_build() {
    let present: Vec<String> = ABSENT
        .iter()
        .filter_map(|k| inverted_tree(k).map(|tree| format!("{k}:\n{tree}")))
        .collect();
    assert!(present.is_empty(), "found:\n{}", present.join("\n"));
}

#[test]
fn the_check_sees_a_crate_that_is_present() {
    // Guard against a check that cannot see anything: IronCrypto itself is
    // in the graph.
    assert!(inverted_tree("ic-rustls").is_some());
}
