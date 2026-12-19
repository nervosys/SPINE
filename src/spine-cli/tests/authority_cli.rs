//! `spine authority`: the operator's tools, run as the binary an operator runs.

use std::process::{Command, Output};

fn spine(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_spine"))
        .args(args)
        .output()
        .unwrap()
}

fn ok(args: &[&str]) -> String {
    let out = spine(args);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn fails(args: &[&str]) -> String {
    let out = spine(args);
    assert!(!out.status.success(), "{args:?} succeeded");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn issue_delegate_inspect_and_revoke_work_on_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();

    let node_pub = ok(&[
        "authority",
        "keygen",
        "--out",
        &path("node.key"),
        "--public-out",
        &path("node.pub"),
    ])
    .trim()
    .to_string();
    assert_eq!(node_pub.len(), 64);
    assert_eq!(
        ok(&["authority", "pubkey", "--signing-key", &path("node.key")]).trim(),
        node_pub
    );
    // A key file is never overwritten.
    fails(&["authority", "keygen", "--out", &path("node.key")]);
    for name in ["agent", "sub"] {
        ok(&[
            "authority",
            "keygen",
            "--out",
            &path(&format!("{name}.key")),
            "--public-out",
            &path(&format!("{name}.pub")),
        ]);
    }

    // The root grant, from the node key, with the default expiry (24 hours).
    let issued = ok(&[
        "authority",
        "issue-root",
        "--node-key-file",
        &path("node.key"),
        "--to",
        &path("agent.pub"),
        "--areas",
        "knowledge,status",
        "--actions",
        "read,invoke",
        "--effect",
        "reversible",
        "--calls",
        "5",
        "--delegable",
        "1",
        "--out",
        &path("root.chain"),
    ]);
    assert!(issued.contains("valid, 86"), "a 24 hour grant: {issued}");
    assert!(issued.contains("calls 5"), "{issued}");
    // Nothing is overwritten.
    fails(&[
        "authority",
        "issue-root",
        "--node-key-file",
        &path("node.key"),
        "--to",
        &path("agent.pub"),
        "--areas",
        "all",
        "--out",
        &path("root.chain"),
    ]);
    // There is no grant without an expiry, and none for longer than a year.
    for ttl in ["0", "99999999999"] {
        fails(&[
            "authority",
            "issue-root",
            "--node-key-file",
            &path("node.key"),
            "--to",
            &path("agent.pub"),
            "--areas",
            "all",
            "--ttl-secs",
            ttl,
            "--out",
            &path("never.chain"),
        ]);
    }

    let inspected = ok(&["authority", "inspect", &path("root.chain")]);
    assert!(inspected.contains("chain of 1 grant(s)"), "{inspected}");
    assert!(inspected.contains("signature valid"), "{inspected}");
    assert!(inspected.contains(&node_pub), "{inspected}");

    // A delegation by the holder, no broader than what it holds.
    ok(&[
        "authority",
        "delegate",
        "--chain-file",
        &path("root.chain"),
        "--signing-key",
        &path("agent.key"),
        "--to",
        &path("sub.pub"),
        "--areas",
        "knowledge",
        "--actions",
        "read",
        "--effect",
        "read",
        "--ttl-secs",
        "3600",
        "--out",
        &path("sub.chain"),
    ]);
    let inspected = ok(&["authority", "inspect", &path("sub.chain")]);
    assert!(inspected.contains("chain of 2 grant(s)"), "{inspected}");
    assert!(inspected.contains("no broader"), "{inspected}");
    // Broadening is refused, and so is signing as someone who is not the holder.
    fails(&[
        "authority",
        "delegate",
        "--chain-file",
        &path("root.chain"),
        "--signing-key",
        &path("agent.key"),
        "--to",
        &path("sub.pub"),
        "--areas",
        "all",
        "--out",
        &path("broad.chain"),
    ]);
    fails(&[
        "authority",
        "delegate",
        "--chain-file",
        &path("root.chain"),
        "--signing-key",
        &path("sub.key"),
        "--to",
        &path("sub.pub"),
        "--areas",
        "knowledge",
        "--out",
        &path("stolen.chain"),
    ]);

    // A revocation made by the issuer is written; one by a key that issued
    // nothing in the chain would be ignored by a node, so it is not written.
    let said = ok(&[
        "authority",
        "revoke",
        "--signing-key",
        &path("node.key"),
        "--chain-file",
        &path("sub.chain"),
        "--grant-index",
        "1",
        "--out",
        &path("root.rev"),
    ]);
    assert!(said.contains("revokes grant 1"), "{said}");
    let loaded =
        spine_core::authority_files::load_revocations(std::path::Path::new(&path("root.rev")))
            .unwrap();
    assert_eq!(loaded.len(), 1);
    let refused = fails(&[
        "authority",
        "revoke",
        "--signing-key",
        &path("sub.key"),
        "--chain-file",
        &path("sub.chain"),
        "--grant-index",
        "1",
        "--out",
        &path("bad.rev"),
    ]);
    assert!(refused.contains("would ignore"), "{refused}");
    assert!(!std::path::Path::new(&path("bad.rev")).exists());
}

#[test]
fn half_a_set_of_credentials_stops_the_command() {
    let dir = tempfile::tempdir().unwrap();
    let chain = dir.path().join("none.chain");
    let stderr = fails(&["--auth-chain", chain.to_str().unwrap(), "query", "ping"]);
    assert!(stderr.contains("go together"), "{stderr}");
}

#[test]
fn reset_floor_wants_the_flag_a_ledger_store_and_a_mark_that_is_ahead() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("ledger.sqlite");
    let config = dir.path().join("spine.toml");
    // An empty file is an empty SQLite database: a ledger with no mark.
    std::fs::write(&store, b"").unwrap();
    std::fs::write(
        &config,
        format!("[namespace]\nrecords_path = '{}'\n", store.display()),
    )
    .unwrap();
    let config = config.to_str().unwrap();

    // Without the flag nothing is opened.
    let stderr = fails(&["authority", "reset-floor", "--config", config]);
    assert!(stderr.contains("--yes-the-node-is-stopped"), "{stderr}");

    // With it, a mark that is not ahead of now is left alone.
    let stderr = fails(&[
        "authority",
        "reset-floor",
        "--config",
        config,
        "--yes-the-node-is-stopped",
    ]);
    assert!(stderr.contains("nothing to reset"), "{stderr}");

    // A store that does not exist is not made.
    let missing = dir.path().join("missing.toml");
    std::fs::write(
        &missing,
        format!(
            "[namespace]\nrecords_path = '{}'\n",
            dir.path().join("absent.sqlite").display()
        ),
    )
    .unwrap();
    let stderr = fails(&[
        "authority",
        "reset-floor",
        "--config",
        missing.to_str().unwrap(),
        "--yes-the-node-is-stopped",
    ]);
    assert!(stderr.contains("no ledger store"), "{stderr}");
    assert!(!dir.path().join("absent.sqlite").exists());
}
