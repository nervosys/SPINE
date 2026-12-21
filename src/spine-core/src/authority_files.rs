//! The files an operator of a `required` node handles: key files, grant chains
//! and revocation records, and the pure steps that make them
//! (`docs/spec/03-authority.md`, "Bootstrapping" and "Revocation source").
//!
//! The daemon reads revocations from here ([`load_revocations`]); the
//! `spine authority` subcommands issue, delegate, inspect and revoke through
//! the same functions, so what is written is what is read.
//!
//! # Formats
//!
//! Every file is text.
//!
//! * A **key file** holds one Ed25519 seed as 64 hexadecimal characters, as the
//!   node's key file (`[namespace] key_path`) does. Whoever can read the file
//!   holds the key.
//! * A **chain file** holds one grant per line, each the hexadecimal text of
//!   `Grant::encode`, root first. Blank lines and lines starting with `#` are
//!   ignored. At most eight grants.
//! * A **revocation file** holds one revocation per line, hexadecimal text of
//!   `Revocation::encode`. The same comment rule. The daemon reads a path that
//!   is either one such file or a directory of files whose names end in
//!   `.rev`.
//!
//! None of these files is secret except a key file: a chain is a bearer
//! credential only together with the key of its last audience.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, ensure, Context, Result};
use ed25519_dalek::SigningKey;
use spine_authority::{
    body_is_attenuation_of, Action, Effect, FeedCheck, FeedHead, Grant, GrantId, GrantSpec,
    Invocation, Limits, PublicKey, Receipt, ResourcePattern, Revocation, RevocationFeed,
    MAX_CHAIN_DEPTH, MAX_FEED_REVOCATIONS,
};

use crate::authority::{command_requirements, node_tree, NodeArea};

/// Longest key file the tools read, in bytes.
pub const MAX_KEY_FILE_BYTES: usize = 256;

/// Longest chain file the tools read, in bytes: eight grants of at most 4096
/// bytes in hexadecimal, with room for comments.
pub const MAX_CHAIN_FILE_BYTES: usize = 2 * MAX_CHAIN_DEPTH * 4096 + 8192;

/// Longest revocation file the daemon reads, in bytes: a handful of
/// revocations of at most 512 bytes in hexadecimal.
pub const MAX_REVOCATION_FILE_BYTES: usize = 8192;

/// Most `.rev` files the daemon reads from a revocation directory.
pub const MAX_REVOCATION_FILES: usize = MAX_FEED_REVOCATIONS;

/// Longest CBOR revocation feed bundle accepted over Layer 2 (8 MiB, matching
/// the Layer 4 resource bound).
pub const MAX_FEED_BUNDLE_BYTES: usize = 8 * 1024 * 1024;

/// Content-Type for a Layer 2 revocation feed resource.
pub const REVOCATION_FEED_CONTENT_TYPE: &str = "application/cbor";

/// Serde helper for CBOR byte strings (`Vec<u8>`) without extra crate dependencies.
mod cbor_bytes {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct BytesVisitor;
        impl<'de> serde::de::Visitor<'de> for BytesVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a CBOR byte string")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }
            fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }
        }
        deserializer.deserialize_byte_buf(BytesVisitor)
    }
}

/// Serde wrapper for a CBOR byte string element inside a `Vec`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct CborBytes(#[serde(with = "cbor_bytes")] pub Vec<u8>);

/// Canonical CBOR bundle published as a Layer 2 resource carrying a signed
/// [`FeedHead`] and its exact set of signed [`Revocation`] records.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationFeedBundle {
    /// Format version (`1`).
    pub v: u64,
    /// Canonical CBOR bytes of [`FeedHead`].
    #[serde(with = "cbor_bytes")]
    pub head: Vec<u8>,
    /// Canonical CBOR bytes of each [`Revocation`] in the feed.
    pub revocations: Vec<CborBytes>,
}

/// Encodes `head` and `revocations` into a canonical CBOR [`RevocationFeedBundle`].
pub fn encode_revocation_feed_bundle(
    head: &FeedHead,
    revocations: &[Revocation],
) -> Result<Vec<u8>> {
    ensure!(
        revocations.len() <= MAX_FEED_REVOCATIONS,
        "a revocation feed holds at most {MAX_FEED_REVOCATIONS} records"
    );
    let head_bytes = head
        .encode()
        .map_err(|e| anyhow!("encoding feed head: {e}"))?;
    let mut encoded_revs = Vec::with_capacity(revocations.len());
    for rev in revocations {
        let bytes = rev
            .encode()
            .map_err(|e| anyhow!("encoding revocation: {e}"))?;
        encoded_revs.push(CborBytes(bytes));
    }
    let bundle = RevocationFeedBundle {
        v: 1,
        head: head_bytes,
        revocations: encoded_revs,
    };
    let out =
        spine_protocol::cbor::to_vec(&bundle).map_err(|e| anyhow!("encoding feed bundle: {e}"))?;
    ensure!(
        out.len() <= MAX_FEED_BUNDLE_BYTES,
        "revocation feed bundle exceeds {MAX_FEED_BUNDLE_BYTES} bytes"
    );
    Ok(out)
}

/// Decodes a canonical CBOR [`RevocationFeedBundle`] into its [`FeedHead`] and
/// [`Revocation`] list. Signatures and feed digest are verified separately by
/// [`verify_revocation_feed_bundle`] or [`crate::authority::AuthorityGate::load_revocation_feed`].
pub fn decode_revocation_feed_bundle(bytes: &[u8]) -> Result<(FeedHead, Vec<Revocation>)> {
    ensure!(
        bytes.len() <= MAX_FEED_BUNDLE_BYTES,
        "revocation feed bundle exceeds {MAX_FEED_BUNDLE_BYTES} bytes"
    );
    let bundle: RevocationFeedBundle = spine_protocol::cbor::from_slice(bytes)
        .map_err(|e| anyhow!("decoding feed bundle: {e}"))?;
    ensure!(
        bundle.v == 1,
        "unknown revocation feed bundle version {}",
        bundle.v
    );
    ensure!(
        bundle.revocations.len() <= MAX_FEED_REVOCATIONS,
        "revocation feed bundle holds more than {MAX_FEED_REVOCATIONS} records"
    );
    let canonical =
        spine_protocol::cbor::to_vec(&bundle).map_err(|e| anyhow!("canonicalising bundle: {e}"))?;
    ensure!(
        canonical.as_slice() == bytes,
        "revocation feed bundle is not canonical CBOR"
    );
    let head = FeedHead::decode(&bundle.head).map_err(|e| anyhow!("feed head: {e}"))?;
    let mut revocations = Vec::with_capacity(bundle.revocations.len());
    for item in &bundle.revocations {
        let rev = Revocation::decode(&item.0).map_err(|e| anyhow!("revocation: {e}"))?;
        revocations.push(rev);
    }
    Ok((head, revocations))
}

/// Decodes and fully verifies a [`RevocationFeedBundle`] against `check`.
pub fn verify_revocation_feed_bundle(
    bytes: &[u8],
    check: &FeedCheck,
) -> Result<(FeedHead, Vec<Revocation>, RevocationFeed)> {
    let (head, revocations) = decode_revocation_feed_bundle(bytes)?;
    let feed = RevocationFeed::load(revocations.clone(), &head, check)
        .map_err(|e| anyhow!("verifying revocation feed: {e}"))?;
    Ok((head, revocations, feed))
}

/// Issues a signed [`FeedHead`] over `revocations` and encodes both into a
/// canonical CBOR [`RevocationFeedBundle`] suitable for Layer 2 publication.
pub fn issue_revocation_feed_bundle(
    publisher: &SigningKey,
    sequence: u64,
    as_of: u64,
    revocations: &[Revocation],
) -> Result<(FeedHead, Vec<u8>)> {
    let head = FeedHead::issue(publisher, sequence, as_of, revocations)
        .map_err(|e| anyhow!("signing feed head: {e}"))?;
    let bytes = encode_revocation_feed_bundle(&head, revocations)?;
    Ok((head, bytes))
}

/// Verifies a [`RevocationFeedBundle`] against `expected_publisher`, optional
/// `last_seen_sequence`, and `now`, returning a human-readable summary.
pub fn verify_revocation_feed_summary(
    bytes: &[u8],
    expected_publisher: PublicKey,
    last_seen_sequence: Option<u64>,
    now: u64,
) -> Result<String> {
    let check = FeedCheck {
        publisher: expected_publisher,
        last_seen_sequence,
        now,
    };
    let (head, revocations, _feed) = verify_revocation_feed_bundle(bytes, &check)?;
    Ok(format!(
        "publisher: {}\nsequence: {}\nas_of: {}\nrevocations: {}\ndigest: {}\n",
        to_hex(&head.body.publisher),
        head.body.sequence,
        head.body.as_of,
        revocations.len(),
        to_hex(&head.body.digest),
    ))
}

/// Issues a single-user self-root grant (all node areas, all actions,
/// `irreversible` ceiling, delegable to full depth) and returns its canonical
/// CBOR encoding.
pub fn issue_self_root_bytes(
    node_key: &SigningKey,
    audience: PublicKey,
    now: u64,
    ttl_secs: u64,
    nonce: [u8; 16],
) -> Result<Vec<u8>> {
    ensure!(
        (1..=MAX_TTL_SECS).contains(&ttl_secs),
        "the lifetime must be 1 to {MAX_TTL_SECS} seconds; there is no grant without an expiry"
    );
    let grant =
        crate::authority::AuthorityGate::issue_self_root(node_key, audience, now, ttl_secs, nonce)
            .map_err(|e| anyhow!("issuing single-user self-root grant: {e}"))?;
    grant
        .encode()
        .map_err(|e| anyhow!("encoding self-root grant: {e}"))
}

/// Formats a verified [`Receipt`] for CLI inspection (`spine authority verify-receipt`).
pub fn describe_receipt(receipt: &Receipt) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "version: {}", receipt.body.version);
    let _ = writeln!(out, "recipient: {}", to_hex(&receipt.body.recipient));
    let _ = writeln!(out, "invocation: {}", to_hex(&receipt.body.invocation));
    let _ = writeln!(out, "leaf: {}", to_hex(&receipt.body.leaf));
    let _ = writeln!(out, "allowed: {}", receipt.body.allowed);
    if let Some(effect) = receipt.body.effect {
        let _ = writeln!(out, "effect: {effect:?}");
    }
    if let Some(step) = receipt.body.step {
        let _ = writeln!(out, "step: {step}");
    }
    let _ = writeln!(
        out,
        "charged: calls={}, cost={}, bytes={}",
        receipt.body.calls, receipt.body.cost, receipt.body.bytes
    );
    let _ = writeln!(out, "result: {}", to_hex(&receipt.body.result));
    let _ = writeln!(out, "transcript: {}", to_hex(&receipt.body.transcript));
    let _ = writeln!(out, "time: {}", receipt.body.time);
    out
}

/// Decodes and cryptographically verifies a canonical CBOR [`Receipt`] against
/// `expected_recipient` and optional invocation/result bindings.
pub fn verify_receipt_bytes(
    bytes: &[u8],
    expected_recipient: &PublicKey,
    invocation_bytes: Option<&[u8]>,
    expected_result_hash: Option<[u8; 32]>,
) -> Result<Receipt> {
    let receipt = Receipt::decode(bytes).map_err(|e| anyhow!("decoding receipt: {e}"))?;
    receipt
        .verify(expected_recipient)
        .map_err(|e| anyhow!("verifying receipt: {e}"))?;
    if let Some(inv_bytes) = invocation_bytes {
        let inv = Invocation::decode(inv_bytes).map_err(|e| anyhow!("decoding invocation: {e}"))?;
        let inv_id = inv
            .id()
            .map_err(|e| anyhow!("computing invocation id: {e}"))?;
        ensure!(
            receipt.body.invocation == inv_id,
            "receipt invocation id does not match the provided invocation"
        );
        ensure!(
            receipt.body.leaf == inv.body.leaf,
            "receipt leaf grant does not match the provided invocation"
        );
    }
    if let Some(expected_result) = expected_result_hash {
        ensure!(
            receipt.body.result == expected_result,
            "receipt result hash does not match the expected digest"
        );
    }
    Ok(receipt)
}

/// Lifetime of a grant when the issuer states none: 24 hours.
pub const DEFAULT_TTL_SECS: u64 = 86_400;

/// Longest lifetime a grant may be issued with by these tools: one year. The
/// library allows any expiry; this is the operator tools' own bound, so that a
/// grant that never expires is not a typing mistake away.
pub const MAX_TTL_SECS: u64 = 31_536_000;

/// The Unix time now, in seconds.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Lowercase hexadecimal text of `bytes`.
pub fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// The bytes of hexadecimal text, either case; `None` for an odd length or a
/// character that is not a hex digit.
pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    fn nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((nibble(pair[0])? << 4) | nibble(pair[1])?);
    }
    Some(out)
}

/// A 32-byte key from exactly 64 hexadecimal characters.
pub fn key_from_hex(text: &str) -> Option<[u8; 32]> {
    from_hex(text)?.try_into().ok()
}

/// Reads at most `max` bytes of `path` as text; a longer file is refused.
fn read_text(path: &Path, max: usize) -> Result<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut text = String::new();
    file.take(max as u64 + 1)
        .read_to_string(&mut text)
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        text.len() <= max,
        "{} is longer than {max} bytes",
        path.display()
    );
    Ok(text)
}

/// The signing key in the key file at `path`.
pub fn read_signing_key(path: &Path) -> Result<SigningKey> {
    let text = read_text(path, MAX_KEY_FILE_BYTES)?;
    let seed = key_from_hex(text.trim()).ok_or_else(|| {
        anyhow!(
            "{} is not a key file: expected 64 hex characters",
            path.display()
        )
    })?;
    Ok(SigningKey::from_bytes(&seed))
}

/// A key as given on a command line: 64 hex characters, or the path of a key
/// file. A value that is both (a file named like a key) is read as hex.
pub fn read_key_argument(value: &str) -> Result<SigningKey> {
    match key_from_hex(value.trim()) {
        Some(seed) => Ok(SigningKey::from_bytes(&seed)),
        None => read_signing_key(Path::new(value)),
    }
}

/// A public key given as 64 hex characters, in canonical form
/// ([`spine_name::pubkey::is_canonical`]).
pub fn parse_public_key(text: &str) -> Result<PublicKey> {
    let key =
        key_from_hex(text.trim()).ok_or_else(|| anyhow!("a public key is 64 hex characters"))?;
    canonical(key)
}

/// `key` if it is in canonical form, else an error.
fn canonical(key: PublicKey) -> Result<PublicKey> {
    if spine_name::pubkey::is_canonical(&key) {
        Ok(key)
    } else {
        Err(anyhow!(
            "a public key is not in canonical form (y is not below 2^255 - 19)"
        ))
    }
}

/// Writes `text` to a file that must not exist yet; a secret file is created
/// readable by its owner only on Unix. (On other systems the file's access
/// control is whatever the directory gives it: say so to the operator.)
pub fn create_file(path: &Path, text: &str, secret: bool) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if secret { 0o600 } else { 0o644 });
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut file = options
        .open(path)
        .with_context(|| format!("creating {} (it must not exist)", path.display()))?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

/// The lines of hexadecimal text in `text`, decoded: blank lines and lines
/// starting with `#` are skipped.
fn hex_lines(text: &str) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        out.push(from_hex(line).ok_or_else(|| anyhow!("line {} is not hexadecimal", number + 1))?);
    }
    Ok(out)
}

/// The text of a chain file for `chain` (encoded grants, root first).
pub fn chain_text(chain: &[Vec<u8>]) -> String {
    let mut text =
        String::from("# SPINE grant chain, root first, one hex-encoded grant per line\n");
    for grant in chain {
        text.push_str(&to_hex(grant));
        text.push('\n');
    }
    text
}

/// The encoded grants of the chain file text `text`, root first. Each must
/// decode as a grant; the chain holds one to eight of them.
pub fn parse_chain(text: &str) -> Result<Vec<Vec<u8>>> {
    let chain = hex_lines(text)?;
    ensure!(!chain.is_empty(), "the chain file holds no grant");
    ensure!(
        chain.len() <= MAX_CHAIN_DEPTH,
        "a chain holds at most {MAX_CHAIN_DEPTH} grants"
    );
    for (index, bytes) in chain.iter().enumerate() {
        Grant::decode(bytes).map_err(|e| anyhow!("grant {} does not decode: {e}", index + 1))?;
    }
    Ok(chain)
}

/// The chain in the file at `path`.
pub fn read_chain(path: &Path) -> Result<Vec<Vec<u8>>> {
    parse_chain(&read_text(path, MAX_CHAIN_FILE_BYTES)?)
        .with_context(|| format!("reading the chain file {}", path.display()))
}

/// The text of a revocation file for `revocation`.
pub fn revocation_text(revocation: &Revocation) -> Result<String> {
    let bytes = revocation
        .encode()
        .map_err(|e| anyhow!("encoding the revocation: {e}"))?;
    Ok(format!(
        "# SPINE revocation of one grant, signed by its issuer or an issuer above it\n{}\n",
        to_hex(&bytes)
    ))
}

/// The revocations in `text`: each line decodes canonically, has a known
/// version and a valid signature. Text of a line is never echoed.
pub fn parse_revocations(text: &str) -> Result<Vec<Revocation>> {
    let mut out = Vec::new();
    for bytes in hex_lines(text)? {
        let record = Revocation::decode(&bytes).map_err(|e| anyhow!("a revocation: {e}"))?;
        record.verify().map_err(|e| anyhow!("a revocation: {e}"))?;
        out.push(record);
    }
    Ok(out)
}

/// Reads every revocation at `path`: one revocation file, or a directory whose
/// `.rev` files are each one. Anything else in a directory is ignored.
///
/// All or nothing, so that a revocation that cannot be read is never silently
/// dropped: a missing path, an unreadable file, a file over
/// [`MAX_REVOCATION_FILE_BYTES`], more than [`MAX_REVOCATION_FILES`] files or
/// [`MAX_FEED_REVOCATIONS`] records, a line that is not a valid signed
/// revocation, all refuse the whole load. The same record in two files counts
/// once.
pub fn load_revocations(path: &Path) -> Result<Vec<Revocation>> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("reading the revocations at {}", path.display()))?;
    let mut files: Vec<PathBuf> = Vec::new();
    if meta.is_dir() {
        let entries = std::fs::read_dir(path)
            .with_context(|| format!("listing the revocations at {}", path.display()))?;
        for entry in entries {
            let entry = entry.with_context(|| format!("listing {}", path.display()))?;
            let candidate = entry.path();
            if candidate.extension().is_none_or(|ext| ext != "rev") {
                continue;
            }
            let kind = std::fs::metadata(&candidate)
                .with_context(|| format!("reading {}", candidate.display()))?;
            ensure!(
                kind.is_file(),
                "{} is not a regular file",
                candidate.display()
            );
            files.push(candidate);
            ensure!(
                files.len() <= MAX_REVOCATION_FILES,
                "more than {MAX_REVOCATION_FILES} revocation files"
            );
        }
        files.sort();
    } else {
        files.push(path.to_path_buf());
    }
    let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut out: Vec<Revocation> = Vec::new();
    for file in &files {
        let text = read_text(file, MAX_REVOCATION_FILE_BYTES)?;
        for record in parse_revocations(&text).with_context(|| format!("in {}", file.display()))? {
            let id = record
                .id()
                .map_err(|e| anyhow!("a revocation has no id: {e}"))?;
            if seen.insert(id) {
                out.push(record);
            }
            ensure!(
                out.len() <= MAX_FEED_REVOCATIONS,
                "more than {MAX_FEED_REVOCATIONS} revocations"
            );
        }
    }
    Ok(out)
}

/// What an operator chooses when issuing or delegating a grant.
#[derive(Debug, Clone)]
pub struct GrantRequest {
    /// The key the grant is for.
    pub audience: PublicKey,
    /// An audit label: `principal`, `operator`, `agent` or `service`.
    pub role: String,
    /// The areas of the node's resource tree (`session`, `outbound`,
    /// `binaries`, `knowledge`, `names`, `resources`, `status`, `mesh`,
    /// `tools`), or `all` alone for the whole tree.
    pub areas: Vec<String>,
    /// The actions allowed.
    pub actions: Vec<Action>,
    /// The ceiling on the effect class.
    pub effect: Effect,
    /// How many further links may follow.
    pub delegable: u32,
    /// Ceilings on use.
    pub limits: Limits,
    /// The start of the validity window, Unix seconds.
    pub now: u64,
    /// How long the grant is valid, 1 to [`MAX_TTL_SECS`] seconds.
    pub ttl_secs: u64,
    /// Makes the grant distinct from another with the same fields.
    pub nonce: [u8; 16],
}

/// The actions in `text`, comma separated: `read`, `invoke`, `publish`,
/// `admin`.
pub fn parse_actions(text: &str) -> Result<Vec<Action>> {
    let mut out: Vec<Action> = Vec::new();
    for word in text.split(',').map(str::trim).filter(|w| !w.is_empty()) {
        let action = Action::parse(word)
            .ok_or_else(|| anyhow!("unknown action {word:?}: read, invoke, publish or admin"))?;
        if !out.contains(&action) {
            out.push(action);
        }
    }
    ensure!(!out.is_empty(), "name at least one action");
    Ok(out)
}

/// The effect class named by `text`: `read`, `reversible` or `irreversible`.
pub fn parse_effect(text: &str) -> Result<Effect> {
    Effect::parse(text.trim())
        .ok_or_else(|| anyhow!("unknown effect {text:?}: read, reversible or irreversible"))
}

/// Ceilings on use: `None` sets no ceiling of that kind.
pub fn limits(
    calls: Option<u64>,
    cost: Option<u64>,
    bytes: Option<u64>,
    rate: Option<u64>,
) -> Limits {
    Limits {
        calls,
        cost,
        bytes,
        rate,
    }
}

/// A public key given as 64 hex characters, or the path of a file whose first
/// line that is not blank or a comment is 64 hex characters (the file
/// `spine authority keygen --public-out` writes). A node's or a client's
/// secret key file also reads as 64 hex characters and is NOT the right file
/// here: give the public key.
pub fn read_public_key_argument(value: &str) -> Result<PublicKey> {
    if let Some(key) = key_from_hex(value.trim()) {
        return canonical(key);
    }
    let text = read_text(Path::new(value), MAX_KEY_FILE_BYTES)?;
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .ok_or_else(|| anyhow!("{value} holds no key"))?;
    parse_public_key(line)
}

fn patterns_for(node: PublicKey, areas: &[String]) -> Result<Vec<ResourcePattern>> {
    ensure!(!areas.is_empty(), "name at least one area, or all");
    if areas.iter().any(|area| area == "all") {
        ensure!(areas.len() == 1, "`all` stands alone");
        return Ok(vec![node_tree(node)]);
    }
    let mut out: Vec<ResourcePattern> = Vec::new();
    for name in areas {
        let area = NodeArea::ALL
            .iter()
            .find(|area| area.as_str() == name.as_str())
            .ok_or_else(|| {
                let known: Vec<&str> = NodeArea::ALL.iter().map(|a| a.as_str()).collect();
                anyhow!("unknown area {name:?}: one of {}, or all", known.join(", "))
            })?;
        let pattern = ResourcePattern {
            owner: node,
            path: area.path(),
            prefix: false,
        };
        if !out.contains(&pattern) {
            out.push(pattern);
        }
    }
    Ok(out)
}

fn spec_for(node: PublicKey, request: &GrantRequest) -> Result<GrantSpec> {
    ensure!(
        (1..=MAX_TTL_SECS).contains(&request.ttl_secs),
        "the lifetime must be 1 to {MAX_TTL_SECS} seconds; there is no grant without an expiry"
    );
    let exp = request
        .now
        .checked_add(request.ttl_secs)
        .ok_or_else(|| anyhow!("the expiry overflows"))?;
    Ok(GrantSpec {
        aud: request.audience,
        role: request.role.clone(),
        res: patterns_for(node, &request.areas)?,
        act: request.actions.clone(),
        effect: request.effect,
        delegable: request.delegable,
        nbf: request.now,
        exp,
        limits: request.limits,
        caveats: Vec::new(),
        nonce: request.nonce,
    })
}

/// A root grant, signed by the node's key (`node_key`), for the audience and
/// scope in `request`. Whoever holds the node key file can issue any root.
pub fn issue_root(node_key: &SigningKey, request: &GrantRequest) -> Result<Grant> {
    let node: PublicKey = node_key.verifying_key().to_bytes();
    let spec = spec_for(node, request)?;
    Grant::issue_root(node_key, spec).map_err(|e| anyhow!("issuing the root grant: {e}"))
}

/// Extends `chain` (encoded grants, root first) with a grant from the holder
/// of its last grant to `request.audience`, and returns the longer chain. The
/// new grant must be no broader than the last: the library refuses to sign a
/// broadening and so does this.
pub fn delegate(
    holder: &SigningKey,
    chain: &[Vec<u8>],
    request: &GrantRequest,
) -> Result<Vec<Vec<u8>>> {
    ensure!(
        chain.len() < MAX_CHAIN_DEPTH,
        "the chain already holds the most grants a chain may"
    );
    let root = Grant::decode(chain.first().ok_or_else(|| anyhow!("the chain is empty"))?)
        .map_err(|e| anyhow!("the root grant: {e}"))?;
    let leaf = Grant::decode(chain.last().ok_or_else(|| anyhow!("the chain is empty"))?)
        .map_err(|e| anyhow!("the last grant: {e}"))?;
    ensure!(
        leaf.body.aud == holder.verifying_key().to_bytes(),
        "the signing key is not the audience of the chain's last grant"
    );
    // A root names only resources its issuer owns, and the issuer is the node.
    let mut spec = spec_for(root.body.iss, request)?;
    // A limit the request does not state is inherited from the grant being
    // extended: a delegation cannot drop a limit, so leaving one out means
    // "the same", never "none".
    let held = leaf.body.limits;
    spec.limits = Limits {
        calls: spec.limits.calls.or(held.calls),
        cost: spec.limits.cost.or(held.cost),
        bytes: spec.limits.bytes.or(held.bytes),
        rate: spec.limits.rate.or(held.rate),
    };
    let grant = Grant::delegate(holder, &leaf, spec).map_err(|e| anyhow!("delegating: {e}"))?;
    let mut out = chain.to_vec();
    out.push(
        grant
            .encode()
            .map_err(|e| anyhow!("encoding the grant: {e}"))?,
    );
    Ok(out)
}

/// The id of each grant of `chain`, in order.
pub fn grant_ids(chain: &[Vec<u8>]) -> Result<Vec<GrantId>> {
    chain
        .iter()
        .map(|bytes| {
            Grant::decode(bytes)
                .map_err(|e| anyhow!("a grant: {e}"))?
                .id()
                .map_err(|e| anyhow!("a grant has no id: {e}"))
        })
        .collect()
}

/// A revocation of `grant`, signed by `signer`, which must be the issuer of the
/// grant or of a grant above it (a verifier ignores it otherwise).
pub fn issue_revocation(
    signer: &SigningKey,
    grant: GrantId,
    now: u64,
    nonce: [u8; 16],
) -> Result<Revocation> {
    Revocation::issue(signer, grant, now, nonce).map_err(|e| anyhow!("signing the revocation: {e}"))
}

/// Whether `revocation` would be honoured for a chain containing the revoked
/// grant: its signer is the issuer of that grant or of one above it. A node
/// ignores a revocation that is not, so the tool says so before it writes one.
pub fn revocation_applies(revocation: &Revocation, chain: &[Vec<u8>]) -> Result<bool> {
    let grants = chain
        .iter()
        .map(|bytes| Grant::decode(bytes).map_err(|e| anyhow!("a grant: {e}")))
        .collect::<Result<Vec<_>>>()?;
    Ok(revocation.is_authorized_by(&spine_authority::Chain::new(grants)))
}

fn short(key: &[u8; 32]) -> String {
    to_hex(&key[..8])
}

fn pattern_text(pattern: &ResourcePattern) -> String {
    let path = if pattern.path.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", pattern.path.join("/"))
    };
    format!(
        "{}{} (owner {}...)",
        path,
        if pattern.prefix { "/*" } else { "" },
        short(&pattern.owner)
    )
}

fn window_text(nbf: u64, exp: u64, now: u64) -> String {
    let state = if now < nbf {
        format!("not valid yet, starts in {} s", nbf - now)
    } else if now >= exp {
        format!("EXPIRED {} s ago", now - exp)
    } else {
        format!("valid, {} s left", exp - now)
    };
    format!("from {nbf} to {exp} (Unix seconds): {state}")
}

/// The validity window the chain has as a whole, `(not_before, expires)` in
/// Unix seconds: the latest `nbf` and the earliest `exp` over its grants, which
/// is the window a node's step 7 enforces (every grant must be inside its own
/// window, so the tightest bound on each side wins). It does not verify
/// signatures or links; see [`describe_chain`] for the per-grant windows.
pub fn chain_window(chain: &[Vec<u8>]) -> Result<(u64, u64)> {
    ensure!(!chain.is_empty(), "the chain is empty");
    let mut not_before = 0u64;
    let mut expires = u64::MAX;
    for (index, bytes) in chain.iter().enumerate() {
        let grant = Grant::decode(bytes)
            .map_err(|e| anyhow!("grant {} does not decode: {e}", index + 1))?;
        not_before = not_before.max(grant.body.nbf);
        expires = expires.min(grant.body.exp);
    }
    Ok((not_before, expires))
}

/// A description of what `chain` allows, for `spine authority inspect`.
///
/// It reads the chain as an operator would: each grant's fields and links, and
/// which of the 21 commands the last grant covers on the node that issued the
/// root. It does not know the node's clock, its revocations or its ledger, and
/// it does not verify the chain against a node: a chain that reads well here
/// can still be refused by the node. `now` is the time the validity windows
/// are compared with.
pub fn describe_chain(chain: &[Vec<u8>], now: u64) -> Result<String> {
    ensure!(!chain.is_empty(), "the chain is empty");
    let grants: Vec<Grant> = chain
        .iter()
        .enumerate()
        .map(|(index, bytes)| {
            Grant::decode(bytes).map_err(|e| anyhow!("grant {} does not decode: {e}", index + 1))
        })
        .collect::<Result<_>>()?;
    let mut out = String::new();
    let _ = writeln!(out, "chain of {} grant(s), root first", grants.len());
    let mut previous: Option<&Grant> = None;
    for (index, grant) in grants.iter().enumerate() {
        let body = &grant.body;
        let id = grant
            .id()
            .map_err(|e| anyhow!("grant {} has no id: {e}", index + 1))?;
        let _ = writeln!(out, "grant {}", index + 1);
        let _ = writeln!(out, "  id        {}", to_hex(&id));
        let _ = writeln!(out, "  issuer    {}", to_hex(&body.iss));
        let _ = writeln!(out, "  audience  {} ({})", to_hex(&body.aud), body.role);
        for pattern in &body.res {
            let _ = writeln!(out, "  resource  {}", pattern_text(pattern));
        }
        let actions: Vec<&str> = body.act.iter().map(|a| a.as_str()).collect();
        let _ = writeln!(out, "  actions   {}", actions.join(", "));
        let _ = writeln!(out, "  effect    up to {}", body.effect.as_str());
        let _ = writeln!(out, "  delegable {} further link(s)", body.delegable);
        let _ = writeln!(out, "  window    {}", window_text(body.nbf, body.exp, now));
        let limits = [
            ("calls", body.limits.calls),
            ("cost", body.limits.cost),
            ("bytes", body.limits.bytes),
            ("rate per minute", body.limits.rate),
        ];
        let set: Vec<String> = limits
            .iter()
            .filter_map(|(name, value)| value.map(|v| format!("{name} {v}")))
            .collect();
        let _ = writeln!(
            out,
            "  limits    {}",
            if set.is_empty() {
                "none".to_string()
            } else {
                set.join(", ")
            }
        );
        let signature = if grant.verify_signature() {
            "valid"
        } else {
            "INVALID"
        };
        let _ = writeln!(out, "  signature {signature}");
        match previous {
            None => {
                let _ = writeln!(
                    out,
                    "  link      root{}",
                    if body.parent.is_some() {
                        ": PROBLEM, names a parent"
                    } else {
                        ""
                    }
                );
            }
            Some(parent) => {
                let parent_id = parent
                    .id()
                    .map_err(|e| anyhow!("grant {} has no id: {e}", index))?;
                let link = if body.parent != Some(parent_id) {
                    "PROBLEM: does not name the previous grant".to_string()
                } else {
                    match body_is_attenuation_of(body, &parent.body) {
                        Ok(()) => "ok, no broader than the previous grant".to_string(),
                        Err(why) => format!("PROBLEM: {why}"),
                    }
                };
                let _ = writeln!(out, "  link      {link}");
            }
        }
        previous = Some(grant);
    }
    let (root, leaf) = match (grants.first(), grants.last()) {
        (Some(root), Some(leaf)) => (root, leaf),
        _ => return Ok(out),
    };
    let node: PublicKey = root.body.iss;
    let _ = writeln!(
        out,
        "\nThe holder of {} may, on the node with key {} (the root's issuer),",
        to_hex(&leaf.body.aud),
        to_hex(&node)
    );
    let _ = writeln!(
        out,
        "in the window of the last grant and if every grant above verifies and none is revoked:"
    );
    for (name, need) in command_requirements() {
        let resource = need.resource(node);
        let covered = leaf
            .body
            .res
            .iter()
            .any(|pattern| pattern.contains(&resource))
            && leaf.body.act.contains(&need.action)
            && leaf.body.effect >= need.effect;
        let _ = writeln!(
            out,
            "  {:<24} {} ({}, {}, {})",
            name,
            if covered { "allowed " } else { "refused " },
            need.action.as_str(),
            need.effect.as_str(),
            need.node_path.join("/"),
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::AuthorityGate;
    use spine_authority::Chain;

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }

    fn public(k: &SigningKey) -> PublicKey {
        k.verifying_key().to_bytes()
    }

    fn request(audience: PublicKey, areas: &[&str]) -> GrantRequest {
        GrantRequest {
            audience,
            role: "operator".to_string(),
            areas: areas.iter().map(|a| a.to_string()).collect(),
            actions: vec![Action::Read, Action::Invoke],
            effect: Effect::Reversible,
            delegable: 2,
            limits: Limits::default(),
            now: 1_000,
            ttl_secs: 3_600,
            nonce: [7; 16],
        }
    }

    #[test]
    fn hex_round_trips_and_refuses_what_is_not_hex() {
        assert_eq!(to_hex(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(from_hex("00ABff"), Some(vec![0x00, 0xab, 0xff]));
        assert_eq!(from_hex("abc"), None);
        assert_eq!(from_hex("zz"), None);
        assert_eq!(from_hex("+1"), None);
        assert_eq!(key_from_hex(&"09".repeat(32)), Some([9; 32]));
        assert_eq!(key_from_hex(&"09".repeat(31)), None);
        assert_eq!(key_from_hex(&"09".repeat(33)), None);
        // A public key must also be canonical: y = 2^255 - 19 is not.
        assert!(parse_public_key(&format!("ed{}7f", "ff".repeat(30))).is_err());
        assert!(read_public_key_argument(&format!("ee{}7f", "ff".repeat(30))).is_err());
        assert!(parse_public_key(&"09".repeat(32)).is_ok());
    }

    #[test]
    fn a_root_is_for_one_audience_with_a_bounded_lifetime() {
        let node = key(9);
        let agent = key(3);
        let grant = issue_root(&node, &request(public(&agent), &["names", "knowledge"])).unwrap();
        assert_eq!(grant.body.iss, public(&node));
        assert_eq!(grant.body.aud, public(&agent));
        assert_eq!(grant.body.nbf, 1_000);
        assert_eq!(grant.body.exp, 4_600);
        assert_eq!(grant.body.res.len(), 2);
        assert!(grant.body.res.iter().all(|r| !r.prefix));
        // No grant without a lifetime, or with an absurd one.
        for ttl in [0, MAX_TTL_SECS + 1, u64::MAX] {
            let mut bad = request(public(&agent), &["names"]);
            bad.ttl_secs = ttl;
            assert!(issue_root(&node, &bad).is_err(), "{ttl}");
        }
        // The whole tree is `all`, alone.
        let all = issue_root(&node, &request(public(&agent), &["all"])).unwrap();
        assert_eq!(all.body.res, vec![node_tree(public(&node))]);
        assert!(issue_root(&node, &request(public(&agent), &["all", "names"])).is_err());
        assert!(issue_root(&node, &request(public(&agent), &["nowhere"])).is_err());
        assert!(issue_root(&node, &request(public(&agent), &[])).is_err());
        // An unknown role is refused by the library.
        let mut role = request(public(&agent), &["names"]);
        role.role = "root".to_string();
        assert!(issue_root(&node, &role).is_err());
    }

    #[test]
    fn a_delegation_can_only_narrow_and_only_the_audience_can_make_it() {
        let node = key(9);
        let operator = key(2);
        let agent = key(3);
        let root = issue_root(&node, &request(public(&operator), &["names", "knowledge"])).unwrap();
        let chain = vec![root.encode().unwrap()];

        let mut narrower = request(public(&agent), &["names"]);
        narrower.role = "agent".to_string();
        narrower.delegable = 0;
        narrower.ttl_secs = 600;
        let longer = delegate(&operator, &chain, &narrower).unwrap();
        assert_eq!(longer.len(), 2);
        assert_eq!(&longer[0], &chain[0]);
        let leaf = Grant::decode(&longer[1]).unwrap();
        assert_eq!(leaf.body.parent, Some(root.id().unwrap()));
        assert_eq!(leaf.body.exp, 1_600);

        // Broader in area, in effect, in lifetime and in actions: refused.
        let mut wider = narrower.clone();
        wider.areas = vec!["tools".to_string()];
        assert!(delegate(&operator, &chain, &wider).is_err());
        let mut effect = narrower.clone();
        effect.effect = Effect::Irreversible;
        assert!(delegate(&operator, &chain, &effect).is_err());
        let mut long = narrower.clone();
        long.ttl_secs = 7_200;
        assert!(delegate(&operator, &chain, &long).is_err());
        let mut act = narrower.clone();
        act.actions = vec![Action::Publish];
        assert!(delegate(&operator, &chain, &act).is_err());
        // Not the audience of the last grant.
        assert!(delegate(&agent, &chain, &narrower).is_err());
        // A grant with no links left to give cannot be delegated.
        let mut last = narrower.clone();
        last.audience = public(&key(4));
        assert!(delegate(&agent, &longer, &last).is_err());
    }

    #[test]
    fn a_chain_file_round_trips_and_is_bounded() {
        let node = key(9);
        let root = issue_root(&node, &request(public(&key(3)), &["names"])).unwrap();
        let chain = vec![root.encode().unwrap()];
        let text = chain_text(&chain);
        assert_eq!(parse_chain(&text).unwrap(), chain);
        assert!(parse_chain("").is_err());
        assert!(parse_chain("# nothing\n\n").is_err());
        assert!(parse_chain("zz\n").is_err());
        assert!(parse_chain("0102\n").is_err(), "not a grant");
        let nine = chain_text(&vec![chain[0].clone(); MAX_CHAIN_DEPTH + 1]);
        assert!(parse_chain(&nine).is_err());
        let eight = chain_text(&vec![chain[0].clone(); MAX_CHAIN_DEPTH]);
        assert_eq!(parse_chain(&eight).unwrap().len(), MAX_CHAIN_DEPTH);
    }

    #[test]
    fn inspect_says_what_the_last_grant_allows() {
        let node = key(9);
        let operator = key(2);
        let root = issue_root(&node, &request(public(&operator), &["names", "knowledge"])).unwrap();
        let chain = vec![root.encode().unwrap()];
        let text = describe_chain(&chain, 1_500).unwrap();
        assert!(text.contains("chain of 1 grant(s)"), "{text}");
        assert!(text.contains("valid, 3100 s left"), "{text}");
        let line = |name: &str| {
            text.lines()
                .find(|l| l.trim_start().starts_with(name))
                .unwrap_or_else(|| panic!("no line for {name} in\n{text}"))
                .to_string()
        };
        // names (invoke, reversible) and knowledge are covered; navigate needs
        // an irreversible class on `outbound`, publish_name needs `publish`.
        assert!(line("resolve_name ").contains("allowed"), "{text}");
        assert!(line("query_knowledge").contains("allowed"), "{text}");
        assert!(line("delete_knowledge").contains("allowed"), "{text}");
        assert!(line("navigate").contains("refused"), "{text}");
        assert!(line("publish_name").contains("refused"), "{text}");
        assert!(line("tool_call").contains("refused"), "{text}");
        for (name, _) in command_requirements() {
            assert!(text.contains(name), "{name}");
        }
        // After expiry, and before the start.
        assert!(describe_chain(&chain, 9_000).unwrap().contains("EXPIRED"));
        assert!(describe_chain(&chain, 10)
            .unwrap()
            .contains("not valid yet"));
        assert!(describe_chain(&[], 0).is_err());
    }

    #[test]
    fn inspect_reports_a_broken_link() {
        let node = key(9);
        let operator = key(2);
        let root = issue_root(&node, &request(public(&operator), &["names"])).unwrap();
        let other = issue_root(&node, &request(public(&operator), &["names", "tools"])).unwrap();
        // A second grant that names a different parent than the root before it.
        let mut narrower = request(public(&key(3)), &["names"]);
        narrower.delegable = 0;
        let delegated = delegate(&operator, &[other.encode().unwrap()], &narrower).unwrap();
        let chain = vec![root.encode().unwrap(), delegated[1].clone()];
        let text = describe_chain(&chain, 1_500).unwrap();
        assert!(text.contains("does not name the previous grant"), "{text}");
    }

    fn revocation_for(signer: &SigningKey, grant: GrantId, n: u8) -> Revocation {
        issue_revocation(signer, grant, 2_000, [n; 16]).unwrap()
    }

    #[test]
    fn revocations_load_from_a_file_or_a_directory_all_or_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let node = key(9);
        let a = revocation_for(&node, [1; 32], 1);
        let b = revocation_for(&node, [2; 32], 2);
        // A single file with a comment and two records.
        let file = dir.path().join("one.txt");
        std::fs::write(
            &file,
            format!(
                "# comment\n{}\n\n{}\n",
                to_hex(&a.encode().unwrap()),
                to_hex(&b.encode().unwrap())
            ),
        )
        .unwrap();
        assert_eq!(load_revocations(&file).unwrap().len(), 2);

        // A directory: only `.rev` files count, a record in two files counts once.
        let rev = dir.path().join("revs");
        std::fs::create_dir(&rev).unwrap();
        std::fs::write(rev.join("a.rev"), revocation_text(&a).unwrap()).unwrap();
        std::fs::write(rev.join("b.rev"), revocation_text(&b).unwrap()).unwrap();
        std::fs::write(rev.join("copy.rev"), revocation_text(&a).unwrap()).unwrap();
        std::fs::write(rev.join("notes.txt"), "not hex at all").unwrap();
        assert_eq!(load_revocations(&rev).unwrap().len(), 2);

        // An empty directory is a valid, empty set.
        let empty = dir.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        assert!(load_revocations(&empty).unwrap().is_empty());

        // Anything wrong in any `.rev` file refuses the whole load.
        std::fs::write(rev.join("bad.rev"), "00ff\n").unwrap();
        assert!(load_revocations(&rev).is_err());
        std::fs::remove_file(rev.join("bad.rev")).unwrap();
        // A record with a broken signature.
        let mut forged = a.clone();
        forged.signature[0] ^= 1;
        std::fs::write(rev.join("forged.rev"), revocation_text(&forged).unwrap()).unwrap();
        assert!(load_revocations(&rev).is_err());
        std::fs::remove_file(rev.join("forged.rev")).unwrap();
        // A file over the bound.
        std::fs::write(
            rev.join("huge.rev"),
            "0".repeat(MAX_REVOCATION_FILE_BYTES + 1),
        )
        .unwrap();
        assert!(load_revocations(&rev).is_err());
        std::fs::remove_file(rev.join("huge.rev")).unwrap();
        assert_eq!(load_revocations(&rev).unwrap().len(), 2);

        // A path that is not there.
        assert!(load_revocations(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn a_loaded_revocation_applies_only_to_chains_its_signer_may_revoke() {
        let node = key(9);
        let operator = key(2);
        let agent = key(3);
        let stranger = key(5);
        let root = issue_root(&node, &request(public(&operator), &["names"])).unwrap();
        let mut narrower = request(public(&agent), &["names"]);
        narrower.delegable = 0;
        narrower.ttl_secs = 600;
        let chain_bytes = delegate(&operator, &[root.encode().unwrap()], &narrower).unwrap();
        let ids = grant_ids(&chain_bytes).unwrap();
        let chain = Chain::new(
            chain_bytes
                .iter()
                .map(|b| Grant::decode(b).unwrap())
                .collect(),
        );

        let gate = AuthorityGate::single_user(public(&node), Default::default());
        assert_eq!(gate.revocation_record_count(), 0);
        // Not signed by anyone in the chain: held, but of no effect on it.
        let by_stranger = revocation_for(&stranger, ids[1], 1);
        gate.add_revocation_records(vec![by_stranger], 5_000)
            .unwrap();
        assert_eq!(gate.revocation_record_count(), 1);
        assert!(!gate.is_chain_revoked(&chain, &ids));
        // The node issued the root, so it may revoke any grant below it, and
        // the operator, who issued the leaf, may revoke the leaf.
        gate.add_revocation_records(vec![revocation_for(&operator, ids[1], 2)], 5_001)
            .unwrap();
        assert!(gate.is_chain_revoked(&chain, &ids));
        // Revoking the root revokes everything below it.
        let other = AuthorityGate::single_user(public(&node), Default::default());
        other
            .add_revocation_records(vec![revocation_for(&node, ids[0], 3)], 5_000)
            .unwrap();
        assert!(other.is_chain_revoked(&chain, &ids));
        // The operator did not issue the root: it may not revoke it.
        let third = AuthorityGate::single_user(public(&node), Default::default());
        third
            .add_revocation_records(vec![revocation_for(&operator, ids[0], 4)], 5_000)
            .unwrap();
        assert!(!third.is_chain_revoked(&chain, &ids));
        // A record that is held is never un-held, and the data age moves
        // forward only.
        assert_eq!(gate.revocations_as_of(), Some(5_001));
        gate.add_revocation_records(Vec::new(), 4_000).unwrap();
        assert_eq!(gate.revocations_as_of(), Some(5_001));
        assert_eq!(gate.revocation_record_count(), 2);
    }
}
