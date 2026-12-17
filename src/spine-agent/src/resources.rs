//! Resolution followed by bounded transfer and end-to-end content validation.
use crate::budget::{FetchBudget, ResourceError};
use crate::names::combine_logs;
use crate::provenance::{Labelled, Provenance};
use crate::AgentClient;
use anyhow::{ensure, Context, Result};
use spine_name::{
    authorise_record, log_within_bounds, publication_value, resource_id, verify_resource,
    NameError, NameRecord, SuccessionLog, SUCCESSION_META_KEY,
};
use spine_protocol::{
    resource::{ResourceChunk, MAX_RESOURCE_BYTES, MAX_RESOURCE_CHUNK},
    BrowserCommand,
};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Total time allowed for fetching one resource: resolution, every endpoint
/// tried and every chunk. The per-chunk timeout alone would let an origin that
/// sends one small chunk at a time hold the call open for hours.
pub const FETCH_DEADLINE: Duration = Duration::from_secs(120);

/// Destination policy for `fetch_resource`. Endpoints come from a record the
/// publisher signed, so by default the client refuses to dial loopback,
/// link-local, private, unspecified, multicast and broadcast addresses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FetchPolicy {
    /// Explicit opt-in for callers that really need local or private origins.
    pub allow_private_destinations: bool,
}

impl FetchPolicy {
    /// Permit loopback and private-network origins (tests, local deployments).
    pub fn allow_private() -> Self {
        Self {
            allow_private_destinations: true,
        }
    }

    fn permits(&self, ip: IpAddr) -> bool {
        self.allow_private_destinations || !is_restricted_destination(ip)
    }
}

/// True for addresses a remote publisher must not steer a client toward.
///
/// This mirrors `public_address` in `spine-core/src/outbound.rs` (the daemon's
/// own fetcher) and must be kept in step with it by hand: this crate does not
/// depend on spine-core. The structure is an allow-list for IPv6 (only global
/// unicast 2000::/3, minus the special-purpose blocks below) and a deny-list
/// for IPv4. An IPv4-mapped IPv6 address is judged by the IPv4 inside it.
///
/// Refused IPv4: 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
/// 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24,
/// 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24 and
/// 224.0.0.0/3 (multicast, reserved and broadcast).
///
/// Refused IPv6: everything outside 2000::/3, plus 2001::/23, 2001:db8::/32,
/// 2002::/16 and 3fff::/20.
pub fn is_restricted_destination(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            a == 0
                || a == 10
                || a == 127
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2))))
                || (a == 192 && b == 88 && c == 99)
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_restricted_destination(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !((s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && s[1] < 0x0200)
                && !(s[0] == 0x2001 && s[1] == 0x0db8)
                && s[0] != 0x2002
                && !(s[0] == 0x3fff && s[1] < 0x1000))
        }
    }
}

/// Final end-to-end check of a downloaded resource against the signed id. The
/// content type came from the serving peer, so it is trusted only through this
/// check: the id commits to both the type and the bytes.
fn check_assembled(hash: &[u8; 32], content_type: &str, data: &[u8]) -> Result<()> {
    verify_resource(hash, content_type, data).context("resource integrity check failed")
}

/// The size of the first chunk request under `budget`. Until the first chunk
/// names the content type only `max_bytes` can bound it; it asks for no more
/// than one byte past that bound, which is already enough to refuse. Chunk
/// sizes on the wire are 1 through `MAX_RESOURCE_CHUNK`.
fn first_chunk_request(budget: Option<FetchBudget>) -> u32 {
    budget
        .and_then(|b| b.byte_bound_untyped())
        .map_or(MAX_RESOURCE_CHUNK, |bound| {
            bound
                .saturating_add(1)
                .clamp(1, u64::from(MAX_RESOURCE_CHUNK)) as u32
        })
}

/// The budget's verdict on a chunk just received: first the total the node
/// declares, then the bytes received so far. An error ends the read before the
/// next chunk is requested and before any label can be built.
fn admit_chunk(
    budget: Option<FetchBudget>,
    content_type: &str,
    declared_total: u64,
    received: u64,
) -> Result<(), ResourceError> {
    match budget {
        Some(budget) => {
            budget.check(content_type, declared_total, true)?;
            budget.check(content_type, received, false)
        }
        None => Ok(()),
    }
}

/// The end of every retrieval: verify the assembled bytes and content type
/// against the signed resource id, and only then build the result and its
/// `SignedRecord` label. This is the only place that label is built. It is
/// reached only after the record's signature was judged (`authorise`) and the
/// record was checked for expiry, and the label's fields come from that
/// record, so the label cannot name a signer or a hash that was not checked.
/// A failed check is the error `check_assembled` gives and there is no label.
fn assemble(
    record: NameRecord,
    hash: [u8; 32],
    content_type: String,
    data: Vec<u8>,
) -> Result<(RetrievedResource, Provenance)> {
    check_assembled(&hash, &content_type, &data)?;
    let signer = *record
        .name
        .public_key()
        .context("resource record is not under a did: name")?;
    let label = Provenance::signed_record(
        record.name.to_string(),
        signer,
        record.seq,
        hash,
        &content_type,
        data.len() as u64,
    );
    Ok((
        RetrievedResource {
            record,
            data,
            content_type,
        },
        label,
    ))
}

/// Judge a record that comes with no succession log.
///
/// A record without a `spine.succession` head claim is checked exactly as
/// before, by [`NameRecord::verify`] under the key in the name. A record that
/// carries a head claim is never accepted here: it can only be judged with the
/// name's log, so the answer is [`NameError::NeedSuccessionLog`] (or another
/// refusal for a malformed claim), never a bare bad signature.
pub fn authorise_without_log(record: &NameRecord) -> Result<(), NameError> {
    if record.meta.contains_key(SUCCESSION_META_KEY) {
        authorise_record(record, None)
    } else {
        record.verify()
    }
}

/// Judge a record against the succession log of its name: the log is replayed
/// from the key in the name, and the record must be signed by the key that
/// log makes current and carry the head claim of its state
/// ([`spine_name::authorise_record`]). A log that is over the size bounds or
/// does not verify is refused, as is a record signed by a superseded key.
///
/// An empty log judges the record as the inception key's, so an unrotated name
/// may be sent with an empty log.
pub fn authorise_with_log(record: &NameRecord, log: &SuccessionLog) -> Result<(), NameError> {
    let key = record
        .name
        .public_key()
        .ok_or_else(|| NameError::NotSignable(record.name.to_string()))?;
    if !log_within_bounds(log) {
        return Err(NameError::InvalidSuccessionLog(
            "over the size bounds".to_string(),
        ));
    }
    let state = log
        .verify(key)
        .map_err(|e| NameError::InvalidSuccessionLog(e.to_string()))?;
    authorise_record(record, Some(&state))
}

/// Judge a record with a log if there is one, else without. An empty log is
/// no log: the key in the name signs, and a head claim needs the log it names.
pub(crate) fn authorise(record: &NameRecord, log: Option<&SuccessionLog>) -> Result<(), NameError> {
    match log {
        Some(log) if !log.entries.is_empty() => authorise_with_log(record, log),
        _ => authorise_without_log(record),
    }
}

/// A refused binding as an error. The need-log refusal is passed through as it
/// is, so its message says what to do; the others keep the context they had.
fn binding_error(error: NameError) -> anyhow::Error {
    match error {
        NameError::NeedSuccessionLog { .. } => anyhow::Error::new(error),
        other => anyhow::Error::new(other).context("resource binding signature"),
    }
}

#[derive(Debug)]
pub struct RetrievedResource {
    pub record: NameRecord,
    pub content_type: String,
    pub data: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> AgentClient<S> {
    /// Publish a resource and its binding record. The record is judged under the
    /// key in the name; a record of a rotated name (one that carries a
    /// `spine.succession` head claim) is refused with
    /// [`NameError::NeedSuccessionLog`]: use [`Self::publish_resource_with_log`].
    pub async fn publish_resource(
        &mut self,
        record: &NameRecord,
        content_type: &str,
        data: Vec<u8>,
    ) -> Result<serde_json::Value> {
        authorise_without_log(record)?;
        let value = serde_json::to_value(record)?;
        self.send_resource(record, value, content_type, data).await
    }

    /// [`Self::publish_resource`] for a name with a succession log. The record
    /// is judged against `log` ([`authorise_with_log`]), so a current-key
    /// record of a rotated name is accepted and a superseded-key record is
    /// refused, and the log travels beside the record
    /// ([`spine_name::publication_value`]) for the daemon to judge it too.
    pub async fn publish_resource_with_log(
        &mut self,
        record: &NameRecord,
        log: &SuccessionLog,
        content_type: &str,
        data: Vec<u8>,
    ) -> Result<serde_json::Value> {
        authorise_with_log(record, log)?;
        let value = publication_value(record, log)?;
        self.send_resource(record, value, content_type, data).await
    }

    async fn send_resource(
        &mut self,
        record: &NameRecord,
        value: serde_json::Value,
        content_type: &str,
        data: Vec<u8>,
    ) -> Result<serde_json::Value> {
        ensure!(data.len() <= MAX_RESOURCE_BYTES, "resource exceeds 8 MiB");
        ensure!(
            record.content_hash == Some(resource_id(content_type, &data)?),
            "resource id does not match record"
        );
        // A refusal is a `NativeError::Remote` with the daemon's code
        // (`record_expired`, `publish_failed`, ...).
        self.send_request(BrowserCommand::PublishResource {
            record: value,
            content_type: content_type.into(),
            data,
        })
        .await
    }

    /// Delete the resource `hash` from the origin, as its publisher.
    ///
    /// `owner` is the key the blob was stored under: the key in the name of the
    /// record that published it (the inception key of a rotated name, not its
    /// current key). The proof is `owner`'s signature over this connection's
    /// `binding` and the hash, so it is good for this connection only. Returns
    /// whether a blob was deleted: `false` is success (no such blob, an earlier
    /// delete, or a blob another publisher holds, which the origin does not
    /// tell apart). A proof the origin does not accept is
    /// [`spine_protocol::native::NativeError::Remote`] with the code
    /// `delete_refused`; so is a second delete on this connection with a
    /// `(owner, nonce)` it has already seen, which this method avoids by
    /// drawing a fresh 16-byte nonce from the operating system for each call. The name record that bound the resource is not
    /// touched: a later read answers `resource_not_found`.
    pub async fn delete_resource(
        &mut self,
        hash: [u8; 32],
        owner: &spine_protocol::resource::SigningKey,
    ) -> Result<bool> {
        let nonce = spine_protocol::auth::random_nonce();
        let proof =
            spine_protocol::resource::sign_delete_proof(owner, &hash, &self.binding(), &nonce);
        self.delete_resource_with_proof(hash, owner.verifying_key().to_bytes(), nonce, proof)
            .await
    }

    /// [`Self::delete_resource`] with a proof made elsewhere (an offline signer,
    /// or a test of a refused proof). The proof must be for this connection's
    /// [`AgentClient::binding`], the owner's key and `nonce`
    /// ([`spine_protocol::resource::sign_delete_proof`]), and a `nonce` is used
    /// once per owner and connection.
    pub async fn delete_resource_with_proof(
        &mut self,
        hash: [u8; 32],
        owner: [u8; 32],
        nonce: [u8; 16],
        proof: [u8; 64],
    ) -> Result<bool> {
        let value: serde_json::Value = self
            .send_request(BrowserCommand::DeleteResource {
                hash,
                owner,
                nonce,
                proof,
            })
            .await?;
        value["deleted"]
            .as_bool()
            .context("delete_resource answered without a flag")
    }

    /// Retrieve from an already connected origin, including a TLS-connected
    /// client. A signed record fixes the expected content across every chunk.
    ///
    /// The record is judged under the key in the name; one that carries a
    /// succession head claim is refused with [`NameError::NeedSuccessionLog`]
    /// (use [`Self::read_resource_with_log`]).
    pub async fn read_resource(&mut self, record: NameRecord) -> Result<RetrievedResource> {
        self.read_resource_with_log(record, None).await
    }

    /// [`Self::read_resource`] with the name's succession log, if the caller
    /// has one. Without one, a record that claims a rotation (a
    /// `spine.succession` head claim) makes the client ask the node it is
    /// connected to for the log: the resolve answer carries it
    /// (`docs/spec/00-wire.md` 12.5), the client replays it from the name's
    /// inception key and judges the record against it, so no out-of-band log is
    /// needed. A name the node shows to be retired, compromised or revoked is
    /// the matching [`crate::names::NameOutcomeError`]; a node that cannot
    /// supply a log that reaches the claim leaves
    /// [`NameError::NeedSuccessionLog`].
    pub async fn read_resource_with_log(
        &mut self,
        record: NameRecord,
        log: Option<&SuccessionLog>,
    ) -> Result<RetrievedResource> {
        Ok(self.read_resource_checked(record, log, None).await?.0)
    }

    /// [`Self::read_resource`] with a provenance label: the bytes, labelled
    /// `SignedRecord` with the name, the key in the name, the record's sequence
    /// and the resource id. The label exists only when every check of
    /// `read_resource` passed; on any failure the error is `read_resource`'s
    /// and there is no label.
    pub async fn read_resource_labelled(
        &mut self,
        record: NameRecord,
    ) -> Result<Labelled<Vec<u8>>> {
        self.read_resource_labelled_with_log(record, None).await
    }

    /// [`Self::read_resource_labelled`] with the name's succession log, as
    /// [`Self::read_resource_with_log`].
    pub async fn read_resource_labelled_with_log(
        &mut self,
        record: NameRecord,
        log: Option<&SuccessionLog>,
    ) -> Result<Labelled<Vec<u8>>> {
        let (resource, label) = self.read_resource_checked(record, log, None).await?;
        Ok(Labelled::new(resource.data, label))
    }

    /// [`Self::read_resource_labelled`] within a [`FetchBudget`].
    ///
    /// The whole verified object is returned, or an error: there is no
    /// truncation, because a prefix cannot be verified against the resource id
    /// and an unverified prefix must not carry a signed label. An object over
    /// the budget is [`ResourceError::OverBudget`] and there is no label. The
    /// size is checked against the total the serving node declares in the
    /// first chunk (the record signs none: it is a claim), so no chunk past
    /// the first is requested for an object declared over budget, and the
    /// bytes received are checked too. `max_tokens` applies to text content
    /// only and is ignored for any other content type.
    pub async fn read_resource_within(
        &mut self,
        record: NameRecord,
        budget: FetchBudget,
    ) -> Result<Labelled<Vec<u8>>> {
        self.read_resource_within_with_log(record, None, budget)
            .await
    }

    /// [`Self::read_resource_within`] with the name's succession log, as
    /// [`Self::read_resource_with_log`].
    pub async fn read_resource_within_with_log(
        &mut self,
        record: NameRecord,
        log: Option<&SuccessionLog>,
        budget: FetchBudget,
    ) -> Result<Labelled<Vec<u8>>> {
        let (resource, label) = self
            .read_resource_checked(record, log, Some(budget))
            .await?;
        Ok(Labelled::new(resource.data, label))
    }

    /// The one read: the record judged, every chunk checked, and the assembled
    /// bytes verified against the signed id, with the label built by
    /// [`assemble`] at the end of those checks.
    async fn read_resource_checked(
        &mut self,
        record: NameRecord,
        log: Option<&SuccessionLog>,
        budget: Option<FetchBudget>,
    ) -> Result<(RetrievedResource, Provenance)> {
        let fetched;
        let log = match log {
            Some(log) => Some(log),
            None if record.meta.contains_key(SUCCESSION_META_KEY) => {
                fetched = self.log_from_node(&record).await?;
                Some(&fetched)
            }
            None => None,
        };
        authorise(&record, log).map_err(binding_error)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        ensure!(!record.is_expired(now), "resource binding expired");
        record
            .validate_not_postdated(now)
            .context("resource binding is post-dated")?;
        let hash = record
            .content_hash
            .context("resource has no signed content hash")?;
        let mut data = Vec::new();
        let mut expected_total = None;
        let mut content_type = None;
        // Until the first chunk names the content type, only `max_bytes` can
        // bound the request; the first chunk is asked for no more than one byte
        // past it, which is already enough to refuse.
        let first_chunk = first_chunk_request(budget);
        loop {
            let want = if data.is_empty() {
                first_chunk
            } else {
                MAX_RESOURCE_CHUNK
            };
            let chunk: ResourceChunk = tokio::time::timeout(
                Duration::from_secs(30),
                self.send_request(BrowserCommand::ReadResource {
                    hash,
                    offset: data.len() as u64,
                    max_bytes: want,
                }),
            )
            .await
            .context("resource transfer timeout")??;
            ensure!(
                chunk.hash == hash && chunk.offset == data.len() as u64,
                "resource chunk does not match request"
            );
            ensure!(
                chunk.total_bytes <= MAX_RESOURCE_BYTES as u64
                    && chunk.data.len() <= MAX_RESOURCE_CHUNK as usize,
                "resource exceeds transfer bounds"
            );
            ensure!(
                expected_total.is_none_or(|n| n == chunk.total_bytes),
                "resource size changed during transfer"
            );
            ensure!(
                content_type
                    .as_ref()
                    .is_none_or(|t| t == &chunk.content_type),
                "content type changed during transfer"
            );
            // The declared total is the node's claim, not signed; it is
            // refused before any further chunk is requested.
            admit_chunk(
                budget,
                &chunk.content_type,
                chunk.total_bytes,
                (data.len() as u64).saturating_add(chunk.data.len() as u64),
            )?;
            expected_total = Some(chunk.total_bytes);
            content_type = Some(chunk.content_type);
            data.extend_from_slice(&chunk.data);
            ensure!(
                data.len() as u64 <= chunk.total_bytes,
                "resource exceeds declared size"
            );
            ensure!(
                chunk.complete == (data.len() as u64 == chunk.total_bytes),
                "incorrect terminal resource chunk"
            );
            if chunk.complete {
                break;
            }
            ensure!(!chunk.data.is_empty(), "resource transfer made no progress");
        }
        // The id commits to the content type as well as the bytes, so a peer
        // that relabels verified bytes fails here.
        let content_type = content_type.unwrap_or_default();
        assemble(record, hash, content_type, data)
    }

    /// The succession log of `record`'s name, from the node this client is
    /// connected to: the verified resolve answer's log. The record the node
    /// resolves the name to must itself be authorised by that log; a retired,
    /// compromised or revoked name is its typed error.
    async fn log_from_node(&mut self, record: &NameRecord) -> Result<SuccessionLog> {
        let name = record.name.to_string();
        let resolution = tokio::time::timeout(
            Duration::from_secs(30),
            self.resolve_name_verified(&name, None),
        )
        .await
        .context("succession log request timed out")??;
        let (_, log) = resolution.into_record(&name)?;
        Ok(log)
    }

    /// Discover an origin and retrieve a verified representation. TCP is the
    /// portable bootstrap transport here; callers needing transport secrecy use
    /// `connect_tls` and `read_resource` with the same resolved record.
    /// Endpoints in loopback, link-local, private and other non-public ranges
    /// are refused; use `fetch_resource_with` and `FetchPolicy::allow_private`
    /// to opt in.
    pub async fn fetch_resource(&mut self, name: &str) -> Result<RetrievedResource> {
        self.fetch_resource_with(name, FetchPolicy::default()).await
    }

    /// `fetch_resource` with an explicit destination policy.
    pub async fn fetch_resource_with(
        &mut self,
        name: &str,
        policy: FetchPolicy,
    ) -> Result<RetrievedResource> {
        self.fetch_resource_with_log(name, policy, None).await
    }

    /// `fetch_resource_with` with the name's succession log, if the caller has
    /// one. The node's resolve answer carries the log it holds, which the client
    /// verifies from the name's inception key
    /// ([`crate::names::verify_resolution`]), so a caller needs none for a
    /// rotated name. A caller's log is combined with the node's by the rule a
    /// verifier's log book keeps ([`combine_logs`]): the longer valid extension
    /// wins and two conflicting logs are a
    /// [`crate::names::NameOutcomeError::Compromised`]. The record is judged
    /// against the result before any origin is dialled. A name the node shows to
    /// be retired, compromised or revoked is the matching
    /// [`crate::names::NameOutcomeError`].
    ///
    /// The whole call, resolution and every origin and chunk included, is
    /// bounded by [`FETCH_DEADLINE`].
    pub async fn fetch_resource_with_log(
        &mut self,
        name: &str,
        policy: FetchPolicy,
        log: Option<&SuccessionLog>,
    ) -> Result<RetrievedResource> {
        Ok(self
            .fetch_resource_checked(name, policy, log, None)
            .await?
            .0)
    }

    /// [`Self::fetch_resource`] with a provenance label, as
    /// [`Self::read_resource_labelled`]: `SignedRecord` for the resolved
    /// record, built only after the record was judged and the bytes verified
    /// against its id.
    pub async fn fetch_resource_labelled(&mut self, name: &str) -> Result<Labelled<Vec<u8>>> {
        self.fetch_resource_labelled_with(name, FetchPolicy::default())
            .await
    }

    /// [`Self::fetch_resource_with`] with a provenance label.
    pub async fn fetch_resource_labelled_with(
        &mut self,
        name: &str,
        policy: FetchPolicy,
    ) -> Result<Labelled<Vec<u8>>> {
        self.fetch_resource_labelled_with_log(name, policy, None)
            .await
    }

    /// [`Self::fetch_resource_with_log`] with a provenance label.
    pub async fn fetch_resource_labelled_with_log(
        &mut self,
        name: &str,
        policy: FetchPolicy,
        log: Option<&SuccessionLog>,
    ) -> Result<Labelled<Vec<u8>>> {
        let (resource, label) = self.fetch_resource_checked(name, policy, log, None).await?;
        Ok(Labelled::new(resource.data, label))
    }

    /// Read a content-addressed blob directly from the connected node by its
    /// Layer 4 resource id (`hash`), verifying `resource_id(&content_type, &data) == hash`
    /// and returning [`Provenance::content_addressed`].
    pub async fn read_blob(
        &mut self,
        hash: [u8; 32],
        budget: Option<FetchBudget>,
    ) -> Result<Labelled<Vec<u8>>> {
        let mut data = Vec::new();
        let mut expected_total = None;
        let mut content_type = None;
        let first_chunk = first_chunk_request(budget);
        loop {
            let want = if data.is_empty() {
                first_chunk
            } else {
                MAX_RESOURCE_CHUNK
            };
            let chunk: ResourceChunk = tokio::time::timeout(
                Duration::from_secs(30),
                self.send_request(BrowserCommand::ReadResource {
                    hash,
                    offset: data.len() as u64,
                    max_bytes: want,
                }),
            )
            .await
            .context("resource transfer timeout")??;
            ensure!(chunk.hash == hash, "resource chunk hash mismatch");
            ensure!(
                chunk.offset == data.len() as u64,
                "resource chunk offset mismatch"
            );
            ensure!(
                chunk.total_bytes <= MAX_RESOURCE_BYTES as u64
                    && chunk.data.len() <= MAX_RESOURCE_CHUNK as usize,
                "resource exceeds transfer bounds"
            );
            ensure!(
                expected_total.is_none_or(|n| n == chunk.total_bytes),
                "resource size changed during transfer"
            );
            ensure!(
                content_type
                    .as_ref()
                    .is_none_or(|t| t == &chunk.content_type),
                "content type changed during transfer"
            );
            admit_chunk(
                budget,
                &chunk.content_type,
                chunk.total_bytes,
                (data.len() as u64).saturating_add(chunk.data.len() as u64),
            )?;
            expected_total = Some(chunk.total_bytes);
            content_type = Some(chunk.content_type);
            data.extend_from_slice(&chunk.data);
            ensure!(
                data.len() as u64 <= chunk.total_bytes,
                "resource exceeds declared size"
            );
            ensure!(
                chunk.complete == (data.len() as u64 == chunk.total_bytes),
                "incorrect terminal resource chunk"
            );
            if chunk.complete {
                break;
            }
            ensure!(!chunk.data.is_empty(), "resource transfer made no progress");
        }
        let content_type = content_type.unwrap_or_default();
        check_assembled(&hash, &content_type, &data)?;
        let label = Provenance::content_addressed(hash, &content_type, data.len() as u64);
        Ok(Labelled::new(data, label))
    }

    /// Fetch a `spine://blob:<hex>/` URI directly by content address, verifying
    /// its Layer 4 resource id and attaching [`Provenance::content_addressed`].
    pub async fn fetch_blob(
        &mut self,
        blob_uri: &spine_name::SpineUri,
        budget: Option<FetchBudget>,
    ) -> Result<Labelled<Vec<u8>>> {
        let spine_name::Authority::Blob(hash) = blob_uri.authority() else {
            anyhow::bail!("fetch_blob requires a spine://blob:<hex>/ URI");
        };
        self.read_blob(*hash, budget).await
    }

    /// Budgeted representation selection over a record and its `Rel::Alternate`
    /// links (`docs/spec/04-objects.md`): tries the primary record within
    /// `budget` first; if that fails with [`BudgetError::OverBudget`] (or is
    /// unavailable), tries each `Rel::Alternate` target in link order and
    /// returns the first verified representation that fits within `budget`.
    pub async fn fetch_best_alternate(
        &mut self,
        record: &NameRecord,
        policy: FetchPolicy,
        budget: FetchBudget,
    ) -> Result<Labelled<Vec<u8>>> {
        let mut last_err = match self.read_resource_within(record.clone(), budget).await {
            Ok(labelled) => return Ok(labelled),
            Err(err) => err,
        };
        for link in &record.links {
            if link.rel != spine_name::Rel::Alternate {
                continue;
            }
            let target_str = link.target.to_string();
            let attempt = match link.target.authority() {
                spine_name::Authority::Blob(hash) => self.read_blob(*hash, Some(budget)).await,
                _ => {
                    self.fetch_resource_within_with(&target_str, policy, budget)
                        .await
                }
            };
            match attempt {
                Ok(labelled) => return Ok(labelled),
                Err(err) => last_err = err,
            }
        }
        Err(last_err)
    }

    /// [`Self::fetch_resource_labelled`] within a [`FetchBudget`], with the
    /// default destination policy. See [`Self::fetch_resource_within_with_log`].
    pub async fn fetch_resource_within(
        &mut self,
        name: &str,
        budget: FetchBudget,
    ) -> Result<Labelled<Vec<u8>>> {
        self.fetch_resource_within_with(name, FetchPolicy::default(), budget)
            .await
    }

    /// [`Self::fetch_resource_within`] with an explicit destination policy.
    pub async fn fetch_resource_within_with(
        &mut self,
        name: &str,
        policy: FetchPolicy,
        budget: FetchBudget,
    ) -> Result<Labelled<Vec<u8>>> {
        self.fetch_resource_within_with_log(name, policy, None, budget)
            .await
    }

    /// [`Self::fetch_resource_labelled_with_log`] within a [`FetchBudget`].
    ///
    /// The whole verified object is returned with its `SignedRecord` label, or
    /// an error; nothing is truncated (a prefix cannot be verified against the
    /// resource id, and an unverified prefix must not carry a signed label).
    /// The signed record declares no size or content type, so the budget is
    /// enforced against the total the origin declares in its first chunk
    /// (unsigned: a claim) and against the bytes received: an object over
    /// budget is [`ResourceError::OverBudget`], with no further chunk
    /// requested after the first. Other origins of the record are still tried,
    /// since one origin's claimed size says nothing about another's, and the
    /// over-budget error is the result if none succeeds. `max_tokens` applies
    /// to text content only and is ignored for other content types.
    pub async fn fetch_resource_within_with_log(
        &mut self,
        name: &str,
        policy: FetchPolicy,
        log: Option<&SuccessionLog>,
        budget: FetchBudget,
    ) -> Result<Labelled<Vec<u8>>> {
        let (resource, label) = self
            .fetch_resource_checked(name, policy, log, Some(budget))
            .await?;
        Ok(Labelled::new(resource.data, label))
    }

    async fn fetch_resource_checked(
        &mut self,
        name: &str,
        policy: FetchPolicy,
        log: Option<&SuccessionLog>,
        budget: Option<FetchBudget>,
    ) -> Result<(RetrievedResource, Provenance)> {
        tokio::time::timeout(
            FETCH_DEADLINE,
            self.fetch_resource_unbounded(name, policy, log, budget),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "resource fetch exceeded the {} s total deadline",
                FETCH_DEADLINE.as_secs()
            )
        })?
    }

    async fn fetch_resource_unbounded(
        &mut self,
        name: &str,
        policy: FetchPolicy,
        log: Option<&SuccessionLog>,
        budget: Option<FetchBudget>,
    ) -> Result<(RetrievedResource, Provenance)> {
        let resolution = self
            .resolve_name_verified(name, None)
            .await
            .context("resource resolution")?;
        let (record, node_log) = resolution.into_record(name)?;
        let combined;
        let log = match (log, record.name.public_key()) {
            (Some(caller), Some(key)) => {
                combined = combine_logs(name, key, &node_log, caller)?;
                &combined
            }
            _ => &node_log,
        };
        authorise(&record, Some(log)).map_err(binding_error)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        ensure!(!record.is_expired(now), "resource binding expired");
        record
            .validate_not_postdated(now)
            .context("resource binding is post-dated")?;
        let mut failures = Vec::new();
        let mut over_budget: Option<anyhow::Error> = None;
        for endpoint in record.endpoints_by_priority() {
            if endpoint.transport != "tcp" {
                continue;
            }
            let resolved = tokio::time::timeout(
                Duration::from_secs(10),
                tokio::net::lookup_host(endpoint.address.as_str()),
            )
            .await;
            let addrs: Vec<SocketAddr> = match resolved {
                Ok(Ok(addrs)) => addrs.collect(),
                Ok(Err(_)) => {
                    failures.push("origin address did not resolve".into());
                    continue;
                }
                Err(_) => {
                    failures.push("origin address resolution timed out".into());
                    continue;
                }
            };
            // Dial only the checked socket addresses, never the hostname.
            let allowed: Vec<SocketAddr> = addrs
                .into_iter()
                .filter(|a| policy.permits(a.ip()))
                .collect();
            if allowed.is_empty() {
                failures.push("origin address refused by destination policy".into());
                continue;
            }
            for addr in allowed {
                let origin = tokio::time::timeout(
                    Duration::from_secs(10),
                    AgentClient::<TcpStream>::connect(&addr.to_string()),
                )
                .await;
                match origin {
                    Ok(Ok(mut origin)) => {
                        match origin
                            .read_resource_checked(record.clone(), Some(log), budget)
                            .await
                        {
                            Ok(resource) => return Ok(resource),
                            Err(error) => {
                                failures.push(error.to_string());
                                if over_budget.is_none()
                                    && error.downcast_ref::<ResourceError>().is_some()
                                {
                                    over_budget = Some(error);
                                }
                            }
                        }
                    }
                    Ok(Err(_)) => failures.push("origin connection failed".into()),
                    Err(_) => failures.push("origin connection timed out".into()),
                }
            }
        }
        if let Some(error) = over_budget {
            return Err(error);
        }
        anyhow::bail!("no TCP origin completed transfer: {}", failures.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_relabelled_resource_fails_the_final_check() {
        let id = resource_id("text/plain", b"served bytes").unwrap();
        assert!(check_assembled(&id, "text/plain", b"served bytes").is_ok());
        let err = check_assembled(&id, "text/html", b"served bytes").unwrap_err();
        assert_eq!(
            err.downcast_ref::<spine_name::NameError>(),
            Some(&spine_name::NameError::ResourceIdMismatch)
        );
        let err = check_assembled(&id, "", b"served bytes").unwrap_err();
        assert_eq!(
            err.downcast_ref::<spine_name::NameError>(),
            Some(&spine_name::NameError::InvalidContentType)
        );
    }

    #[test]
    fn an_over_budget_object_is_refused_and_no_label_is_built() {
        let bytes = vec![1u8; 100];
        let id = resource_id("application/octet-stream", &bytes).unwrap();
        // The first chunk declares 100 bytes against a budget of 99: refused on
        // the declared size, before a second chunk is asked for.
        let budget = Some(FetchBudget::bytes(99));
        let refusal = admit_chunk(budget, "application/octet-stream", 100, 64).unwrap_err();
        assert_eq!(
            refusal,
            ResourceError::OverBudget {
                bytes: 100,
                declared: true,
                budget_bytes: 99
            }
        );
        // A node that under-declares and sends more is stopped on the count.
        let refusal = admit_chunk(budget, "application/octet-stream", 50, 100).unwrap_err();
        assert!(matches!(
            refusal,
            ResourceError::OverBudget {
                bytes: 100,
                declared: false,
                budget_bytes: 99
            }
        ));
        // At the bound, and with no budget, the chunk is admitted and the
        // object then verifies and is labelled as before.
        assert!(admit_chunk(Some(FetchBudget::bytes(100)), "text/plain", 100, 100).is_ok());
        assert!(admit_chunk(None, "text/plain", u64::MAX, u64::MAX).is_ok());
        // Text tokens: 100 bytes is 25 tokens.
        assert!(admit_chunk(Some(FetchBudget::tokens(25)), "text/plain", 100, 100).is_ok());
        assert!(admit_chunk(Some(FetchBudget::tokens(24)), "text/plain", 100, 100).is_err());
        assert!(admit_chunk(Some(FetchBudget::tokens(1)), "image/png", 100, 100).is_ok());
        let mut record =
            NameRecord::new(spine_name::SpineUri::did([7; 32]), 1, 1_700_000_000).unwrap();
        record.content_hash = Some(id);
        assert!(assemble(record, id, "application/octet-stream".into(), bytes).is_ok());
    }

    #[test]
    fn the_first_chunk_is_never_larger_than_the_budget_allows() {
        assert_eq!(first_chunk_request(None), MAX_RESOURCE_CHUNK);
        assert_eq!(
            first_chunk_request(Some(FetchBudget::tokens(5))),
            MAX_RESOURCE_CHUNK
        );
        assert_eq!(first_chunk_request(Some(FetchBudget::bytes(0))), 1);
        assert_eq!(first_chunk_request(Some(FetchBudget::bytes(9))), 10);
        assert_eq!(
            first_chunk_request(Some(FetchBudget::bytes(u64::MAX))),
            MAX_RESOURCE_CHUNK
        );
    }

    #[test]
    fn a_label_is_built_only_for_bytes_that_verify() {
        let bytes = b"served bytes".to_vec();
        let id = resource_id("text/plain", &bytes).unwrap();
        let mut record =
            NameRecord::new(spine_name::SpineUri::did([7; 32]), 4, 1_700_000_000).unwrap();
        record.content_hash = Some(id);

        let (resource, label) =
            assemble(record.clone(), id, "text/plain".into(), bytes.clone()).unwrap();
        assert_eq!(resource.data, bytes);
        assert!(label.is_signed() && label.verified);
        assert_eq!(label.size_bytes, 12);
        assert_eq!(label.approx_tokens, Some(3));
        match &label.origin {
            crate::Origin::SignedRecord {
                name,
                signer,
                sequence,
                content_hash,
                content_type,
                ..
            } => {
                assert_eq!(name, &record.name.to_string());
                assert_eq!(signer, &[7; 32]);
                assert_eq!(*sequence, 4);
                assert_eq!(content_hash, &id);
                assert_eq!(content_type, "text/plain");
            }
            other => panic!("{other:?}"),
        }

        // Tampered bytes, a relabelled type or a wrong id: the error of the
        // plain read, and no label.
        for (hash, content_type, data) in [
            (id, "text/plain", b"served byteS".to_vec()),
            (id, "text/html", bytes.clone()),
            ([0; 32], "text/plain", bytes.clone()),
        ] {
            let error = assemble(record.clone(), hash, content_type.into(), data).unwrap_err();
            assert_eq!(
                error.downcast_ref::<spine_name::NameError>(),
                Some(&spine_name::NameError::ResourceIdMismatch)
            );
        }
    }

    /// An unsigned record of an arbitrary name that claims log position 3. The
    /// claim is judged before the signature, so no key is needed.
    fn record_claiming_a_rotation() -> NameRecord {
        let mut record =
            NameRecord::new(spine_name::SpineUri::did([7; 32]), 1, 1_700_000_000).unwrap();
        let claim = spine_name::HeadClaim {
            index: 3,
            head: [9; 32],
        };
        record
            .meta
            .insert(SUCCESSION_META_KEY.to_string(), claim.to_meta_value());
        record
    }

    #[test]
    fn a_head_claim_without_a_log_asks_for_the_log() {
        let record = record_claiming_a_rotation();
        assert_eq!(
            authorise_without_log(&record),
            Err(NameError::NeedSuccessionLog {
                name: record.name.to_string(),
                claimed: 3,
                held: 0,
            })
        );
        // Through the client's error path the message says what is missing.
        let error = binding_error(authorise_without_log(&record).unwrap_err());
        assert!(error.to_string().contains("succession"), "{error}");
        assert!(matches!(
            error.downcast_ref::<NameError>(),
            Some(NameError::NeedSuccessionLog { .. })
        ));
    }

    #[test]
    fn a_record_without_a_claim_is_judged_as_before() {
        // Unsigned: refused exactly as `verify` refuses it, not as a missing log.
        let record = NameRecord::new(spine_name::SpineUri::did([7; 32]), 1, 1_700_000_000).unwrap();
        assert_eq!(authorise_without_log(&record), record.verify());
        assert!(!matches!(
            authorise_without_log(&record),
            Err(NameError::NeedSuccessionLog { .. })
        ));
    }

    #[test]
    fn a_log_that_is_not_the_names_is_refused() {
        let record = record_claiming_a_rotation();
        // An empty log is the inception state: the claim of position 3 is then
        // still a missing entry, not an acceptance.
        assert!(matches!(
            authorise_with_log(&record, &SuccessionLog::default()),
            Err(NameError::NeedSuccessionLog { .. })
        ));
    }

    fn restricted(s: &str) -> bool {
        is_restricted_destination(s.parse().unwrap())
    }

    #[test]
    fn refuses_non_public_destinations() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "240.0.0.1",
            "64:ff9b::a00:1",
            "fec0::1",
            "2001:db8::1",
            "2002::1",
            "2001::1",
            "3fff::1",
            "::10.0.0.1",
            "::ffff:100.64.0.1",
        ] {
            assert!(restricted(ip), "{ip} should be refused");
        }
    }

    #[test]
    fn accepts_public_destinations_and_opt_in() {
        for ip in [
            "93.184.216.34",
            "8.8.8.8",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
            "100.63.255.255",
            "100.128.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "2606:4700::1",
            "2001:200::1",
            "3fff:1000::1",
        ] {
            assert!(!restricted(ip), "{ip} should be allowed");
        }
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(!FetchPolicy::default().permits(local));
        assert!(FetchPolicy::allow_private().permits(local));
        for ip in [
            "100.64.0.1",
            "198.18.0.1",
            "240.0.0.1",
            "64:ff9b::a00:1",
            "fec0::1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!FetchPolicy::default().permits(ip), "{ip}");
            assert!(FetchPolicy::allow_private().permits(ip), "{ip}");
        }
    }
}
