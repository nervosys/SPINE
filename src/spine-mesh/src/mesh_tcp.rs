//! A TCP socket layer for the mesh — the piece that puts envelopes on a wire.
//!
//! `MeshNode` builds and signs envelopes but has never owned a socket, and until
//! now nothing in the workspace transmitted one: the mesh was a complete routing
//! and gossip design with no transport under it. This module supplies the
//! missing half, and with it [`NameTransport`] gains a real implementation, so
//! name resolution runs between separate processes rather than only inside a
//! test harness.
//!
//! ## Every connection is bidirectional
//!
//! The design decision that matters here: a request is answered on the socket it
//! arrived on, never by dialing the asker back. Routing replies through an
//! address book would mean every responder had to be separately introduced to
//! every asker before it could answer — a bootstrapping problem in the general
//! case, and simply impossible through NAT, where the asker has no dialable
//! address.
//!
//! So both directions are symmetric. Whether a connection was dialed or
//! accepted, it gets a reader task feeding the shared inbound channel and a
//! write half usable as a [`SocketTransport`] for replies. The only asymmetry
//! left is who opened it.
//!
//! ## Framing
//!
//! A 4-byte big-endian length prefix followed by a JSON-serialized
//! [`MeshEnvelope`]. Length-prefixed rather than delimiter-scanned because an
//! envelope carries signatures and arbitrary metadata — any delimiter would need
//! escaping, and an escaping bug in a security-carrying frame is a poor trade
//! for four bytes. [`MAX_FRAME_BYTES`] bounds an allocation *before* it is made,
//! so a peer cannot induce an out-of-memory abort by announcing a huge frame.
//!
//! ## Connection reuse
//!
//! Dialing per message would put a TCP handshake in front of every DHT hop, and
//! a lookup is several hops deep. Connections are pooled per peer and re-dialed
//! once on write failure — the common case being a peer that restarted, where a
//! single transparent retry is the difference between a stalled lookup and an
//! invisible reconnect.

use async_trait::async_trait;
use dashmap::DashMap;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex, Notify, OwnedSemaphorePermit, Semaphore};

use ed25519_dalek::SigningKey;
use spine_session::handshake::{
    HandshakeError, Initiator, Responder, Session, MAX_HANDSHAKE_BYTES,
};

use crate::mesh::MeshEnvelope;
use crate::naming_mesh::{MeshNameResolver, NameMeshError, NameTransport};
use crate::AgentId;

/// Largest envelope accepted, in bytes. Generous for a record with links and
/// metadata; far below anything that could exhaust memory.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Most JSON values and object keys one envelope may hold.
///
/// A frame is bounded in bytes, but an envelope carries `serde_json::Value`s
/// (`KnowledgeSync` entries, application data, message content), and a `Value`
/// is about 32 bytes for a two-byte `0,`: 4 MiB of small items would decode to
/// some 64 MiB, and the inbound queue holds [`INBOUND_QUEUE`] envelopes. The
/// bound keeps the items-per-byte ratio of the wire (`MAX_BODY_ITEMS` for a
/// 16 MiB body). The figures are estimates from type sizes, not measurements.
pub const MAX_ENVELOPE_ITEMS: usize = 262_144;

pub use spine_protocol::json_bound::json_items_within;

/// Decode one envelope, refusing one over [`MAX_ENVELOPE_ITEMS`] before any
/// of it is allocated.
pub fn decode_envelope(bytes: &[u8]) -> Result<MeshEnvelope, String> {
    if !json_items_within(bytes, MAX_ENVELOPE_ITEMS) {
        return Err(format!(
            "envelope holds more than {MAX_ENVELOPE_ITEMS} JSON items"
        ));
    }
    serde_json::from_slice(bytes).map_err(|e| e.to_string())
}

/// Encode one envelope, refusing what a peer would refuse to decode.
fn encode_envelope(envelope: &MeshEnvelope) -> Result<Vec<u8>, NameMeshError> {
    let body = serde_json::to_vec(envelope)
        .map_err(|e| NameMeshError::Transport(format!("encode: {e}")))?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(NameMeshError::Transport(format!(
            "envelope of {} bytes exceeds the {MAX_FRAME_BYTES}-byte limit",
            body.len()
        )));
    }
    if !json_items_within(&body, MAX_ENVELOPE_ITEMS) {
        return Err(NameMeshError::Transport(format!(
            "envelope holds more than {MAX_ENVELOPE_ITEMS} JSON items"
        )));
    }
    Ok(body)
}

/// Depth of the inbound queue before backpressure applies.
pub const INBOUND_QUEUE: usize = 64;
/// Address and identity registries each have a fixed entry budget.
pub const MAX_KNOWN_PEERS: usize = 1024;

/// Bounds for a mesh socket, including time waiting for a complete frame.
/// Incoming and outgoing TCP connections each have their own admission budget.
#[derive(Debug, Clone, Copy)]
pub struct ConnectionLimits {
    pub max_connections: usize,
    pub handshake_timeout: Duration,
    pub frame_timeout: Duration,
    pub queue_timeout: Duration,
    pub write_timeout: Duration,
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self {
            max_connections: 64,
            handshake_timeout: Duration::from_secs(10),
            frame_timeout: Duration::from_secs(60),
            queue_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_secs(10),
        }
    }
}

impl ConnectionLimits {
    pub fn validate(&self) -> Result<(), NameMeshError> {
        if self.max_connections == 0
            || self.max_connections > 1024
            || [
                self.handshake_timeout,
                self.frame_timeout,
                self.queue_timeout,
                self.write_timeout,
            ]
            .iter()
            .any(|duration| duration.is_zero() || *duration > Duration::from_secs(3600))
        {
            return Err(NameMeshError::Transport(
                "invalid mesh connection limits".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Default)]
struct ConnectionState {
    closed: AtomicBool,
    shutdown: Notify,
}

impl ConnectionState {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.shutdown.notify_one();
    }
    async fn until_closed(&self) {
        // notify_one retains a permit, so closing between the check and wait
        // cannot leave the reader stranded.
        while !self.is_closed() {
            self.shutdown.notified().await;
        }
    }
}

// Dropping a send after its first write may leave a partial frame (and an
// advanced AEAD counter). Such a socket must never be reused.
struct WriteGuard {
    state: Arc<ConnectionState>,
    complete: bool,
}
impl Drop for WriteGuard {
    fn drop(&mut self) {
        if !self.complete {
            self.state.close();
        }
    }
}

struct ClosedOnDrop(Arc<ConnectionState>);
impl Drop for ClosedOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

// ───────────────────────────────── Framing ─────────────────────────────────

/// Write a length-prefixed envelope.
pub async fn write_envelope<W>(w: &mut W, envelope: &MeshEnvelope) -> Result<(), NameMeshError>
where
    W: AsyncWriteExt + Unpin,
{
    let body = encode_envelope(envelope)?;
    // One buffer, one write: a split header/body write can interleave with a
    // concurrent writer on the same socket and corrupt the stream.
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_be_bytes());
    frame.extend_from_slice(&body);
    w.write_all(&frame)
        .await
        .map_err(|e| NameMeshError::Transport(format!("write: {e}")))?;
    w.flush()
        .await
        .map_err(|e| NameMeshError::Transport(format!("flush: {e}")))
}

/// Largest buffer reserved before any body byte has arrived.
const BODY_PREALLOC: usize = 16 * 1024;

/// Read exactly `len` bytes, allocating in proportion to what has arrived.
///
/// A peer controls `len` (up to the caller's frame limit) before it has sent a
/// single body byte, so reserving `len` up front would let each idle connection
/// pin a full frame buffer. This reserves a small amount and lets the buffer
/// grow as bytes are actually received. A stream that ends early is an
/// `UnexpectedEof` error, as with `read_exact`.
async fn read_body<R>(r: &mut R, len: usize) -> std::io::Result<Vec<u8>>
where
    R: AsyncReadExt + Unpin,
{
    let mut body = Vec::with_capacity(len.min(BODY_PREALLOC));
    let got = (&mut *r).take(len as u64).read_to_end(&mut body).await?;
    if got != len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("stream ended after {got} of {len} bytes"),
        ));
    }
    Ok(body)
}

/// Read one length-prefixed envelope.
///
/// `Ok(None)` is a clean end-of-stream — an ordinary disconnect, not an error.
pub async fn read_envelope<R>(r: &mut R) -> Result<Option<MeshEnvelope>, NameMeshError>
where
    R: AsyncReadExt + Unpin,
{
    let mut len_bytes = [0u8; 4];
    match r.read_exact(&mut len_bytes).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(NameMeshError::Transport(format!("read length: {e}"))),
    }

    let len = u32::from_be_bytes(len_bytes) as usize;
    // Checked before allocating, so the announced size cannot itself be the attack.
    if len > MAX_FRAME_BYTES {
        return Err(NameMeshError::Transport(format!(
            "peer announced a {len}-byte frame, over the {MAX_FRAME_BYTES}-byte limit"
        )));
    }
    if len == 0 {
        return Err(NameMeshError::Transport("zero-length frame".into()));
    }

    let body = read_body(r, len)
        .await
        .map_err(|e| NameMeshError::Transport(format!("read body: {e}")))?;
    decode_envelope(&body)
        .map(Some)
        .map_err(|e| NameMeshError::Transport(format!("decode: {e}")))
}

// ──────────────────────────── Per-socket transport ──────────────────────────

/// A [`NameTransport`] bound to one socket.
///
/// It ignores the envelope's addressee and writes to its own connection, which
/// is exactly what answering a request requires.
#[derive(Clone)]
pub struct SocketTransport {
    writer: Arc<Mutex<Box<dyn AsyncWrite + Send + Unpin>>>,
    closed: Arc<ConnectionState>,
    limits: ConnectionLimits,
    /// The mesh key the transport beneath this socket has already
    /// authenticated for the whole connection (QUIC), if any. `None` for a
    /// socket nothing has authenticated.
    peer: Option<[u8; 32]>,
}

impl std::fmt::Debug for SocketTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocketTransport").finish_non_exhaustive()
    }
}

impl SocketTransport {
    /// Wrap any writer as a reply path. Used by transports (such as QUIC) that
    /// manage their own streams rather than going through `attach`.
    pub fn from_writer(writer: impl AsyncWrite + Send + Unpin + 'static) -> Self {
        Self::new(writer)
    }

    /// As [`SocketTransport::from_writer`], for a stream on a connection whose
    /// peer has already proved the mesh key `peer` (the QUIC transport's
    /// first-stream handshake). Frames on it are not sealed at this layer; the
    /// authenticated key is surfaced through [`ReplyPath::authenticated_peer`].
    pub fn from_authenticated_writer(
        writer: impl AsyncWrite + Send + Unpin + 'static,
        peer: [u8; 32],
    ) -> Self {
        let mut transport = Self::new(writer);
        transport.peer = Some(peer);
        transport
    }

    fn new(writer: impl AsyncWrite + Send + Unpin + 'static) -> Self {
        Self {
            writer: Arc::new(Mutex::new(Box::new(writer))),
            closed: Arc::new(ConnectionState::default()),
            limits: ConnectionLimits::default(),
            peer: None,
        }
    }
}

#[async_trait]
impl NameTransport for SocketTransport {
    async fn send(&self, envelope: MeshEnvelope) -> Result<(), NameMeshError> {
        let mut guard = self.writer.lock().await;
        if self.closed.is_closed() {
            return Err(NameMeshError::Transport("mesh connection is closed".into()));
        }
        let mut write = WriteGuard {
            state: self.closed.clone(),
            complete: false,
        };
        let result = tokio::time::timeout(
            self.limits.write_timeout,
            write_envelope(&mut *guard, &envelope),
        )
        .await
        .map_err(|_| NameMeshError::Transport("mesh write deadline exceeded".into()))?;
        write.complete = result.is_ok();
        result
    }
}

/// How to answer an envelope: on the connection it arrived on, in whichever
/// mode that connection uses.
#[derive(Debug, Clone)]
pub enum ReplyPath {
    Plain(SocketTransport),
    Secure(SecureSocketTransport),
}

impl ReplyPath {
    /// The mesh key the connection's peer proved, if the transport
    /// authenticated one: the session key on `Secure`, the first-stream
    /// handshake key on a QUIC stream, `None` on an unauthenticated socket.
    pub fn authenticated_peer(&self) -> Option<[u8; 32]> {
        match self {
            Self::Plain(path) => path.peer,
            Self::Secure(path) => Some(path.peer_identity),
        }
    }
    pub(crate) fn close(&self) {
        match self {
            Self::Plain(path) => path.closed.close(),
            Self::Secure(path) => path.closed.close(),
        }
    }
    pub(crate) fn is_closed(&self) -> bool {
        match self {
            Self::Plain(path) => path.closed.is_closed(),
            Self::Secure(path) => path.closed.is_closed(),
        }
    }
}

#[async_trait]
impl NameTransport for ReplyPath {
    async fn send(&self, envelope: MeshEnvelope) -> Result<(), NameMeshError> {
        match self {
            ReplyPath::Plain(t) => t.send(envelope).await,
            ReplyPath::Secure(t) => t.send(envelope).await,
        }
    }
}

/// An envelope that arrived, together with the way to answer it.
#[derive(Debug)]
pub struct Inbound {
    pub envelope: MeshEnvelope,
    /// Write back on the connection it came from.
    pub reply: ReplyPath,
}

/// Read envelopes off one connection until it closes, forwarding each.
///
/// A framing error closes the connection rather than being tolerated: after one,
/// the stream position is unknown and continuing would be parsing garbage.
async fn read_loop<R: AsyncRead + Unpin>(
    mut reader: R,
    reply: SocketTransport,
    inbound: mpsc::Sender<Inbound>,
) {
    let _closed = ClosedOnDrop(reply.closed.clone());
    loop {
        let next = tokio::select! {
            _ = reply.closed.until_closed() => return,
            next = tokio::time::timeout(reply.limits.frame_timeout, read_envelope(&mut reader)) => next,
        };
        match next {
            Err(_) => return,
            Ok(next) => match next {
                Ok(Some(envelope)) => {
                    let item = Inbound {
                        envelope,
                        reply: ReplyPath::Plain(reply.clone()),
                    };
                    tokio::select! {
                        _ = reply.closed.until_closed() => return,
                        result = tokio::time::timeout(reply.limits.queue_timeout, inbound.send(item)) => {
                            if !matches!(result, Ok(Ok(()))) { return; }
                        }
                    }
                }
                Ok(None) => return, // clean disconnect
                Err(e) => {
                    tracing::debug!("mesh connection closed after a framing error: {e}");
                    return;
                }
            },
        }
    }
}

/// Wire up a connection in both directions: pool its writer, read from it.
///
/// Generic over the stream so TCP, WebSocket, and QUIC all reuse one path —
/// the framing, the reply plumbing, and the encryption are transport-agnostic,
/// and only the way a connection is established differs.
pub fn attach<S>(stream: S, inbound: mpsc::Sender<Inbound>) -> SocketTransport
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    attach_bounded(stream, inbound, ConnectionLimits::default(), None)
}

pub(crate) fn attach_bounded<S>(
    stream: S,
    inbound: mpsc::Sender<Inbound>,
    limits: ConnectionLimits,
    permit: Option<OwnedSemaphorePermit>,
) -> SocketTransport
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (reader, writer) = tokio::io::split(stream);
    let mut transport = SocketTransport::new(writer);
    transport.limits = limits;
    let reply = transport.clone();
    tokio::spawn(async move {
        let _permit = permit;
        read_loop(reader, reply.clone(), inbound).await;
        let _ = tokio::time::timeout(limits.write_timeout, async {
            let mut writer =
                std::mem::replace(&mut *reply.writer.lock().await, Box::new(tokio::io::sink()));
            writer.shutdown().await
        })
        .await;
    });
    transport
}

// ─────────────────────────── Encrypted connections ──────────────────────────

/// Perform the dialing half of a [`spine_session::handshake`] over a socket.
///
/// `expected_peer` pins the far end to the mesh identity we meant to reach.
/// Passing `None` is the bootstrap case: dialing an address whose identity is
/// genuinely not yet known.
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    signing: &SigningKey,
    expected_peer: Option<&[u8; 32]>,
) -> Result<Session, NameMeshError> {
    client_handshake_with_context(stream, signing, expected_peer, &[]).await
}

/// Like [`client_handshake`], binding the hybrid handshake transcript to an
/// outer transport `channel_context` (for example an RFC 5705 TLS 1.3 exporter
/// value from QUIC or TLS).
pub async fn client_handshake_with_context<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    signing: &SigningKey,
    expected_peer: Option<&[u8; 32]>,
    channel_context: &[u8],
) -> Result<Session, NameMeshError> {
    tokio::time::timeout(
        ConnectionLimits::default().handshake_timeout,
        client_handshake_inner(stream, signing, expected_peer, channel_context),
    )
    .await
    .map_err(|_| NameMeshError::Transport("mesh handshake deadline exceeded".into()))?
}

async fn client_handshake_inner<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    signing: &SigningKey,
    expected_peer: Option<&[u8; 32]>,
    channel_context: &[u8],
) -> Result<Session, NameMeshError> {
    // The checked entry point: a channel context over the limit is refused
    // here, before a byte is sent, as the responder would refuse it.
    let (initiator, msg1) = Initiator::try_start_with_context(signing, channel_context)
        .map_err(|e| NameMeshError::Transport(format!("mesh handshake refused: {e}")))?;
    write_frame(stream, &msg1).await?;
    let msg2 = read_frame(stream, MAX_HANDSHAKE_BYTES)
        .await?
        .ok_or_else(|| NameMeshError::Transport("peer closed during handshake".into()))?;
    let finished = initiator
        .respond(&msg2, expected_peer)
        .map_err(|e| match e {
            // Distinct from every other handshake failure: the peer proved a
            // valid key, just not the one this dial was pinned to.
            HandshakeError::WrongPeer { expected, got } => {
                NameMeshError::PinMismatch { expected, got }
            }
            other => NameMeshError::Transport(format!("handshake: {other}")),
        })?;
    write_frame(stream, &finished.confirm).await?;
    Ok(finished.session)
}

/// A short, log-safe rendering of a mesh key.
pub(crate) fn hex_prefix(key: &[u8; 32]) -> String {
    key.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Record `key` as the identity expected at `agent` unless one is already
/// recorded, and only while the table has room. A first claim stands: a later
/// referral (unsigned) cannot replace it. Callers that need the bound to be
/// exact hold their own lock around it.
pub(crate) fn pin_if_absent(map: &DashMap<AgentId, [u8; 32]>, agent: AgentId, key: [u8; 32]) {
    if map.len() >= MAX_KNOWN_PEERS && !map.contains_key(&agent) {
        return;
    }
    let _ = map.entry(agent).or_insert(key);
}

/// Identity pins for dials made to a bare address (seeds), shared by the TCP,
/// WebSocket and QUIC transports, and the count of dials refused on a mismatch.
///
/// A pin comes from one of two places: an operator-configured key
/// ([`PinBook::set`]), or the key a first contact proved ([`PinBook::record`]).
/// Either way every later dial to that address in this process must prove the
/// same key. Pins live in memory only; a restart forgets recorded ones, and a
/// seed's first contact after a restart is trust on first use again unless its
/// key is configured.
#[derive(Debug, Default)]
pub struct PinBook {
    endpoints: DashMap<String, [u8; 32]>,
    mismatches: std::sync::atomic::AtomicU64,
    id_mismatches: std::sync::atomic::AtomicU64,
}

impl PinBook {
    /// The key a dial to `endpoint` must prove, if one is pinned.
    pub fn expected(&self, endpoint: &str) -> Option<[u8; 32]> {
        self.endpoints.get(endpoint).map(|e| *e.value())
    }

    /// Pin `endpoint` to an operator-supplied key, replacing any recorded one.
    pub fn set(&self, endpoint: &str, key: [u8; 32]) -> Result<(), NameMeshError> {
        if self.endpoints.len() >= MAX_KNOWN_PEERS && !self.endpoints.contains_key(endpoint) {
            return Err(NameMeshError::Transport(
                "too many pinned endpoints; refusing another".into(),
            ));
        }
        self.endpoints.insert(endpoint.to_string(), key);
        Ok(())
    }

    /// Record the key that answered at `endpoint`, keeping an existing pin.
    pub fn record(&self, endpoint: &str, key: [u8; 32]) {
        if self.endpoints.len() >= MAX_KNOWN_PEERS && !self.endpoints.contains_key(endpoint) {
            tracing::warn!("pin table full; first contact with a seed address is not recorded");
            return;
        }
        let _ = self.endpoints.entry(endpoint.to_string()).or_insert(key);
    }

    /// Dials refused so far because the peer proved a key other than the one
    /// pinned for it.
    pub fn mismatches(&self) -> u64 {
        self.mismatches.load(Ordering::Relaxed)
    }

    /// (Agent id, key) pairs refused so far because the id is not
    /// `AgentId::from_public_key` of the key.
    pub fn id_mismatches(&self) -> u64 {
        self.id_mismatches.load(Ordering::Relaxed)
    }

    /// Whether `agent` is the id `key` determines. A pair that fails is counted
    /// and logged; the caller must drop it (learn no address, record no pin).
    pub(crate) fn admit_pair(&self, agent: &AgentId, key: &[u8; 32]) -> bool {
        if agent.is_derived_from(key) {
            return true;
        }
        self.id_mismatches.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            key = %hex_prefix(key),
            "agent id is not derived from the key it is paired with; pair dropped"
        );
        false
    }

    /// Record the key a completed handshake proved for the dialed `agent`, as
    /// [`pin_if_absent`] does, but only if `agent` is derived from that key.
    /// Otherwise the dial fails: the peer is not the agent that was dialed.
    pub(crate) fn pin_proved(
        &self,
        map: &DashMap<AgentId, [u8; 32]>,
        agent: &AgentId,
        key: [u8; 32],
    ) -> Result<(), NameMeshError> {
        if !self.admit_pair(agent, &key) {
            return Err(NameMeshError::Transport(
                "peer proved a key that does not derive the agent id dialed".into(),
            ));
        }
        pin_if_absent(map, *agent, key);
        Ok(())
    }

    /// Pass a handshake result through, counting and logging a pin mismatch.
    /// The dial still fails: there is no fallback to an unpinned connection.
    pub fn observe<T>(
        &self,
        peer: &str,
        result: Result<T, NameMeshError>,
    ) -> Result<T, NameMeshError> {
        if let Err(NameMeshError::PinMismatch { expected, got }) = &result {
            self.mismatches.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(%peer, %expected, %got, "mesh identity pin mismatch; dial refused");
        }
        result
    }
}

/// Perform the accepting half of a handshake over a socket.
pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    signing: &SigningKey,
) -> Result<Session, NameMeshError> {
    server_handshake_with_context(stream, signing, &[]).await
}

/// Like [`server_handshake`], binding the hybrid handshake transcript to an
/// outer transport `channel_context`.
pub async fn server_handshake_with_context<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    signing: &SigningKey,
    channel_context: &[u8],
) -> Result<Session, NameMeshError> {
    tokio::time::timeout(
        ConnectionLimits::default().handshake_timeout,
        server_handshake_inner(stream, signing, channel_context),
    )
    .await
    .map_err(|_| NameMeshError::Transport("mesh handshake deadline exceeded".into()))?
}

async fn server_handshake_inner<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    signing: &SigningKey,
    channel_context: &[u8],
) -> Result<Session, NameMeshError> {
    let msg1 = read_frame(stream, MAX_HANDSHAKE_BYTES)
        .await?
        .ok_or_else(|| NameMeshError::Transport("peer closed during handshake".into()))?;
    let accepted = Responder::accept_with_context(signing, &msg1, channel_context)
        .map_err(|e| NameMeshError::Transport(format!("handshake: {e}")))?;
    write_frame(stream, &accepted.reply).await?;
    let msg3 = read_frame(stream, MAX_HANDSHAKE_BYTES)
        .await?
        .ok_or_else(|| {
            NameMeshError::Transport("peer closed before handshake confirmation".into())
        })?;
    accepted
        .pending
        .finish(&msg3, None)
        .map_err(|e| NameMeshError::Transport(format!("handshake: {e}")))
}

/// Write raw length-prefixed bytes — used for handshake messages, which are not
/// yet envelopes and are not yet encrypted.
async fn write_frame<W>(w: &mut W, bytes: &[u8]) -> Result<(), NameMeshError>
where
    W: AsyncWriteExt + Unpin,
{
    let mut frame = Vec::with_capacity(4 + bytes.len());
    frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    frame.extend_from_slice(bytes);
    w.write_all(&frame)
        .await
        .map_err(|e| NameMeshError::Transport(format!("write: {e}")))?;
    w.flush()
        .await
        .map_err(|e| NameMeshError::Transport(format!("flush: {e}")))
}

/// Read raw length-prefixed bytes, bounded by `max`.
async fn read_frame<R>(r: &mut R, max: usize) -> Result<Option<Vec<u8>>, NameMeshError>
where
    R: AsyncReadExt + Unpin,
{
    let mut len_bytes = [0u8; 4];
    match r.read_exact(&mut len_bytes).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(NameMeshError::Transport(format!("read length: {e}"))),
    }
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len > max || len == 0 {
        return Err(NameMeshError::Transport(format!(
            "frame of {len} bytes is outside the accepted range (1..={max})"
        )));
    }
    let body = read_body(r, len)
        .await
        .map_err(|e| NameMeshError::Transport(format!("read body: {e}")))?;
    Ok(Some(body))
}

/// A [`NameTransport`] over an encrypted session.
///
/// The session holds per-direction AEAD counters, so sealing must be serialized;
/// the mutex is what guarantees two concurrent sends can never be handed the
/// same nonce.
#[derive(Clone)]
pub struct SecureSocketTransport {
    inner: Arc<Mutex<SecureWriter>>,
    closed: Arc<ConnectionState>,
    limits: ConnectionLimits,
    peer_identity: [u8; 32],
}

struct SecureWriter {
    writer: Box<dyn AsyncWrite + Send + Unpin>,
    session: Arc<Mutex<Session>>,
}

impl std::fmt::Debug for SecureSocketTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecureSocketTransport")
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl NameTransport for SecureSocketTransport {
    async fn send(&self, envelope: MeshEnvelope) -> Result<(), NameMeshError> {
        let body = encode_envelope(&envelope)?;
        let mut guard = self.inner.lock().await;
        if self.closed.is_closed() {
            return Err(NameMeshError::Transport(
                "secure mesh connection is closed".into(),
            ));
        }
        let mut write = WriteGuard {
            state: self.closed.clone(),
            complete: false,
        };
        // Seal and write under one lock: releasing between them would let a
        // second sender interleave and deliver frames out of counter order,
        // which the receiver correctly refuses.
        let sealed = {
            let mut session = guard.session.lock().await;
            session
                .seal(&body)
                .map_err(|e| NameMeshError::Transport(format!("seal: {e}")))?
        };
        let result = tokio::time::timeout(
            self.limits.write_timeout,
            write_frame(&mut guard.writer, &sealed),
        )
        .await
        .map_err(|_| NameMeshError::Transport("secure mesh write deadline exceeded".into()))?;
        write.complete = result.is_ok();
        result
    }
}

/// Read encrypted envelopes off one connection until it closes.
async fn secure_read_loop<R: AsyncRead + Unpin>(
    mut reader: R,
    session: Arc<Mutex<Session>>,
    reply: SecureSocketTransport,
    inbound: mpsc::Sender<Inbound>,
) {
    let _closed = ClosedOnDrop(reply.closed.clone());
    loop {
        let next = tokio::select! {
            _ = reply.closed.until_closed() => return,
            next = tokio::time::timeout(reply.limits.frame_timeout,
                read_frame(&mut reader, MAX_FRAME_BYTES + 1024)) => next,
        };
        let frame = match next {
            Err(_) => return,
            Ok(next) => match next {
                Ok(Some(f)) => f,
                Ok(None) => return,
                Err(e) => {
                    tracing::debug!("secure mesh connection closed: {e}");
                    return;
                }
            },
        };
        let plaintext = {
            let mut s = session.lock().await;
            match s.open(&frame) {
                Ok(p) => p,
                Err(e) => {
                    // An authentication failure means tampering, replay, or a
                    // desynchronized stream. None is recoverable — the session
                    // keys and counters are no longer trustworthy.
                    tracing::warn!("dropping secure mesh connection: {e}");
                    return;
                }
            }
        };
        let envelope: MeshEnvelope = match decode_envelope(&plaintext) {
            Ok(e) => e,
            Err(e) => {
                tracing::debug!("undecodable envelope on a secure connection: {e}");
                return;
            }
        };
        let item = Inbound {
            envelope,
            reply: ReplyPath::Secure(reply.clone()),
        };
        tokio::select! {
            _ = reply.closed.until_closed() => return,
            result = tokio::time::timeout(reply.limits.queue_timeout, inbound.send(item)) => {
                if !matches!(result, Ok(Ok(()))) { return; }
            }
        }
    }
}

/// Wire up an encrypted connection in both directions.
pub fn attach_secure<S>(
    stream: S,
    session: Session,
    inbound: mpsc::Sender<Inbound>,
) -> SecureSocketTransport
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    attach_secure_bounded(stream, session, inbound, ConnectionLimits::default(), None)
}

pub(crate) fn attach_secure_bounded<S>(
    stream: S,
    session: Session,
    inbound: mpsc::Sender<Inbound>,
    limits: ConnectionLimits,
    permit: Option<OwnedSemaphorePermit>,
) -> SecureSocketTransport
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (reader, writer) = tokio::io::split(stream);
    let peer_identity = *session.peer_identity();
    let session = Arc::new(Mutex::new(session));
    let transport = SecureSocketTransport {
        inner: Arc::new(Mutex::new(SecureWriter {
            writer: Box::new(writer),
            session: session.clone(),
        })),
        closed: Arc::new(ConnectionState::default()),
        limits,
        peer_identity,
    };
    let reply = transport.clone();
    tokio::spawn(async move {
        let _permit = permit;
        secure_read_loop(reader, session, reply.clone(), inbound).await;
        let _ = tokio::time::timeout(limits.write_timeout, async {
            let mut writer = std::mem::replace(
                &mut reply.inner.lock().await.writer,
                Box::new(tokio::io::sink()),
            );
            writer.shutdown().await
        })
        .await;
    });
    transport
}

// ──────────────────────────────── Transport ────────────────────────────────

/// A pooled TCP transport for mesh envelopes.
#[derive(Debug)]
pub struct TcpNameTransport {
    /// Where each agent can be reached.
    addresses: DashMap<AgentId, SocketAddr>,
    /// Live outbound connections, one per peer.
    pool: DashMap<AgentId, ReplyPath>,
    /// Connections opened to bare addresses during bootstrap, keyed by endpoint
    /// because the peer behind them has no known identity yet.
    bootstrap: DashMap<String, ReplyPath>,
    /// Expected mesh identity per peer, used to pin the handshake.
    ///
    /// Written by [`TcpNameTransport::set_identity`], by every hello, ack and
    /// referral that names the peer's key (`NameTransport::learn_peer`), and by
    /// the first handshake with a peer nothing named. Not persisted.
    identities: DashMap<AgentId, [u8; 32]>,
    /// Pins for bare seed addresses, see [`PinBook`].
    pins: PinBook,
    /// Everything read off any connection this transport opened.
    inbound: mpsc::Sender<Inbound>,
    /// Whether connections are encrypted.
    security: Security,
    connections: Arc<Semaphore>,
    limits: ConnectionLimits,
    contacts: std::sync::Mutex<()>,
}

/// How a transport protects its connections.
///
/// Plaintext is offered because mesh envelopes are independently signed, so
/// records cannot be forged either way — but it leaks *what an agent is looking
/// for*, which is usually a direct read on the agent's task. Encrypted is the
/// right default for anything crossing a network you do not own.
pub enum Security {
    /// No transport encryption. Signed envelopes only.
    Plaintext,
    /// ML-KEM-768 + Ed25519 handshake, AES-256-GCM frames.
    ///
    /// Boxed because a `SigningKey` dwarfs the empty `Plaintext` variant, and an
    /// un-boxed variant would size every `Security` — including a plaintext
    /// one — for the key it does not hold.
    Encrypted(Box<EncryptionConfig>),
}

/// Keys and parameters for an encrypted transport.
pub struct EncryptionConfig {
    /// The node's long-term mesh identity — the same Ed25519 key that places it
    /// in the DHT keyspace and signs its records.
    pub signing: SigningKey,
}

impl std::fmt::Debug for Security {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Security::Plaintext => f.write_str("Plaintext"),
            Security::Encrypted(_) => f.write_str("Encrypted"),
        }
    }
}

impl TcpNameTransport {
    /// Build a transport and the inbound stream its connections feed.
    ///
    /// The two come as a pair because a dialed connection is bidirectional: a
    /// response arrives on the socket the request went out on, so the transport
    /// must have somewhere to put it. Hand the receiver to [`pump`].
    pub fn new() -> (Arc<Self>, mpsc::Receiver<Inbound>) {
        Self::with_security(Security::Plaintext)
    }

    /// Build an encrypted transport keyed to this node's mesh identity.
    ///
    /// Every connection it opens performs an authenticated, forward-secret
    /// handshake, and pins the far end to the identity recorded for that peer.
    pub fn encrypted(signing: SigningKey) -> (Arc<Self>, mpsc::Receiver<Inbound>) {
        Self::with_security(Security::Encrypted(Box::new(EncryptionConfig { signing })))
    }

    /// Build a transport with an explicit security mode.
    pub fn with_security(security: Security) -> (Arc<Self>, mpsc::Receiver<Inbound>) {
        Self::with_limits(security, ConnectionLimits::default()).expect("valid default mesh limits")
    }

    /// Configure both outgoing admission and per-socket deadlines.
    pub fn with_limits(
        security: Security,
        limits: ConnectionLimits,
    ) -> Result<(Arc<Self>, mpsc::Receiver<Inbound>), NameMeshError> {
        limits.validate()?;
        let (tx, rx) = mpsc::channel(INBOUND_QUEUE);
        let transport = Arc::new(Self {
            addresses: DashMap::new(),
            pool: DashMap::new(),
            bootstrap: DashMap::new(),
            identities: DashMap::new(),
            pins: PinBook::default(),
            inbound: tx,
            security,
            connections: Arc::new(Semaphore::new(limits.max_connections)),
            limits,
            contacts: std::sync::Mutex::new(()),
        });
        Ok((transport, rx))
    }

    /// Whether connections are encrypted.
    pub fn is_encrypted(&self) -> bool {
        matches!(self.security, Security::Encrypted(_))
    }

    /// Record the mesh identity expected at a peer, so the handshake can pin it.
    ///
    /// Without this, a dial is unpinned: it still gets confidentiality and knows
    /// *who* answered, but cannot refuse an unexpected peer up front.
    /// New entries beyond [`MAX_KNOWN_PEERS`] are ignored; changed pins close
    /// any existing connection before further traffic can reuse it.
    pub fn set_identity(&self, agent: AgentId, identity: [u8; 32]) {
        let _contacts = self
            .contacts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !self.identities.contains_key(&agent) && self.identities.len() >= MAX_KNOWN_PEERS {
            return;
        }
        if self.identities.insert(agent, identity) != Some(identity) {
            self.evict(&agent);
        }
    }

    /// A sender for the same inbound stream, for a listener to share.
    pub fn inbound_sender(&self) -> mpsc::Sender<Inbound> {
        self.inbound.clone()
    }

    /// Dials refused because the peer proved a key other than the pinned one.
    pub fn pin_mismatches(&self) -> u64 {
        self.pins.mismatches()
    }

    /// Pairs refused because the agent id is not derived from the key.
    pub fn id_mismatches(&self) -> u64 {
        self.pins.id_mismatches()
    }

    /// Record where a peer can be reached. New entries beyond [`MAX_KNOWN_PEERS`]
    /// are ignored; existing contacts can still update their address.
    pub fn set_address(&self, agent: AgentId, addr: SocketAddr) {
        let _contacts = self
            .contacts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if !self.addresses.contains_key(&agent) && self.addresses.len() >= MAX_KNOWN_PEERS {
            return;
        }
        let previous = self.addresses.insert(agent, addr);
        // A genuinely changed address invalidates the pooled connection to the
        // old one; re-announcing the same address leaves it alone.
        if previous != Some(addr) {
            self.evict(&agent);
        }
    }

    /// Peers with a known address.
    pub fn known_addresses(&self) -> usize {
        self.addresses.len()
    }

    /// Currently pooled connections.
    pub fn pooled_connections(&self) -> usize {
        self.pool
            .iter()
            .filter(|entry| !entry.value().is_closed())
            .count()
    }

    /// Drop a peer's pooled connection, forcing a re-dial next time.
    pub fn evict(&self, agent: &AgentId) {
        if let Some((_, path)) = self.pool.remove(agent) {
            path.close();
        }
    }

    async fn connection(
        &self,
        agent: &AgentId,
        required: Option<[u8; 32]>,
    ) -> Result<ReplyPath, NameMeshError> {
        if let Some(existing) = self.pool.get(agent) {
            if !existing.value().is_closed()
                && required.is_none_or(|key| existing.value().authenticated_peer() == Some(key))
            {
                return Ok(existing.value().clone());
            }
        }
        self.evict(agent);
        let addr = self
            .addresses
            .get(agent)
            .map(|e| *e.value())
            .ok_or_else(|| NameMeshError::Transport(format!("no address known for {agent:?}")))?;

        self.pool.retain(|_, path| !path.is_closed());
        self.bootstrap.retain(|_, path| !path.is_closed());
        let permit = self.connections.clone().try_acquire_owned().map_err(|_| {
            NameMeshError::Transport("outbound mesh connection limit reached".into())
        })?;
        let mut stream =
            tokio::time::timeout(self.limits.handshake_timeout, TcpStream::connect(addr))
                .await
                .map_err(|_| NameMeshError::Transport("mesh dial deadline exceeded".into()))?
                .map_err(|e| NameMeshError::Transport(format!("dial {addr}: {e}")))?;
        // Envelopes are small and latency-sensitive; Nagle would add up to a
        // 40 ms delay per DHT hop for no benefit.
        let _ = stream.set_nodelay(true);

        let transport = match &self.security {
            Security::Plaintext => ReplyPath::Plain(attach_bounded(
                stream,
                self.inbound.clone(),
                self.limits,
                Some(permit),
            )),
            Security::Encrypted(cfg) => {
                let signing = &cfg.signing;
                // Pin the far end to the identity we meant to reach, when we
                // know it. The keyspace id and the handshake key are the same
                // Ed25519 key, so "the peer I dialed" and "the peer whose
                // records I would trust" are one fact.
                let expected = required.or_else(|| self.expected_identity(agent));
                let outcome = tokio::time::timeout(
                    self.limits.handshake_timeout,
                    client_handshake_inner(&mut stream, signing, expected.as_ref(), &[]),
                )
                .await
                .map_err(|_| NameMeshError::Transport("mesh handshake deadline exceeded".into()))?;
                let session = self
                    .pins
                    .observe(&format!("{agent:?} at {addr}"), outcome)?;
                // Nothing named the key expected here (a bare `set_address`):
                // the first handshake fixes it, and every later dial to this
                // peer must prove the same one.
                if expected.is_none() {
                    let _contacts = self
                        .contacts
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    self.pins
                        .pin_proved(&self.identities, agent, *session.peer_identity())?;
                }
                ReplyPath::Secure(attach_secure_bounded(
                    stream,
                    session,
                    self.inbound.clone(),
                    self.limits,
                    Some(permit),
                ))
            }
        };
        if let Some(old) = self.pool.insert(*agent, transport.clone()) {
            old.close();
        }
        Ok(transport)
    }

    /// The mesh identity expected at a peer's address, if it has been recorded.
    fn expected_identity(&self, agent: &AgentId) -> Option<[u8; 32]> {
        self.identities.get(agent).map(|e| *e.value())
    }

    /// Send to one peer, re-dialing once if the pooled connection is dead.
    async fn deliver(&self, target: AgentId, envelope: &MeshEnvelope) -> Result<(), NameMeshError> {
        let required = match &envelope.payload {
            crate::mesh::MeshPayload::Application(message) => {
                if !self.is_encrypted() {
                    return Err(NameMeshError::Transport(
                        "application RPC requires encrypted, key-pinned TCP".into(),
                    ));
                }
                Some(message.recipient_key)
            }
            _ => None,
        };
        let conn = self.connection(&target, required).await?;
        let result = conn.send(envelope.clone()).await;
        if result.is_ok() {
            return result;
        }
        // The pooled socket was stale — most often a peer that restarted. Retry
        // once on a fresh connection, then report honestly.
        self.evict(&target);
        // Application delivery may already have reached the recipient. The
        // caller must inspect its original task id after reconnecting.
        if matches!(envelope.payload, crate::mesh::MeshPayload::Application(_)) {
            return result;
        }
        let conn = self.connection(&target, required).await?;
        conn.send(envelope.clone()).await
    }

    /// Open a connection to a bare address, for a peer with no known identity.
    ///
    /// Deliberately not pooled by [`AgentId`] — there is no agent id yet, which
    /// is the entire reason this path exists. It is keyed by endpoint instead and
    /// held only until bootstrap learns who answered, because the connection has
    /// to outlive the send: the ack comes back on it.
    ///
    /// The handshake here is unpinned even in encrypted mode. There is nothing to
    /// pin it to — the identity is what we are asking for — so the channel is
    /// confidential but the peer is only authenticated afterwards, by the
    /// signature over the key its ack carries.
    async fn provisional(&self, endpoint: &str) -> Result<ReplyPath, NameMeshError> {
        if let Some(existing) = self.bootstrap.get(endpoint) {
            if !existing.value().is_closed() {
                return Ok(existing.value().clone());
            }
        }
        if let Some((_, path)) = self.bootstrap.remove(endpoint) {
            path.close();
        }

        let addr: SocketAddr = endpoint
            .parse()
            .map_err(|e| NameMeshError::Transport(format!("bad seed address `{endpoint}`: {e}")))?;

        self.pool.retain(|_, path| !path.is_closed());
        self.bootstrap.retain(|_, path| !path.is_closed());
        let permit = self.connections.clone().try_acquire_owned().map_err(|_| {
            NameMeshError::Transport("outbound mesh connection limit reached".into())
        })?;
        let mut stream =
            tokio::time::timeout(self.limits.handshake_timeout, TcpStream::connect(addr))
                .await
                .map_err(|_| NameMeshError::Transport("mesh dial deadline exceeded".into()))?
                .map_err(|e| NameMeshError::Transport(format!("dial seed {addr}: {e}")))?;
        let _ = stream.set_nodelay(true);

        let path = match &self.security {
            Security::Plaintext => ReplyPath::Plain(attach_bounded(
                stream,
                self.inbound.clone(),
                self.limits,
                Some(permit),
            )),
            Security::Encrypted(cfg) => {
                // A seed configured with a key, or one already met in this
                // process, must prove that key. A bare address met for the
                // first time is accepted and its key recorded: that first
                // contact is trust on first use, and the only one.
                let expected = self.pins.expected(endpoint);
                let outcome = tokio::time::timeout(
                    self.limits.handshake_timeout,
                    client_handshake_inner(&mut stream, &cfg.signing, expected.as_ref(), &[]),
                )
                .await
                .map_err(|_| NameMeshError::Transport("mesh handshake deadline exceeded".into()))?;
                let session = self.pins.observe(endpoint, outcome)?;
                if expected.is_none() {
                    self.pins.record(endpoint, *session.peer_identity());
                }
                ReplyPath::Secure(attach_secure_bounded(
                    stream,
                    session,
                    self.inbound.clone(),
                    self.limits,
                    Some(permit),
                ))
            }
        };
        if let Some(old) = self.bootstrap.insert(endpoint.to_string(), path.clone()) {
            old.close();
        }
        Ok(path)
    }
}

#[async_trait]
impl NameTransport for TcpNameTransport {
    async fn send(&self, envelope: MeshEnvelope) -> Result<(), NameMeshError> {
        if let crate::mesh::MeshPayload::Application(message) = &envelope.payload {
            if !matches!(envelope.to, crate::mesh::MeshTarget::Agent(id) if id == message.recipient)
            {
                return Err(NameMeshError::Transport(
                    "application RPC must target its signed recipient".into(),
                ));
            }
        }
        match envelope.to {
            crate::mesh::MeshTarget::Agent(id) => self.deliver(id, &envelope).await,
            // A broadcast goes to every peer we can reach. Individual failures
            // are not fatal: an announcement is best-effort by nature.
            _ => {
                let peers: Vec<AgentId> = self.addresses.iter().map(|e| *e.key()).collect();
                for peer in peers {
                    let mut addressed = envelope.clone();
                    addressed.to = crate::mesh::MeshTarget::Agent(peer);
                    let _ = self.deliver(peer, &addressed).await;
                }
                Ok(())
            }
        }
    }

    async fn send_to(&self, endpoint: &str, envelope: MeshEnvelope) -> Result<(), NameMeshError> {
        if matches!(envelope.payload, crate::mesh::MeshPayload::Application(_)) {
            return Err(NameMeshError::Transport(
                "application RPC cannot use unpinned bootstrap delivery".into(),
            ));
        }
        self.provisional(endpoint).await?.send(envelope).await
    }

    /// Take the first endpoint that parses as a socket address.
    ///
    /// A peer may advertise `ws://…` or a hostname this transport cannot use;
    /// those are skipped rather than treated as an error, because the peer is
    /// describing itself to every transport at once, not just this one.
    async fn learn(&self, agent: AgentId, endpoints: &[String]) {
        if let Some(addr) = endpoints.iter().find_map(|e| e.parse::<SocketAddr>().ok()) {
            self.set_address(agent, addr);
        }
    }

    /// Learn the address, and on an encrypted transport pin the key a hello,
    /// ack or referral named for the peer, unless a key is already pinned.
    async fn learn_peer(&self, agent: AgentId, key: [u8; 32], endpoints: &[String]) {
        if !self.pins.admit_pair(&agent, &key) {
            return;
        }
        if self.is_encrypted() {
            let _contacts = self
                .contacts
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            pin_if_absent(&self.identities, agent, key);
        }
        self.learn(agent, endpoints).await;
    }

    async fn pin_endpoint(&self, endpoint: &str, key: [u8; 32]) -> Result<(), NameMeshError> {
        if !self.is_encrypted() {
            return Err(NameMeshError::Transport(
                "a plaintext transport cannot enforce a seed identity".into(),
            ));
        }
        self.pins.set(endpoint, key)
    }

    /// Drop the address, the pinned key and the pooled connection of a peer a
    /// referral named, after a dial to it met a node proving another key.
    async fn forget_peer(&self, agent: AgentId) {
        let _contacts = self
            .contacts
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        self.addresses.remove(&agent);
        self.identities.remove(&agent);
        self.evict(&agent);
    }

    async fn release(&self, endpoint: &str) {
        if let Some((_, path)) = self.bootstrap.remove(endpoint) {
            path.close();
        }
    }
}

// ───────────────────────────────── Listener ─────────────────────────────────

/// Accepts inbound mesh connections and feeds them to the same inbound stream.
#[derive(Debug)]
pub struct MeshListener {
    listener: TcpListener,
    limits: ConnectionLimits,
}

impl MeshListener {
    /// Bind a listener. Pass port 0 to let the OS choose.
    pub async fn bind(addr: SocketAddr) -> Result<Self, NameMeshError> {
        Self::bind_with_limits(addr, ConnectionLimits::default()).await
    }

    /// Bind with explicit admission and socket deadlines. Invalid limits fail closed.
    pub async fn bind_with_limits(
        addr: SocketAddr,
        limits: ConnectionLimits,
    ) -> Result<Self, NameMeshError> {
        limits.validate()?;
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| NameMeshError::Transport(format!("bind {addr}: {e}")))?;
        Ok(Self { listener, limits })
    }

    /// The address actually bound — the real port when 0 was requested.
    pub fn local_addr(&self) -> Result<SocketAddr, NameMeshError> {
        self.listener
            .local_addr()
            .map_err(|e| NameMeshError::Transport(format!("local_addr: {e}")))
    }

    /// Accept until the task is dropped, attaching each connection.
    ///
    /// Each connection reads on its own task, so one slow or malformed peer
    /// cannot block the others.
    pub async fn serve(self, inbound: mpsc::Sender<Inbound>) {
        self.serve_with(inbound, None).await
    }

    /// Accept connections, performing a server handshake when `signing` is given.
    ///
    /// The handshake runs on the connection's own task, so a peer that stalls
    /// mid-handshake cannot hold up the accept loop.
    pub async fn serve_with(self, inbound: mpsc::Sender<Inbound>, signing: Option<SigningKey>) {
        let admission = Arc::new(Semaphore::new(self.limits.max_connections));
        loop {
            match self.listener.accept().await {
                Ok((mut stream, peer)) => {
                    let Ok(permit) = admission.clone().try_acquire_owned() else {
                        // Refuse immediately; never queue unbounded accept tasks.
                        drop(stream);
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let inbound = inbound.clone();
                    let limits = self.limits;
                    match signing.clone() {
                        None => {
                            attach_bounded(stream, inbound, limits, Some(permit));
                        }
                        Some(key) => {
                            tokio::spawn(async move {
                                match tokio::time::timeout(
                                    limits.handshake_timeout,
                                    server_handshake_inner(&mut stream, &key, &[]),
                                )
                                .await
                                {
                                    Ok(Ok(session)) => {
                                        attach_secure_bounded(
                                            stream,
                                            session,
                                            inbound,
                                            limits,
                                            Some(permit),
                                        );
                                    }
                                    Ok(Err(e)) => {
                                        tracing::debug!("handshake with {peer} failed: {e}")
                                    }
                                    Err(_) => tracing::debug!("mesh handshake deadline exceeded"),
                                }
                            });
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!("mesh accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// Drive a resolver from an inbound stream until it closes.
///
/// Each envelope is answered on the connection it arrived on.
pub async fn pump(mut inbound: mpsc::Receiver<Inbound>, resolver: Arc<MeshNameResolver>) {
    while let Some(item) = inbound.recv().await {
        if let crate::mesh::MeshPayload::Application(message) = &item.envelope.payload {
            if item.reply.authenticated_peer() != Some(message.public_key) {
                continue;
            }
        }
        let now = resolver.now();
        let reply = item.reply.clone();
        resolver
            .handle_envelope_from_peer(
                &item.envelope,
                now,
                Some(&reply),
                item.reply.authenticated_peer(),
            )
            .await;
    }
}

/// Bind a listener, wire it to `resolver`, and start serving.
///
/// Returns the bound address. This is the one call a node needs to join the
/// mesh; everything above it is available separately for custom wiring.
pub async fn serve_node(
    bind_addr: SocketAddr,
    resolver: Arc<MeshNameResolver>,
    transport: Arc<TcpNameTransport>,
    inbound: mpsc::Receiver<Inbound>,
) -> Result<SocketAddr, NameMeshError> {
    serve_node_with(bind_addr, resolver, transport, inbound, None).await
}

/// As [`serve_node`], with an explicit signing key for accepted connections.
///
/// Pass the node's mesh identity when the transport is encrypted, so both
/// directions use the same key — the one that also signs its records.
pub async fn serve_node_with(
    bind_addr: SocketAddr,
    resolver: Arc<MeshNameResolver>,
    transport: Arc<TcpNameTransport>,
    inbound: mpsc::Receiver<Inbound>,
    signing: Option<SigningKey>,
) -> Result<SocketAddr, NameMeshError> {
    let listener = MeshListener::bind_with_limits(bind_addr, transport.limits).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(listener.serve_with(transport.inbound_sender(), signing));
    tokio::spawn(pump(inbound, resolver));
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_dial_with_an_oversized_channel_context_sends_nothing() {
        use tokio::io::AsyncReadExt;
        let (mut stream, mut peer) = tokio::io::duplex(4096);
        let key = SigningKey::from_bytes(&[47; 32]);
        let too_long = [0u8; spine_session::handshake::MAX_CHANNEL_CONTEXT_BYTES + 1];
        let refused = client_handshake_with_context(&mut stream, &key, None, &too_long).await;
        assert!(matches!(refused, Err(NameMeshError::Transport(_))));
        drop(stream);
        let mut sent = Vec::new();
        peer.read_to_end(&mut sent).await.unwrap();
        assert!(
            sent.is_empty(),
            "no handshake byte may leave before the check"
        );
    }
    use crate::identity::SigningIdentity;
    use crate::mesh::{MeshConfig, MeshNode, MeshPayload};
    use crate::naming::ResolveQuery;
    use ed25519_dalek::SigningKey;
    use spine_name::{Endpoint, NameRecord, SpineUri};
    use std::time::Duration;

    const NOW: u64 = 1_700_000_000;

    #[tokio::test]
    async fn reader_eof_invalidates_plain_and_secure_pooled_writers() {
        let (sender, _receiver) = mpsc::channel(4);
        let (stream, mut peer) = tokio::io::duplex(4096);
        let plain = ReplyPath::Plain(attach(stream, sender.clone()));
        peer.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !plain.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let node = MeshNode::new(
            SigningIdentity::from_seed("test", [44; 32]),
            MeshConfig::default(),
        );
        let envelope = node
            .create_envelope(crate::mesh::MeshTarget::Broadcast, MeshPayload::Ping(1))
            .unwrap();
        assert!(plain.send(envelope.clone()).await.is_err());

        let (mut stream, mut peer) = tokio::io::duplex(32768);
        let client_key = SigningKey::from_bytes(&[45; 32]);
        let server_key = SigningKey::from_bytes(&[46; 32]);
        let (client, server) = tokio::join!(
            client_handshake(&mut stream, &client_key, None),
            server_handshake(&mut peer, &server_key)
        );
        let session = client.unwrap();
        let _peer_session = server.unwrap();
        let secure = ReplyPath::Secure(attach_secure(stream, session, sender));
        peer.shutdown().await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !secure.is_closed() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(secure.send(envelope).await.is_err());
    }

    fn ping() -> MeshEnvelope {
        MeshNode::new(
            SigningIdentity::from_seed("limits", [51; 32]),
            MeshConfig::default(),
        )
        .create_envelope(crate::mesh::MeshTarget::Broadcast, MeshPayload::Ping(1))
        .unwrap()
    }

    #[test]
    fn contact_registries_are_bounded_and_existing_contacts_can_update() {
        let (transport, _receiver) = TcpNameTransport::new();
        let address: SocketAddr = "127.0.0.1:9440".parse().unwrap();
        let first = AgentId::new();
        transport.set_address(first, address);
        transport.set_identity(first, [57; 32]);
        for _ in 1..MAX_KNOWN_PEERS + 10 {
            let id = AgentId::new();
            transport.set_address(id, address);
            transport.set_identity(id, [57; 32]);
        }
        assert_eq!(transport.known_addresses(), MAX_KNOWN_PEERS);
        assert_eq!(transport.identities.len(), MAX_KNOWN_PEERS);
        let updated: SocketAddr = "127.0.0.1:9441".parse().unwrap();
        transport.set_address(first, updated);
        transport.set_identity(first, [58; 32]);
        assert_eq!(*transport.addresses.get(&first).unwrap(), updated);
        assert_eq!(transport.expected_identity(&first), Some([58; 32]));
    }

    #[tokio::test]
    async fn connection_limits_reject_invalid_policy() {
        for limits in [
            ConnectionLimits {
                max_connections: 0,
                ..Default::default()
            },
            ConnectionLimits {
                max_connections: 1025,
                ..Default::default()
            },
            ConnectionLimits {
                frame_timeout: Duration::ZERO,
                ..Default::default()
            },
            ConnectionLimits {
                write_timeout: Duration::ZERO,
                ..Default::default()
            },
        ] {
            assert!(
                MeshListener::bind_with_limits("127.0.0.1:0".parse().unwrap(), limits)
                    .await
                    .is_err()
            );
        }
    }

    // A controlled local writer that accepts one byte and then remains pending.
    // This exercises caller cancellation without relying on OS socket buffers.
    struct PausedWriter {
        started: Arc<Notify>,
        written: bool,
    }
    impl AsyncWrite for PausedWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            if self.written {
                return std::task::Poll::Pending;
            }
            self.written = true;
            self.started.notify_one();
            std::task::Poll::Ready(Ok(bytes.len().min(1)))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn cancelling_a_partial_write_retires_plain_and_secure_sockets() {
        let started = Arc::new(Notify::new());
        let plain = ReplyPath::Plain(SocketTransport::from_writer(PausedWriter {
            started: started.clone(),
            written: false,
        }));
        let sending = plain.clone();
        let job = tokio::spawn(async move { sending.send(ping()).await });
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        job.abort();
        assert!(job.await.unwrap_err().is_cancelled());
        assert!(plain.is_closed());
        assert!(plain.send(ping()).await.is_err());

        let (mut stream, mut peer) = tokio::io::duplex(32768);
        let client_key = SigningKey::from_bytes(&[52; 32]);
        let server_key = SigningKey::from_bytes(&[53; 32]);
        let (client, server) = tokio::join!(
            client_handshake(&mut stream, &client_key, None),
            server_handshake(&mut peer, &server_key)
        );
        let _session = server.unwrap();
        let (sender, _receiver) = mpsc::channel(1);
        let secure = attach_secure(stream, client.unwrap(), sender);
        secure.inner.lock().await.writer = Box::new(PausedWriter {
            started: started.clone(),
            written: false,
        });
        let sending = secure.clone();
        let job = tokio::spawn(async move { sending.send(ping()).await });
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        job.abort();
        assert!(job.await.unwrap_err().is_cancelled());
        assert!(secure.closed.is_closed());
        assert!(secure.send(ping()).await.is_err());
    }

    #[tokio::test]
    async fn frame_and_queue_deadlines_release_connection_admission() {
        for block_queue in [false, true] {
            let admission = Arc::new(Semaphore::new(1));
            let permit = admission.clone().try_acquire_owned().unwrap();
            let limits = ConnectionLimits {
                frame_timeout: if block_queue {
                    Duration::from_secs(2)
                } else {
                    Duration::from_millis(50)
                },
                queue_timeout: Duration::from_millis(50),
                ..Default::default()
            };
            let (sender, mut receiver) = mpsc::channel(1);
            let (stream, mut peer) = tokio::io::duplex(4096);
            let transport = attach_bounded(stream, sender, limits, Some(permit));
            if block_queue {
                write_envelope(&mut peer, &ping()).await.unwrap();
                write_envelope(&mut peer, &ping()).await.unwrap();
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                while admission.available_permits() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(transport.closed.is_closed());
            assert!(transport.send(ping()).await.is_err());
            let mut byte = [0];
            assert_eq!(
                peer.read(&mut byte).await.unwrap(),
                0,
                "writer must shut down even if reply clones survive"
            );
            if block_queue {
                assert!(receiver.recv().await.is_some());
            }
        }
    }

    #[tokio::test]
    async fn listener_bounds_handshakes_and_recovers_admission_after_timeout() {
        let limits = ConnectionLimits {
            max_connections: 1,
            handshake_timeout: Duration::from_millis(500),
            ..Default::default()
        };
        let listener = MeshListener::bind_with_limits("127.0.0.1:0".parse().unwrap(), limits)
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let (sender, _receiver) = mpsc::channel(1);
        let server_key = SigningKey::from_bytes(&[54; 32]);
        let server = tokio::spawn(listener.serve_with(sender, Some(server_key.clone())));
        let mut quiet = TcpStream::connect(address).await.unwrap();
        // Sending a valid handshake header isn't necessary: the deadline covers
        // a quiet local connection from accept until handshake completion.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut excess = TcpStream::connect(address).await.unwrap();
        let mut byte = [0];
        let ended = tokio::time::timeout(Duration::from_secs(2), excess.read(&mut byte))
            .await
            .unwrap();
        assert!(matches!(ended, Ok(0)) || ended.is_err());
        let ended = tokio::time::timeout(Duration::from_secs(2), quiet.read(&mut byte))
            .await
            .unwrap();
        assert!(matches!(ended, Ok(0)) || ended.is_err());
        let mut next = TcpStream::connect(address).await.unwrap();
        let client_key = SigningKey::from_bytes(&[55; 32]);
        assert!(client_handshake(
            &mut next,
            &client_key,
            Some(&server_key.verifying_key().to_bytes())
        )
        .await
        .is_ok());
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn outbound_dials_share_a_bounded_connection_budget() {
        let (mut transport, _receiver) = TcpNameTransport::new();
        Arc::get_mut(&mut transport).unwrap().connections = Arc::new(Semaphore::new(1));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let first = AgentId::new();
        let second = AgentId::new();
        transport.set_address(first, address);
        transport.set_address(second, address);
        let first_path = transport.connection(&first, None).await.unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let error = transport.connection(&second, None).await.unwrap_err();
        assert!(error.to_string().contains("connection limit"));
        drop(peer);
        tokio::time::timeout(Duration::from_secs(2), async {
            while transport.connections.available_permits() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(first_path.is_closed());
        assert!(transport.connection(&second, None).await.is_ok());
        assert_eq!(
            transport.pooled_connections(),
            1,
            "closed entries must be pruned"
        );
    }

    fn record(seed: u8, caps: &[&str]) -> NameRecord {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let name = SpineUri::did(key.verifying_key().to_bytes());
        let mut rec = NameRecord::new(name, 1, NOW)
            .unwrap()
            .with_ttl(3600)
            .with_endpoint(Endpoint::new("tcp", format!("10.0.0.{seed}:9440")));
        for c in caps {
            rec = rec.with_capability(*c);
        }
        rec.sign(&key).unwrap();
        rec
    }

    /// One fully networked node: identity, resolver, transport, live listener.
    struct Node {
        resolver: Arc<MeshNameResolver>,
        transport: Arc<TcpNameTransport>,
        mesh: Arc<MeshNode>,
        addr: SocketAddr,
    }

    async fn spawn_node(seed: u8) -> Node {
        let identity = SigningIdentity::from_seed(&format!("tcp{seed}"), [200 + seed; 32]);
        let mesh = Arc::new(MeshNode::new(identity, MeshConfig::default()));
        let (transport, inbound) = TcpNameTransport::new();
        let resolver = Arc::new(
            MeshNameResolver::new(mesh.clone(), transport.clone())
                .with_clock(|| NOW)
                .with_timeout(Duration::from_secs(5)),
        );
        let addr = serve_node(
            "127.0.0.1:0".parse().unwrap(),
            resolver.clone(),
            transport.clone(),
            inbound,
        )
        .await
        .unwrap();

        Node {
            resolver,
            transport,
            mesh,
            addr,
        }
    }

    /// Introduce b to a, in the address book and in both routing spaces.
    async fn introduce(a: &Node, b: &Node) {
        a.transport.set_address(*b.mesh.agent_id(), b.addr);
        a.resolver
            .register_peer(&b.mesh.public_identity(), vec![b.addr.to_string()], NOW)
            .await;
    }

    // ── Framing ──

    #[tokio::test]
    async fn framing_roundtrips_an_envelope() {
        let node = MeshNode::new(
            SigningIdentity::from_seed("framing", [1u8; 32]),
            MeshConfig::default(),
        );
        let envelope = node.announce_name(record(1, &["web.search"])).unwrap();

        let mut buf = Vec::new();
        write_envelope(&mut buf, &envelope).await.unwrap();
        assert_eq!(
            u32::from_be_bytes(buf[..4].try_into().unwrap()) as usize,
            buf.len() - 4,
            "the length prefix must describe the body exactly"
        );

        let mut cursor = std::io::Cursor::new(buf);
        let back = read_envelope(&mut cursor).await.unwrap().unwrap();
        assert_eq!(back.id, envelope.id);
        match &back.payload {
            MeshPayload::NameAnnounce(a) => {
                assert!(
                    a.record.verify().is_ok(),
                    "a signature must survive the wire"
                )
            }
            other => panic!("expected NameAnnounce, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn several_envelopes_stream_back_to_back() {
        let node = MeshNode::new(
            SigningIdentity::from_seed("stream", [2u8; 32]),
            MeshConfig::default(),
        );
        let mut buf = Vec::new();
        for i in 0..5u64 {
            let e = node
                .name_resolve_request(
                    *node.agent_id(),
                    i,
                    ResolveQuery::Capability("web.search".into()),
                )
                .unwrap();
            write_envelope(&mut buf, &e).await.unwrap();
        }

        let mut cursor = std::io::Cursor::new(buf);
        for i in 0..5u64 {
            match read_envelope(&mut cursor).await.unwrap().unwrap().payload {
                MeshPayload::NameResolveRequest(r) => assert_eq!(r.request_id, i),
                other => panic!("expected a request, got {other:?}"),
            }
        }
        assert!(read_envelope(&mut cursor).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_clean_end_of_stream_is_not_an_error() {
        let mut empty = std::io::Cursor::new(Vec::new());
        assert!(read_envelope(&mut empty).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn an_oversized_frame_is_refused_before_allocating() {
        let mut header = u32::MAX.to_be_bytes().to_vec();
        header.extend_from_slice(b"not actually this long");
        let mut cursor = std::io::Cursor::new(header);
        let err = read_envelope(&mut cursor).await.unwrap_err();
        assert!(
            err.to_string().contains("over the"),
            "expected a size refusal, got: {err}"
        );
    }

    #[tokio::test]
    async fn truncated_and_corrupt_frames_are_reported_not_accepted() {
        let mut truncated = 100u32.to_be_bytes().to_vec();
        truncated.extend_from_slice(b"abc");
        assert!(read_envelope(&mut std::io::Cursor::new(truncated))
            .await
            .is_err());

        let body = b"{not json";
        let mut corrupt = (body.len() as u32).to_be_bytes().to_vec();
        corrupt.extend_from_slice(body);
        assert!(read_envelope(&mut std::io::Cursor::new(corrupt))
            .await
            .is_err());

        assert!(read_envelope(&mut std::io::Cursor::new(vec![0, 0, 0, 0]))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn an_envelope_over_the_item_bound_is_refused_before_it_is_decoded() {
        // Well under MAX_FRAME_BYTES, and nothing but small items.
        let mut body = Vec::with_capacity(2 * MAX_ENVELOPE_ITEMS + 2);
        body.push(b'[');
        for _ in 0..MAX_ENVELOPE_ITEMS {
            body.extend_from_slice(b"0,");
        }
        body.extend_from_slice(b"0]");
        assert!(body.len() < MAX_FRAME_BYTES);
        let err = decode_envelope(&body).unwrap_err();
        assert!(err.contains("JSON items"), "{err}");

        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        let err = read_envelope(&mut std::io::Cursor::new(frame))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("JSON items"), "{err}");
    }

    #[tokio::test]
    async fn a_large_announced_frame_with_no_body_is_a_truncation() {
        // Exactly the limit: accepted by the size check, then the stream ends.
        let header = (MAX_FRAME_BYTES as u32).to_be_bytes().to_vec();
        let err = read_envelope(&mut std::io::Cursor::new(header))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("read body"),
            "expected a truncation error, got: {err}"
        );

        // The same for the handshake and encrypted-frame reader.
        let header = (MAX_FRAME_BYTES as u32).to_be_bytes().to_vec();
        let err = read_frame(&mut std::io::Cursor::new(header), MAX_FRAME_BYTES)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("read body"), "{err}");
    }

    #[tokio::test]
    async fn a_short_body_is_a_truncation_and_a_full_body_round_trips() {
        let mut empty = std::io::Cursor::new(Vec::<u8>::new());
        let err = read_body(&mut empty, MAX_FRAME_BYTES).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);

        // A body larger than the initial reservation still arrives intact.
        let data: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
        let mut cursor = std::io::Cursor::new(data.clone());
        assert_eq!(read_body(&mut cursor, data.len()).await.unwrap(), data);
    }

    // ── Addressing ──

    #[tokio::test]
    async fn sending_to_an_unknown_peer_fails_with_a_clear_reason() {
        let (transport, _rx) = TcpNameTransport::new();
        let node = MeshNode::new(
            SigningIdentity::from_seed("lonely", [3u8; 32]),
            MeshConfig::default(),
        );
        let envelope = node
            .name_resolve_request(
                *node.agent_id(),
                1,
                ResolveQuery::Name(SpineUri::did([1u8; 32])),
            )
            .unwrap();
        let err = transport.send(envelope).await.unwrap_err();
        assert!(err.to_string().contains("no address known"), "{err}");
    }

    // ── Over real sockets ──

    #[tokio::test]
    async fn a_name_resolves_over_a_real_tcp_connection() {
        let seeker = spawn_node(1).await;
        let holder = spawn_node(2).await;
        introduce(&seeker, &holder).await;

        let rec = record(1, &[]);
        holder.resolver.publish_local(rec.clone()).await.unwrap();

        let found = seeker.resolver.resolve(&rec.name).await.unwrap();
        assert_eq!(found, rec, "resolved across a socket, not a test harness");
        assert!(found.verify().is_ok());
        assert_eq!(seeker.transport.pooled_connections(), 1);
    }

    // ── Bootstrap ──

    /// The entry-point problem, over a real socket: a node given nothing but an
    /// address ends up with a peer it can dial and an identity it verified.
    #[tokio::test]
    async fn a_node_bootstraps_into_the_mesh_from_an_address_alone() {
        let seed = spawn_node(40).await;
        let newcomer = spawn_node(41).await;
        seed.resolver
            .set_endpoints(vec![seed.addr.to_string()])
            .await;

        assert_eq!(newcomer.resolver.peer_count().await, 0);
        assert_eq!(newcomer.transport.known_addresses(), 0);

        let report = newcomer.resolver.bootstrap(&[seed.addr.to_string()]).await;

        assert!(report.is_connected(), "bootstrap failed: {report:?}");
        assert_eq!(report.reached[0].key, seed.resolver.local_key());
        assert_eq!(newcomer.resolver.peer_count().await, 1);
        assert_eq!(
            newcomer.transport.known_addresses(),
            1,
            "knowing a peer must mean being able to dial it"
        );

        // The proof it is a real contact and not just a table entry.
        let rec = record(1, &[]);
        seed.resolver.publish_local(rec.clone()).await.unwrap();
        assert_eq!(newcomer.resolver.resolve(&rec.name).await.unwrap(), rec);
    }

    /// The payoff, and the thing that did not work before this: a lookup reaches
    /// a node it was never introduced to, by following a referral to it.
    ///
    /// Referrals used to carry only a keyspace position, so the seeker could
    /// place the holder in its shortlist and had no way to address it — every
    /// walk stopped at the peers someone had configured by hand.
    #[tokio::test]
    async fn a_lookup_reaches_a_peer_it_was_never_introduced_to() {
        let seeker = spawn_node(42).await;
        let middle = spawn_node(43).await;
        let holder = spawn_node(44).await;

        // The seeker knows only the middle node; the middle node knows the
        // holder. Nobody tells the seeker how to reach the holder.
        introduce(&seeker, &middle).await;
        middle
            .resolver
            .register_peer(
                &holder.mesh.public_identity(),
                vec![holder.addr.to_string()],
                NOW,
            )
            .await;

        let rec = record(7, &[]);
        holder.resolver.publish_local(rec.clone()).await.unwrap();

        assert_eq!(
            seeker.transport.known_addresses(),
            1,
            "the seeker starts out able to dial exactly one peer"
        );

        let found = seeker.resolver.resolve(&rec.name).await.unwrap();
        assert_eq!(found, rec, "the walk must reach a peer it was referred to");
        assert_eq!(
            seeker.transport.known_addresses(),
            2,
            "the referral taught the transport a new address"
        );
    }

    /// What replication is for, over real sockets: a name is answerable by a
    /// node that never published it, so the publisher is no longer the single
    /// point of failure for its own names.
    #[tokio::test]
    async fn a_published_record_is_served_by_a_node_that_did_not_publish_it() {
        let publisher = spawn_node(45).await;
        let holder = spawn_node(46).await;
        let seeker = spawn_node(47).await;

        // The seeker and the publisher share only the holder. Nothing connects
        // the seeker to the node the record came from.
        introduce(&publisher, &holder).await;
        introduce(&seeker, &holder).await;

        let rec = record(9, &[]);
        let report = publisher.resolver.publish(rec.clone()).await.unwrap();
        assert!(report.sent > 0, "no copy was sent: {report:?}");
        assert!(!report.is_durable());

        // An announcement is fire-and-forget: `publish` returns once the copy
        // is on the wire, and there is no ack to await. Wait for the holder to
        // have processed it rather than assuming a send is an arrival.
        let mut held = 0;
        for _ in 0..50 {
            held = holder.resolver.record_count().await;
            if held == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(held, 1, "the holder never stored the copy");

        assert_eq!(
            seeker.resolver.resolve(&rec.name).await.unwrap(),
            rec,
            "the copy answered on the publisher's behalf"
        );
    }

    #[tokio::test]
    async fn the_responder_answers_without_knowing_how_to_dial_the_asker() {
        // The property that makes this work through NAT: only the seeker knows
        // where the holder is, never the reverse.
        let seeker = spawn_node(21).await;
        let holder = spawn_node(22).await;
        introduce(&seeker, &holder).await;
        assert_eq!(
            holder.transport.known_addresses(),
            0,
            "the holder must have no way to dial the seeker"
        );

        let rec = record(1, &[]);
        holder.resolver.publish_local(rec.clone()).await.unwrap();
        assert_eq!(seeker.resolver.resolve(&rec.name).await.unwrap(), rec);
    }

    #[tokio::test]
    async fn a_capability_resolves_over_tcp_from_two_holders() {
        let seeker = spawn_node(3).await;
        let a = spawn_node(4).await;
        let b = spawn_node(5).await;
        introduce(&seeker, &a).await;
        introduce(&seeker, &b).await;

        a.resolver
            .publish_local(record(1, &["web.search"]))
            .await
            .unwrap();
        b.resolver
            .publish_local(record(2, &["web.search"]))
            .await
            .unwrap();

        let providers = seeker.resolver.find_providers("web.search").await.unwrap();
        assert_eq!(
            providers.len(),
            2,
            "both holders answered; neither was dropped"
        );
        assert!(providers.iter().all(|p| p.verify().is_ok()));
    }

    #[tokio::test]
    async fn an_announcement_broadcasts_to_every_known_peer() {
        let publisher = spawn_node(6).await;
        let a = spawn_node(7).await;
        let b = spawn_node(8).await;
        introduce(&publisher, &a).await;
        introduce(&publisher, &b).await;

        publisher
            .resolver
            .publish(record(1, &["web.search"]))
            .await
            .unwrap();

        for _ in 0..100 {
            if a.resolver.record_count().await > 0 && b.resolver.record_count().await > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(a.resolver.record_count().await, 1);
        assert_eq!(b.resolver.record_count().await, 1);
    }

    #[tokio::test]
    async fn a_forged_record_is_rejected_after_crossing_the_wire() {
        let publisher = spawn_node(23).await;
        let receiver = spawn_node(24).await;
        introduce(&publisher, &receiver).await;

        let mut forged = record(1, &[]);
        forged.capabilities.push("admin".into()); // breaks the signature
        let envelope = publisher
            .mesh
            .create_envelope(
                crate::mesh::MeshTarget::Broadcast,
                MeshPayload::NameAnnounce(Box::new(crate::naming::AnnouncedRecord::new(forged))),
            )
            .unwrap();
        publisher.transport.send(envelope).await.unwrap();

        for _ in 0..50 {
            if receiver.resolver.metrics().await.announcements_rejected > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(receiver.resolver.record_count().await, 0);
        assert_eq!(receiver.resolver.metrics().await.announcements_rejected, 1);
    }

    #[tokio::test]
    async fn a_connection_is_reused_across_lookups() {
        let seeker = spawn_node(9).await;
        let holder = spawn_node(10).await;
        introduce(&seeker, &holder).await;

        holder.resolver.publish_local(record(1, &[])).await.unwrap();
        holder.resolver.publish_local(record(2, &[])).await.unwrap();

        seeker.resolver.resolve(&record(1, &[]).name).await.unwrap();
        seeker.resolver.resolve(&record(2, &[]).name).await.unwrap();

        assert_eq!(
            seeker.transport.pooled_connections(),
            1,
            "a second lookup must not re-handshake"
        );
    }

    #[tokio::test]
    async fn an_evicted_connection_is_re_dialed_transparently() {
        let seeker = spawn_node(11).await;
        let holder = spawn_node(12).await;
        introduce(&seeker, &holder).await;
        holder.resolver.publish_local(record(1, &[])).await.unwrap();

        seeker.resolver.resolve(&record(1, &[]).name).await.unwrap();
        seeker.transport.evict(holder.mesh.agent_id());
        assert_eq!(seeker.transport.pooled_connections(), 0);

        let again = seeker.resolver.resolve(&record(1, &[]).name).await.unwrap();
        assert_eq!(
            again,
            record(1, &[]),
            "re-dialed without the caller noticing"
        );
        assert_eq!(seeker.transport.pooled_connections(), 1);
    }

    #[tokio::test]
    async fn re_announcing_the_same_address_keeps_the_connection() {
        let seeker = spawn_node(13).await;
        let holder = spawn_node(14).await;
        introduce(&seeker, &holder).await;
        holder.resolver.publish_local(record(1, &[])).await.unwrap();
        seeker.resolver.resolve(&record(1, &[]).name).await.unwrap();
        assert_eq!(seeker.transport.pooled_connections(), 1);

        // Gossip repeats an address constantly; dropping a healthy connection
        // each time would be a self-inflicted reconnect storm.
        seeker
            .transport
            .set_address(*holder.mesh.agent_id(), holder.addr);
        assert_eq!(seeker.transport.pooled_connections(), 1);

        // A genuinely different address does invalidate it.
        seeker
            .transport
            .set_address(*holder.mesh.agent_id(), "127.0.0.1:1".parse().unwrap());
        assert_eq!(seeker.transport.pooled_connections(), 0);
    }

    #[tokio::test]
    async fn an_unresolvable_name_reports_not_found_over_tcp() {
        let seeker = spawn_node(15).await;
        let holder = spawn_node(16).await;
        introduce(&seeker, &holder).await;

        let err = seeker
            .resolver
            .resolve(&record(99, &[]).name)
            .await
            .unwrap_err();
        assert!(matches!(err, NameMeshError::NotFound(_)), "{err}");
    }

    #[tokio::test]
    async fn a_peer_that_is_down_does_not_hang_the_lookup() {
        let seeker = spawn_node(17).await;
        let ghost = spawn_node(18).await;
        introduce(&seeker, &ghost).await;
        // Point the address book at a port nothing is listening on.
        seeker
            .transport
            .set_address(*ghost.mesh.agent_id(), "127.0.0.1:1".parse().unwrap());

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            seeker.resolver.resolve(&record(1, &[]).name),
        )
        .await
        .expect("resolve() hung on an unreachable peer");

        assert!(result.is_err());
        assert!(seeker.resolver.metrics().await.unroutable_peers >= 1);
    }

    #[tokio::test]
    async fn a_malformed_frame_closes_only_its_own_connection() {
        let holder = spawn_node(19).await;
        holder.resolver.publish_local(record(1, &[])).await.unwrap();

        // A hostile client announces an absurd frame and gets dropped.
        let mut bad = TcpStream::connect(holder.addr).await.unwrap();
        bad.write_all(&[0xFF, 0xFF, 0xFF, 0xFF]).await.unwrap();
        let _ = bad.flush().await;
        drop(bad);

        // A well-behaved peer is unaffected.
        let seeker = spawn_node(20).await;
        introduce(&seeker, &holder).await;
        assert_eq!(
            seeker.resolver.resolve(&record(1, &[]).name).await.unwrap(),
            record(1, &[]),
            "one bad peer must not take down the node"
        );
    }
}

#[cfg(test)]
mod secure_tests {
    use super::*;
    use crate::identity::SigningIdentity;
    use crate::mesh::{MeshConfig, MeshNode};
    use ed25519_dalek::SigningKey;
    use spine_name::{Endpoint, NameRecord, SpineUri};
    use std::time::Duration;

    const NOW: u64 = 1_700_000_000;

    fn record(seed: u8, caps: &[&str]) -> NameRecord {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let name = SpineUri::did(key.verifying_key().to_bytes());
        let mut rec = NameRecord::new(name, 1, NOW)
            .unwrap()
            .with_ttl(3600)
            .with_endpoint(Endpoint::new("tcp", format!("10.0.0.{seed}:9440")));
        for c in caps {
            rec = rec.with_capability(*c);
        }
        rec.sign(&key).unwrap();
        rec
    }

    struct SecureNode {
        resolver: Arc<MeshNameResolver>,
        transport: Arc<TcpNameTransport>,
        mesh: Arc<MeshNode>,
        addr: SocketAddr,
        signing: SigningKey,
    }

    /// A node whose mesh transport is encrypted with its own mesh identity.
    async fn spawn_secure(seed: u8) -> SecureNode {
        let identity = SigningIdentity::from_seed(&format!("sec{seed}"), [50 + seed; 32]);
        // The handshake key and the mesh identity are the same Ed25519 key.
        let signing = SigningKey::from_bytes(&[50 + seed; 32]);
        let mesh = Arc::new(MeshNode::new(identity, MeshConfig::default()));
        let (transport, inbound) = TcpNameTransport::encrypted(signing.clone());
        let resolver = Arc::new(
            MeshNameResolver::new(mesh.clone(), transport.clone())
                .with_clock(|| NOW)
                .with_timeout(Duration::from_secs(5)),
        );
        let addr = serve_node_with(
            "127.0.0.1:0".parse().unwrap(),
            resolver.clone(),
            transport.clone(),
            inbound,
            Some(signing.clone()),
        )
        .await
        .unwrap();

        SecureNode {
            resolver,
            transport,
            mesh,
            addr,
            signing,
        }
    }

    async fn introduce(a: &SecureNode, b: &SecureNode) {
        a.transport.set_address(*b.mesh.agent_id(), b.addr);
        a.transport
            .set_identity(*b.mesh.agent_id(), b.signing.verifying_key().to_bytes());
        a.resolver
            .register_peer(&b.mesh.public_identity(), vec![b.addr.to_string()], NOW)
            .await;
    }

    #[tokio::test]
    async fn application_delivery_pins_the_handshake_even_with_a_pooled_socket() {
        use crate::mesh::{ApplicationMessage, MeshPayload, MeshTarget};
        let caller = spawn_secure(21).await;
        let worker = spawn_secure(22).await;
        introduce(&caller, &worker).await;
        let worker_id = *worker.mesh.agent_id();
        let worker_key = worker.signing.verifying_key().to_bytes();
        let pooled = caller.transport.connection(&worker_id, None).await.unwrap();
        assert_eq!(pooled.authenticated_peer(), Some(worker_key));
        let envelope = |key| {
            caller
                .mesh
                .create_envelope(
                    MeshTarget::Agent(worker_id),
                    MeshPayload::Application(Box::new(ApplicationMessage {
                        public_key: caller.signing.verifying_key().to_bytes(),
                        recipient: worker_id,
                        recipient_key: key,
                        request_id: uuid::Uuid::new_v4(),
                        response: false,
                        data: serde_json::json!({"operation":"capabilities"}),
                    })),
                )
                .unwrap()
        };
        let error = caller.transport.send(envelope([99; 32])).await.unwrap_err();
        assert!(
            error.to_string().contains("not the expected"),
            "wrong pinned key must fail the handshake before task data is sent"
        );
        caller.transport.send(envelope(worker_key)).await.unwrap();
        let (plain, _inbound) = TcpNameTransport::new();
        plain.set_address(worker_id, worker.addr);
        assert!(plain
            .send(envelope(worker_key))
            .await
            .unwrap_err()
            .to_string()
            .contains("requires encrypted"));
        assert!(caller
            .transport
            .send_to(&worker.addr.to_string(), envelope(worker_key))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn a_name_resolves_over_an_encrypted_connection() {
        let seeker = spawn_secure(1).await;
        let holder = spawn_secure(2).await;
        introduce(&seeker, &holder).await;
        assert!(seeker.transport.is_encrypted());

        let rec = record(1, &[]);
        holder.resolver.publish_local(rec.clone()).await.unwrap();

        let found = seeker.resolver.resolve(&rec.name).await.unwrap();
        assert_eq!(
            found, rec,
            "resolved over an authenticated, encrypted socket"
        );
        assert!(found.verify().is_ok());
    }

    #[tokio::test]
    async fn a_capability_resolves_over_encrypted_connections() {
        let seeker = spawn_secure(3).await;
        let a = spawn_secure(4).await;
        let b = spawn_secure(5).await;
        introduce(&seeker, &a).await;
        introduce(&seeker, &b).await;

        a.resolver
            .publish_local(record(1, &["web.search"]))
            .await
            .unwrap();
        b.resolver
            .publish_local(record(2, &["web.search"]))
            .await
            .unwrap();

        let providers = seeker.resolver.find_providers("web.search").await.unwrap();
        assert_eq!(providers.len(), 2);
        assert!(providers.iter().all(|p| p.verify().is_ok()));
    }

    #[tokio::test]
    async fn the_query_is_not_readable_on_the_wire() {
        // The property that matters: an eavesdropper on the socket must not be
        // able to see which name an agent is resolving.
        let holder = spawn_secure(6).await;
        let rec = record(1, &["web.search"]);
        holder.resolver.publish_local(rec.clone()).await.unwrap();

        // Dial the holder directly and complete a handshake as an ordinary peer.
        let mut stream = TcpStream::connect(holder.addr).await.unwrap();
        let observer_key = SigningKey::from_bytes(&[123u8; 32]);
        let mut session = client_handshake(
            &mut stream,
            &observer_key,
            Some(&holder.signing.verifying_key().to_bytes()),
        )
        .await
        .unwrap();

        let node = MeshNode::new(
            SigningIdentity::from_seed("observer", [123u8; 32]),
            MeshConfig::default(),
        );
        let request = node
            .name_resolve_request(
                *holder.mesh.agent_id(),
                1,
                crate::naming::ResolveQuery::Name(rec.name.clone()),
            )
            .unwrap();
        let plaintext = serde_json::to_vec(&request).unwrap();
        let sealed = session.seal(&plaintext).unwrap();

        // The name is plainly present before sealing and absent after.
        let needle = rec.name.to_string();
        assert!(plaintext
            .windows(needle.len())
            .any(|w| w == needle.as_bytes()));
        assert!(
            !sealed.windows(needle.len()).any(|w| w == needle.as_bytes()),
            "the resolved name must not appear in ciphertext"
        );

        // And the sealed frame is genuinely accepted by the peer.
        write_frame(&mut stream, &sealed).await.unwrap();
        let reply = read_frame(&mut stream, MAX_FRAME_BYTES + 1024)
            .await
            .unwrap()
            .unwrap();
        let opened = session.open(&reply).unwrap();
        let response: MeshEnvelope = serde_json::from_slice(&opened).unwrap();
        match response.payload {
            crate::mesh::MeshPayload::NameResolveResponse(r) => {
                assert_eq!(r.record.as_ref(), Some(&rec))
            }
            other => panic!("expected a response, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_dialer_refuses_a_peer_with_the_wrong_identity() {
        let holder = spawn_secure(8).await;
        let mut stream = TcpStream::connect(holder.addr).await.unwrap();

        // Expect somebody else's key at that address.
        let wrong = SigningKey::from_bytes(&[200u8; 32])
            .verifying_key()
            .to_bytes();
        let err = client_handshake(
            &mut stream,
            &SigningKey::from_bytes(&[9u8; 32]),
            Some(&wrong),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("not the expected"),
            "a mismatched identity must abort the connection: {err}"
        );
    }

    /// A listener that completes the mesh handshake with whichever key is
    /// currently in the returned slot, then drops the connection. Swapping the
    /// key models a different node answering at the same address.
    async fn switchable_responder() -> (SocketAddr, Arc<std::sync::Mutex<SigningKey>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let slot = Arc::new(std::sync::Mutex::new(SigningKey::from_bytes(&[11u8; 32])));
        let shared = slot.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let key = shared.lock().unwrap().clone();
                tokio::spawn(async move {
                    let _ = server_handshake(&mut stream, &key).await;
                });
            }
        });
        (addr, slot)
    }

    fn public_of(seed: u8) -> [u8; 32] {
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    }

    #[tokio::test]
    async fn a_later_dial_to_a_seed_address_whose_key_changed_is_refused() {
        let (addr, slot) = switchable_responder().await;
        let endpoint = addr.to_string();
        let (client, _rx) = TcpNameTransport::encrypted(SigningKey::from_bytes(&[12u8; 32]));
        let wait = Duration::from_secs(10);

        // First contact with a bare address: accepted, and the key recorded.
        tokio::time::timeout(wait, client.provisional(&endpoint))
            .await
            .expect("first dial hung")
            .unwrap();
        assert_eq!(client.pins.expected(&endpoint), Some(public_of(11)));
        client.release(&endpoint).await;

        // A different node now answers there: the dial fails, distinctly, and
        // does not fall back to accepting it.
        *slot.lock().unwrap() = SigningKey::from_bytes(&[13u8; 32]);
        let err = tokio::time::timeout(wait, client.provisional(&endpoint))
            .await
            .expect("second dial hung")
            .unwrap_err();
        assert!(matches!(err, NameMeshError::PinMismatch { .. }), "{err}");
        assert_eq!(client.pin_mismatches(), 1);
        assert_eq!(
            client.pins.expected(&endpoint),
            Some(public_of(11)),
            "a refused dial must not replace the pin"
        );

        // The original key is still welcome.
        *slot.lock().unwrap() = SigningKey::from_bytes(&[11u8; 32]);
        tokio::time::timeout(wait, client.provisional(&endpoint))
            .await
            .expect("third dial hung")
            .unwrap();
    }

    #[tokio::test]
    async fn a_dial_to_a_node_named_by_key_refuses_a_responder_with_another_key() {
        let (addr, slot) = switchable_responder().await;
        let (client, _rx) = TcpNameTransport::encrypted(SigningKey::from_bytes(&[14u8; 32]));
        let wait = Duration::from_secs(10);
        let referred = AgentId::from_public_key(&public_of(15));

        // A referral names agent `referred` and its key (the node id).
        client
            .learn_peer(referred, public_of(15), &[addr.to_string()])
            .await;
        // The responder proves key 11, not 15.
        let err = tokio::time::timeout(wait, client.connection(&referred, None))
            .await
            .expect("dial hung")
            .unwrap_err();
        assert!(matches!(err, NameMeshError::PinMismatch { .. }), "{err}");
        assert_eq!(client.pin_mismatches(), 1);

        // A later, unsigned referral cannot replace the first claim: its key
        // does not derive `referred`, so the pair is dropped and counted.
        client
            .learn_peer(referred, public_of(11), &[addr.to_string()])
            .await;
        assert_eq!(client.expected_identity(&referred), Some(public_of(15)));
        assert_eq!(client.id_mismatches(), 1);

        // The responder with the named key is accepted.
        *slot.lock().unwrap() = SigningKey::from_bytes(&[15u8; 32]);
        tokio::time::timeout(wait, client.connection(&referred, None))
            .await
            .expect("dial hung")
            .unwrap();
    }

    #[tokio::test]
    async fn a_dial_with_no_named_key_pins_the_first_key_it_meets() {
        let (addr, slot) = switchable_responder().await;
        let (client, _rx) = TcpNameTransport::encrypted(SigningKey::from_bytes(&[16u8; 32]));
        let wait = Duration::from_secs(10);
        let peer = AgentId::from_public_key(&public_of(11));
        client.set_address(peer, addr);
        assert_eq!(client.expected_identity(&peer), None);

        tokio::time::timeout(wait, client.connection(&peer, None))
            .await
            .expect("dial hung")
            .unwrap();
        assert_eq!(client.expected_identity(&peer), Some(public_of(11)));

        client.evict(&peer);
        *slot.lock().unwrap() = SigningKey::from_bytes(&[17u8; 32]);
        let err = tokio::time::timeout(wait, client.connection(&peer, None))
            .await
            .expect("dial hung")
            .unwrap_err();
        assert!(matches!(err, NameMeshError::PinMismatch { .. }), "{err}");
    }

    #[tokio::test]
    async fn a_dial_whose_peer_key_does_not_derive_the_agent_id_is_refused() {
        let (addr, _slot) = switchable_responder().await;
        let (client, _rx) = TcpNameTransport::encrypted(SigningKey::from_bytes(&[18u8; 32]));
        // An id that is not the derivation of the key the responder proves.
        let peer = AgentId::new();
        client.set_address(peer, addr);

        let err = tokio::time::timeout(Duration::from_secs(10), client.connection(&peer, None))
            .await
            .expect("dial hung")
            .unwrap_err();
        assert!(err.to_string().contains("does not derive"), "{err}");
        assert_eq!(client.id_mismatches(), 1);
        assert_eq!(client.expected_identity(&peer), None, "nothing was pinned");
    }

    #[tokio::test]
    async fn learn_peer_drops_a_pair_whose_id_is_not_derived_from_its_key() {
        let (client, _rx) = TcpNameTransport::encrypted(SigningKey::from_bytes(&[19u8; 32]));
        let liar = AgentId::new();
        client
            .learn_peer(liar, public_of(15), &["127.0.0.1:9".to_string()])
            .await;
        assert_eq!(client.expected_identity(&liar), None);
        assert_eq!(client.id_mismatches(), 1);

        let honest = AgentId::from_public_key(&public_of(15));
        client
            .learn_peer(honest, public_of(15), &["127.0.0.1:9".to_string()])
            .await;
        assert_eq!(client.expected_identity(&honest), Some(public_of(15)));
        assert_eq!(client.id_mismatches(), 1);
    }

    #[tokio::test]
    async fn a_seed_with_a_configured_key_refuses_a_wrong_key_on_first_contact() {
        let seed = spawn_secure(70).await;
        seed.resolver
            .set_endpoints(vec![seed.addr.to_string()])
            .await;
        let endpoint = seed.addr.to_string();

        // The wrong key configured: bootstrap fails, with the pin error.
        let wrong = spawn_secure(71).await;
        wrong
            .resolver
            .pin_seed(&endpoint, [99u8; 32])
            .await
            .unwrap();
        let report = wrong
            .resolver
            .bootstrap(std::slice::from_ref(&endpoint))
            .await;
        assert!(!report.is_connected(), "{report:?}");
        assert!(
            report.failed[0].1.contains("not the expected"),
            "{report:?}"
        );
        assert_eq!(wrong.transport.pin_mismatches(), 1);
        assert_eq!(wrong.resolver.peer_count().await, 0);

        // The right key configured: bootstrap succeeds, and the seed is then
        // also pinned by agent id from its ack.
        let right = spawn_secure(72).await;
        right
            .resolver
            .pin_seed(&endpoint, seed.signing.verifying_key().to_bytes())
            .await
            .unwrap();
        let report = right
            .resolver
            .bootstrap(std::slice::from_ref(&endpoint))
            .await;
        assert!(report.is_connected(), "{report:?}");
        assert_eq!(
            right
                .transport
                .expected_identity(&report.reached[0].agent_id),
            Some(seed.signing.verifying_key().to_bytes())
        );

        // A transport that cannot authenticate refuses to take a pin at all.
        let (plain, _rx) = TcpNameTransport::new();
        assert!(plain.pin_endpoint(&endpoint, [1u8; 32]).await.is_err());
    }

    #[tokio::test]
    async fn a_plaintext_client_cannot_talk_to_an_encrypted_node() {
        let holder = spawn_secure(9).await;
        holder.resolver.publish_local(record(1, &[])).await.unwrap();

        // Send an unencrypted envelope: the server reads it as a handshake,
        // fails to parse it, and drops the connection.
        let mut stream = TcpStream::connect(holder.addr).await.unwrap();
        let node = MeshNode::new(
            SigningIdentity::from_seed("plain", [77u8; 32]),
            MeshConfig::default(),
        );
        let envelope = node
            .name_resolve_request(
                *holder.mesh.agent_id(),
                1,
                crate::naming::ResolveQuery::Name(record(1, &[]).name),
            )
            .unwrap();
        let _ = write_envelope(&mut stream, &envelope).await;

        // No reply ever arrives.
        let got = tokio::time::timeout(
            Duration::from_millis(500),
            read_frame(&mut stream, MAX_FRAME_BYTES),
        )
        .await;
        let unanswered = match got {
            Err(_) => true,       // timed out
            Ok(Ok(None)) => true, // clean close
            Ok(Err(_)) => true,   // reset
            Ok(Ok(Some(_))) => false,
        };
        assert!(unanswered, "an unauthenticated peer must not be served");
        assert_eq!(holder.resolver.metrics().await.requests_answered, 0);
    }

    #[tokio::test]
    async fn a_tampered_frame_drops_the_connection() {
        let holder = spawn_secure(10).await;
        holder.resolver.publish_local(record(1, &[])).await.unwrap();

        let mut stream = TcpStream::connect(holder.addr).await.unwrap();
        let key = SigningKey::from_bytes(&[124u8; 32]);
        let mut session = client_handshake(
            &mut stream,
            &key,
            Some(&holder.signing.verifying_key().to_bytes()),
        )
        .await
        .unwrap();

        let node = MeshNode::new(
            SigningIdentity::from_seed("tamper", [124u8; 32]),
            MeshConfig::default(),
        );
        let request = node
            .name_resolve_request(
                *holder.mesh.agent_id(),
                1,
                crate::naming::ResolveQuery::Name(record(1, &[]).name),
            )
            .unwrap();
        let mut sealed = session
            .seal(&serde_json::to_vec(&request).unwrap())
            .unwrap();
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01; // flip a bit in the tag

        write_frame(&mut stream, &sealed).await.unwrap();

        let got = tokio::time::timeout(
            Duration::from_millis(500),
            read_frame(&mut stream, MAX_FRAME_BYTES),
        )
        .await;
        let refused = !matches!(got, Ok(Ok(Some(_))));
        assert!(refused, "a forged frame must not be answered");
        assert_eq!(holder.resolver.metrics().await.requests_answered, 0);
    }

    #[tokio::test]
    async fn encrypted_connections_are_pooled_and_reused() {
        let seeker = spawn_secure(11).await;
        let holder = spawn_secure(12).await;
        introduce(&seeker, &holder).await;

        holder.resolver.publish_local(record(1, &[])).await.unwrap();
        holder.resolver.publish_local(record(2, &[])).await.unwrap();

        seeker.resolver.resolve(&record(1, &[]).name).await.unwrap();
        seeker.resolver.resolve(&record(2, &[]).name).await.unwrap();

        assert_eq!(
            seeker.transport.pooled_connections(),
            1,
            "a second lookup must not repeat the KEM handshake"
        );
    }

    #[tokio::test]
    async fn an_announcement_propagates_over_encrypted_links() {
        let publisher = spawn_secure(13).await;
        let receiver = spawn_secure(14).await;
        introduce(&publisher, &receiver).await;

        publisher
            .resolver
            .publish(record(1, &["web.search"]))
            .await
            .unwrap();

        for _ in 0..100 {
            if receiver.resolver.record_count().await > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(receiver.resolver.record_count().await, 1);
    }

    // ───────── forged senders over real encrypted connections ─────────

    const RAW_TIMEOUT: Duration = Duration::from_secs(5);

    /// One end of an established, encrypted connection that a test drives by
    /// hand, so that it can send envelopes no honest node would build.
    struct RawPeer {
        stream: TcpStream,
        session: Session,
    }

    impl RawPeer {
        /// Connect to `target` as an ordinary peer whose session key is `key`.
        async fn dial(target: &SecureNode, key: &SigningKey) -> RawPeer {
            let mut stream = tokio::time::timeout(RAW_TIMEOUT, TcpStream::connect(target.addr))
                .await
                .expect("connect timed out")
                .unwrap();
            let session = tokio::time::timeout(
                RAW_TIMEOUT,
                client_handshake(
                    &mut stream,
                    key,
                    Some(&target.signing.verifying_key().to_bytes()),
                ),
            )
            .await
            .expect("handshake timed out")
            .unwrap();
            RawPeer { stream, session }
        }

        /// Seal `envelope` under the session and write it as one frame.
        async fn inject(&mut self, envelope: &MeshEnvelope) {
            let sealed = self
                .session
                .seal(&serde_json::to_vec(envelope).unwrap())
                .unwrap();
            tokio::time::timeout(RAW_TIMEOUT, write_frame(&mut self.stream, &sealed))
                .await
                .expect("write timed out")
                .unwrap();
        }

        /// Read and open the next envelope the other side sent.
        async fn next_envelope(&mut self) -> MeshEnvelope {
            let frame = tokio::time::timeout(
                RAW_TIMEOUT,
                read_frame(&mut self.stream, MAX_FRAME_BYTES + 1024),
            )
            .await
            .expect("read timed out")
            .unwrap()
            .expect("the peer closed the connection");
            serde_json::from_slice(&self.session.open(&frame).unwrap()).unwrap()
        }
    }

    /// An envelope claiming to come from `from`, validly signed by some other
    /// key: `from` is covered by the signature, so this is the best a forger
    /// can do without the victim's key.
    fn envelope_claiming(
        from: AgentId,
        to: AgentId,
        payload: crate::mesh::MeshPayload,
    ) -> MeshEnvelope {
        MeshNode::new(
            SigningIdentity::from_agent_id(from, "impostor"),
            MeshConfig::default(),
        )
        .create_envelope(crate::mesh::MeshTarget::Agent(to), payload)
        .unwrap()
    }

    /// Wait (bounded) until the node's metrics satisfy `ready`.
    async fn wait_for_metrics(
        node: &SecureNode,
        what: &str,
        ready: impl Fn(&crate::naming_mesh::ResolverMetrics) -> bool,
    ) {
        for _ in 0..200 {
            let metrics = node.resolver.metrics().await;
            if ready(&metrics) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the metrics never showed: {what}");
    }

    /// `closer` referrals are unsigned and steer the walk, so a response only
    /// counts when it verifiably comes from the peer that was asked, on that
    /// peer's own connection. Node B is played by hand so its answer can be
    /// held back until the forgeries have been tried.
    #[tokio::test]
    async fn a_response_forged_by_a_connected_peer_does_not_answer_a_lookup() {
        use crate::mesh::MeshPayload;
        use crate::naming::ResolveResponse;

        let a = spawn_secure(40).await;
        // `b` supplies B's identity; its own listener is never dialled.
        let b = spawn_secure(41).await;
        let c = spawn_secure(42).await;
        let rec = record(1, &[]);
        let a_id = *a.mesh.agent_id();
        let b_id = *b.mesh.agent_id();

        // A is told to reach B at the hand-played listener.
        let stub = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stub_addr = stub.local_addr().unwrap();
        a.transport.set_address(b_id, stub_addr);
        a.transport
            .set_identity(b_id, b.signing.verifying_key().to_bytes());
        a.resolver
            .register_peer(&b.mesh.public_identity(), vec![stub_addr.to_string()], NOW)
            .await;

        let seeker = a.resolver.clone();
        let name = rec.name.clone();
        let lookup = tokio::spawn(async move { seeker.resolve(&name).await });

        // B accepts A's connection and reads the question.
        let (mut b_stream, _) = tokio::time::timeout(RAW_TIMEOUT, stub.accept())
            .await
            .expect("A never dialled B")
            .unwrap();
        let b_session =
            tokio::time::timeout(RAW_TIMEOUT, server_handshake(&mut b_stream, &b.signing))
                .await
                .expect("handshake timed out")
                .unwrap();
        let mut b_peer = RawPeer {
            stream: b_stream,
            session: b_session,
        };
        let mut asked = None;
        for _ in 0..8 {
            if let MeshPayload::NameResolveRequest(request) = b_peer.next_envelope().await.payload {
                asked = Some(request.request_id);
                break;
            }
        }
        let request_id = asked.expect("A never asked B");
        let genuine = b
            .mesh
            .name_resolve_response(
                a_id,
                ResolveResponse {
                    record: Some(rec.clone()),
                    ..ResolveResponse::empty(request_id)
                },
            )
            .unwrap();

        // C is a legitimate peer of A, and sends what B should have sent.
        let mut c_peer = RawPeer::dial(&a, &c.signing).await;
        let empty = MeshPayload::NameResolveResponse(Box::new(ResolveResponse::empty(request_id)));

        // 1. Claims B's id, signed by a key that is not B's.
        c_peer.inject(&envelope_claiming(b_id, a_id, empty)).await;
        wait_for_metrics(&a, "the impostor response counted", |m| {
            m.envelopes_unauthenticated >= 1
        })
        .await;

        // 2. B's id on B's own envelope, with the signature damaged.
        let mut damaged = genuine.clone();
        damaged.signature[0] ^= 1;
        c_peer.inject(&damaged).await;
        wait_for_metrics(&a, "the damaged response counted", |m| {
            m.envelopes_unauthenticated >= 2
        })
        .await;

        // 3. B's genuine envelope, relayed on C's connection.
        c_peer.inject(&genuine).await;
        wait_for_metrics(&a, "the relayed response counted", |m| {
            m.envelopes_unauthenticated >= 3
        })
        .await;

        // 4. The damaged envelope on B's own connection: only the signature
        //    can refuse it there.
        b_peer.inject(&damaged).await;
        wait_for_metrics(&a, "the damaged response on B's connection counted", |m| {
            m.envelopes_unauthenticated >= 4
        })
        .await;

        // Absence: give anything wrongly accepted time to complete the lookup.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!lookup.is_finished(), "a forgery answered the lookup");
        assert_eq!(a.resolver.pending_lookups(), 1);
        assert_eq!(a.resolver.metrics().await.envelopes_unauthenticated, 4);

        // B's genuine answer, on B's connection, completes it.
        b_peer.inject(&genuine).await;
        let found = tokio::time::timeout(RAW_TIMEOUT, lookup)
            .await
            .expect("the lookup hung")
            .unwrap()
            .unwrap();
        assert_eq!(found, rec);
        assert_eq!(a.resolver.metrics().await.envelopes_unauthenticated, 4);
    }

    /// A hello or ack on an encrypted connection must carry the key the
    /// connection was authenticated with.
    #[tokio::test]
    async fn a_hello_carrying_another_key_than_the_session_is_rejected_over_tcp() {
        let a = spawn_secure(43).await;
        let c = spawn_secure(44).await;
        let other = MeshNode::new(
            SigningIdentity::from_seed("other", [190; 32]),
            MeshConfig::default(),
        );
        let mut c_peer = RawPeer::dial(&a, &c.signing).await;

        // The session key is C's; the hello carries the other node's key.
        let hello = other.name_hello(vec!["10.9.9.9:9440".into()]).unwrap();
        c_peer.inject(&hello).await;
        wait_for_metrics(&a, "the foreign hello counted", |m| {
            m.greetings_rejected >= 1
        })
        .await;
        let ack = other
            .name_hello_ack(*a.mesh.agent_id(), Vec::new(), Vec::new())
            .unwrap();
        c_peer.inject(&ack).await;
        wait_for_metrics(&a, "the foreign ack counted", |m| m.greetings_rejected >= 2).await;

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(a.resolver.peer_count().await, 0, "no contact was recorded");
        let metrics = a.resolver.metrics().await;
        assert_eq!(metrics.greetings_rejected, 2);
        assert_eq!(metrics.greetings_answered, 0);

        // The same connection's own hello is accepted, so the connection was
        // alive and the refusals above were about the key.
        let own = c.mesh.name_hello(vec!["10.9.9.8:9440".into()]).unwrap();
        c_peer.inject(&own).await;
        wait_for_metrics(&a, "the matching hello answered", |m| {
            m.greetings_answered >= 1
        })
        .await;
        assert_eq!(a.resolver.peer_count().await, 1);
        assert_eq!(a.resolver.metrics().await.greetings_rejected, 2);
    }

    /// An envelope whose `from` is not the id derived from its key is dropped
    /// and counted, though the connection and the carried key are genuine.
    #[tokio::test]
    async fn an_envelope_whose_from_is_not_derived_from_its_key_is_dropped_over_tcp() {
        use crate::mesh::{ApplicationMessage, MeshPayload, MeshTarget};

        let a = spawn_secure(45).await;
        let c = spawn_secure(46).await;
        let a_id = *a.mesh.agent_id();
        let a_key = a.signing.verifying_key().to_bytes();
        let c_key = c.signing.verifying_key().to_bytes();
        let mut c_peer = RawPeer::dial(&a, &c.signing).await;
        let request = |request_id: uuid::Uuid| {
            MeshPayload::Application(Box::new(ApplicationMessage {
                public_key: c_key,
                recipient: a_id,
                recipient_key: a_key,
                request_id,
                response: false,
                data: serde_json::json!({"operation":"capabilities"}),
            }))
        };

        // The message names the session key; the envelope's label is an id
        // that no key derives to.
        let liar = AgentId::new();
        assert!(!liar.is_derived_from(&c_key));
        c_peer
            .inject(&envelope_claiming(
                liar,
                a_id,
                request(uuid::Uuid::new_v4()),
            ))
            .await;
        wait_for_metrics(&a, "the mislabelled envelope counted", |m| {
            m.agent_id_mismatches >= 1
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let metrics = a.resolver.metrics().await;
        assert_eq!(metrics.agent_id_mismatches, 1);
        assert_eq!(metrics.envelopes_unauthenticated, 1);

        // A well-formed request on the same connection is answered, so the
        // silence above was the drop and not a dead connection.
        let request_id = uuid::Uuid::new_v4();
        let genuine = c
            .mesh
            .create_envelope(MeshTarget::Agent(a_id), request(request_id))
            .unwrap();
        c_peer.inject(&genuine).await;
        match c_peer.next_envelope().await.payload {
            MeshPayload::Application(answer) => {
                assert!(answer.response);
                assert_eq!(answer.request_id, request_id);
            }
            other => panic!("expected an application answer, got {other:?}"),
        }
        let metrics = a.resolver.metrics().await;
        assert_eq!(metrics.agent_id_mismatches, 1);
        assert_eq!(metrics.envelopes_unauthenticated, 1);
    }

    /// A referral can put any key at any address. Over real encrypted
    /// connections the dial to a referred peer meets whoever listens there, and
    /// that node's handshake proves its own key, not the one named: the dial is
    /// refused, the claim is dropped and counted (by the resolver and by the
    /// transport), its address and pin are forgotten, and it is not dialled
    /// again.
    #[tokio::test]
    async fn a_referral_to_an_address_where_another_key_answers_is_dropped_on_contact() {
        use crate::naming::KeyspacePeer;
        use spine_name::NodeInfo;

        let a = spawn_secure(84).await;
        // The seed that refers, the node that really lives at the address, and
        // the node whose key the referral names (its listener is never dialled).
        let b = spawn_secure(85).await;
        let c = spawn_secure(86).await;
        let d = spawn_secure(87).await;
        introduce(&a, &b).await;

        let claim = KeyspacePeer::new(
            NodeInfo::new(d.resolver.local_key(), vec![c.addr.to_string()], NOW),
            *d.mesh.agent_id(),
        );
        let ack = b
            .mesh
            .name_hello_ack(*a.mesh.agent_id(), vec![b.addr.to_string()], vec![claim])
            .unwrap();
        assert!(a.resolver.handle_envelope(&ack, NOW).await);
        assert_eq!(a.resolver.peer_count().await, 2, "the claim was adopted");
        assert_eq!(
            a.transport.expected_identity(d.mesh.agent_id()),
            Some(d.signing.verifying_key().to_bytes()),
            "the referral pinned the key it named"
        );

        let wait = Duration::from_secs(20);
        let target = d.resolver.local_key();
        let found = tokio::time::timeout(wait, a.resolver.find_node(target))
            .await
            .expect("the walk hung");
        assert_eq!(a.resolver.metrics().await.peer_identity_mismatches, 1);
        assert_eq!(a.transport.pin_mismatches(), 1);
        assert!(
            found.iter().all(|p| p.agent_id != *d.mesh.agent_id()),
            "a dropped claim is not an answer: {found:?}"
        );
        assert_eq!(a.resolver.peer_count().await, 1, "only the seed is left");
        assert_eq!(
            a.transport.expected_identity(d.mesh.agent_id()),
            None,
            "the pin taken from the referral is cleared"
        );
        assert_eq!(a.transport.known_addresses(), 1, "so is its address");

        // Not dialled again.
        tokio::time::timeout(wait, a.resolver.find_node(target))
            .await
            .expect("the second walk hung");
        assert_eq!(a.transport.pin_mismatches(), 1);
        assert_eq!(a.resolver.metrics().await.peer_identity_mismatches, 1);
    }
}
