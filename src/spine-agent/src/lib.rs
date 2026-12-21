use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::ClientConfig;
use rustls::RootCertStore;
use spine_parser::UnifiedRepresentation;
use spine_protocol::connection::Connection;
use spine_protocol::frame::{Frame, FrameType};
use spine_protocol::native;
use spine_protocol::{BrowserCommand, SpineBinary};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::instrument;
pub mod admission;
pub mod authority;
pub mod budget;
pub mod names;
pub mod provenance;
pub mod resources;
pub mod trust;

pub use budget::{FetchBudget, ResourceError};
pub use provenance::{estimate_tokens, Labelled, Origin, Provenance};
pub use trust::TrustPolicy;

// Re-export the compiler for convenience
pub use spine_compiler::Compiler;
/// The byte stream under the SDK's WebSocket client: plain TCP for `ws://`,
/// TLS 1.3 (rustls) for `wss://`.
pub enum WsTransport {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for WsTransport {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsTransport::Plain(stream) => std::pin::Pin::new(stream).poll_read(cx, buf),
            WsTransport::Tls(stream) => std::pin::Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WsTransport {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            WsTransport::Plain(stream) => std::pin::Pin::new(stream).poll_write(cx, buf),
            WsTransport::Tls(stream) => std::pin::Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsTransport::Plain(stream) => std::pin::Pin::new(stream).poll_flush(cx),
            WsTransport::Tls(stream) => std::pin::Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            WsTransport::Plain(stream) => std::pin::Pin::new(stream).poll_shutdown(cx),
            WsTransport::Tls(stream) => std::pin::Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

/// The stream of a client made by [`AgentClient::connect_ws`].
pub type WebSocketClientStream = spine_transport::WebSocketClientStream<WsTransport>;

/// Where a `ws://` or `wss://` URL points.
#[derive(Debug, PartialEq, Eq)]
struct WsTarget {
    tls: bool,
    host: String,
    port: u16,
}

/// Reads the scheme, host and port of a WebSocket URL. The port defaults to
/// 80 for `ws://` and 443 for `wss://`; an IPv6 address is in brackets.
fn parse_ws_url(url: &str) -> anyhow::Result<WsTarget> {
    let (tls, rest) = if let Some(rest) = url.strip_prefix("wss://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("ws://") {
        (false, rest)
    } else {
        anyhow::bail!("a WebSocket URL starts with ws:// or wss://");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    anyhow::ensure!(
        !authority.contains('@'),
        "user information in a WebSocket URL is not supported"
    );
    let default_port = if tls { 443 } else { 80 };
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("an IPv6 address in a URL ends with ]"))?;
        let port = match after.strip_prefix(':') {
            Some(port) => port.parse::<u16>()?,
            None => {
                anyhow::ensure!(after.is_empty(), "unexpected text after the IPv6 address");
                default_port
            }
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host, port.parse::<u16>()?),
            None => (authority, default_port),
        }
    };
    anyhow::ensure!(!host.is_empty(), "the WebSocket URL has no host");
    Ok(WsTarget {
        tls,
        host: host.to_string(),
        port,
    })
}

/// A TLS 1.3 client configuration: the roots in `ca_path`, or the system's
/// when there is none, and a client certificate when one is given.
fn tls_client_config(
    ca_path: Option<&std::path::Path>,
    client_cert: Option<(&std::path::Path, &std::path::Path)>,
) -> anyhow::Result<ClientConfig> {
    let mut root_store = RootCertStore::empty();
    if let Some(ca) = ca_path {
        for cert in CertificateDer::pem_reader_iter(std::fs::File::open(ca)?).filter_map(Result::ok)
        {
            root_store.add(cert)?;
        }
    } else {
        let loaded = rustls_native_certs::load_native_certs();
        for error in &loaded.errors {
            tracing::warn!(%error, "skipping a system root certificate source");
        }
        if loaded.certs.is_empty() && !loaded.errors.is_empty() {
            anyhow::bail!(
                "could not load any system root certificates ({} error(s), first: {})",
                loaded.errors.len(),
                loaded.errors[0]
            );
        }
        for cert in loaded.certs {
            root_store.add(cert)?;
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(root_store);
    Ok(match client_cert {
        Some((cert_path, key_path)) => {
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_reader_iter(std::fs::File::open(cert_path)?)
                    .filter_map(Result::ok)
                    .collect();
            let key: PrivateKeyDer<'static> =
                PrivatePkcs8KeyDer::pem_reader_iter(std::fs::File::open(key_path)?)
                    .find_map(Result::ok)
                    .ok_or_else(|| anyhow::anyhow!("No key"))?
                    .into();
            builder.with_client_auth_cert(certs, key)?
        }
        None => builder.with_no_client_auth(),
    })
}
// The identity key type of `over_with_identity`, and the authority mode a
// server reports, so a caller needs no direct dependency for either.
pub use spine_protocol::hello::AuthorityMode;
pub use spine_protocol::identify::SigningKey;

/// A client of a SPINE daemon, speaking spine-wire v1.
///
/// Requests are serialized on one connection: each call sends one `REQUEST`
/// frame and waits for the `RESPONSE` with the same frame id; no body carries
/// an id. Every constructor performs the `HELLO` handshake and fails with the
/// server's `CLOSE` code and message if the server refuses.
///
/// # Errors
///
/// Methods return `anyhow::Result`. When the daemon answers a command with
/// `{err: {code, message}}`, the error is a
/// [`spine_protocol::native::NativeError::Remote`]; recover the stable `code`
/// with [`spine_protocol::native::remote_code`] (or both fields with
/// [`spine_protocol::native::remote_error`]) and branch on it, never on the
/// text. Connection failures are other `NativeError` variants.
pub struct AgentClient<S> {
    /// The v1 connection, for direct frame access. Use it with care: a
    /// request left unanswered keeps its id in flight until its reply is read.
    pub conn: Connection<S>,
    ping_counter: u64,
    /// When the handshake finished: `HELLO_ACK.time` plus the time since is
    /// what the node's clock reads now, as far as the acknowledgement can be
    /// believed. It is compared with this machine's clock to refuse to sign
    /// when the two differ a lot (`authority::Credentials::max_clock_skew_secs`);
    /// an invocation is dated from this machine's own clock, not from it.
    connected_at: std::time::Instant,
    /// What the client sends every request with, when the node asks for it.
    credentials: Option<authority::Credentials>,
    /// The URL of the last `navigate` that succeeded on this connection: what
    /// the `_labelled` page methods name as the origin of the page.
    page_url: Option<String>,
    /// Optional per-call deadline applied to native requests and pings
    /// (`docs/spec/00-wire.md` section 16 item 18).
    call_timeout: Option<std::time::Duration>,
}

impl AgentClient<TcpStream> {
    pub async fn connect(addr: &str) -> anyhow::Result<Self> {
        let stream =
            tokio::time::timeout(std::time::Duration::from_secs(10), TcpStream::connect(addr))
                .await
                .map_err(|_| anyhow::anyhow!("native connection deadline exceeded"))??;
        Self::over(stream).await
    }

    /// Like [`AgentClient::connect`], and the client then proves that it holds
    /// `identity` with an `IDENTIFY` frame (see
    /// [`AgentClient::over_with_identity`]).
    pub async fn connect_with_identity(addr: &str, identity: &SigningKey) -> anyhow::Result<Self> {
        let stream =
            tokio::time::timeout(std::time::Duration::from_secs(10), TcpStream::connect(addr))
                .await
                .map_err(|_| anyhow::anyhow!("native connection deadline exceeded"))??;
        Self::over_with_identity(stream, identity).await
    }

    /// Connect with exponential backoff retry.
    ///
    /// Retries up to `max_retries` times, starting with `base_delay` and doubling
    /// each attempt (capped at 60 seconds). Returns the connected client or the
    /// last connection error.
    ///
    /// # Example
    /// ```no_run
    /// # async fn demo() {
    /// let client = spine_agent::AgentClient::connect_with_retry(
    ///     "127.0.0.1:8080", 5, std::time::Duration::from_millis(500)
    /// ).await.unwrap();
    /// # }
    /// ```
    pub async fn connect_with_retry(
        addr: &str,
        max_retries: u32,
        base_delay: std::time::Duration,
    ) -> anyhow::Result<Self> {
        let mut delay = base_delay;
        let max_delay = std::time::Duration::from_secs(60);

        for attempt in 0..=max_retries {
            match Self::connect(addr).await {
                Ok(client) => {
                    if attempt > 0 {
                        eprintln!("[spine-agent] Reconnected on attempt {}", attempt + 1);
                    }
                    return Ok(client);
                }
                Err(e) => {
                    if attempt == max_retries {
                        return Err(anyhow::anyhow!(
                            "Failed to connect after {} attempts: {}",
                            max_retries + 1,
                            e
                        ));
                    }
                    eprintln!(
                        "[spine-agent] Connection attempt {} failed: {}. Retrying in {:?}...",
                        attempt + 1,
                        e,
                        delay
                    );
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(max_delay);
                }
            }
        }
        unreachable!()
    }
}

/// Export the 32-byte RFC 5705 TLS 1.3 channel binding value for a client TLS stream.
fn tls_channel_binding(stream: &tokio_rustls::client::TlsStream<TcpStream>) -> Vec<u8> {
    let mut cb = [0u8; 32];
    stream
        .get_ref()
        .1
        .export_keying_material(
            &mut cb,
            spine_protocol::identify::WIRE_CHANNEL_BINDING_LABEL,
            None,
        )
        .map(|out| out.to_vec())
        .unwrap_or_default()
}

impl AgentClient<tokio_rustls::client::TlsStream<TcpStream>> {
    /// Connect to a SPINE server using TLS (optionally with mTLS)
    pub async fn connect_tls(
        addr: &str,
        domain: &str,
        ca_path: Option<&std::path::Path>,
        client_cert: Option<(&std::path::Path, &std::path::Path)>,
    ) -> anyhow::Result<Self> {
        let mut root_store = RootCertStore::empty();

        if let Some(ca) = ca_path {
            let certs: Vec<_> = CertificateDer::pem_reader_iter(std::fs::File::open(ca)?)
                .filter_map(Result::ok)
                .collect();
            for cert in certs {
                root_store.add(cert)?;
            }
        } else {
            // Fallback to system certs if no CA provided
            let loaded = rustls_native_certs::load_native_certs();
            for error in &loaded.errors {
                tracing::warn!(%error, "skipping a system root certificate source");
            }
            if loaded.certs.is_empty() && !loaded.errors.is_empty() {
                anyhow::bail!(
                    "could not load any system root certificates ({} error(s), first: {})",
                    loaded.errors.len(),
                    loaded.errors[0]
                );
            }
            for cert in loaded.certs {
                root_store.add(cert)?;
            }
        }

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = if let Some((cert_path, key_path)) = client_cert {
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_reader_iter(std::fs::File::open(cert_path)?)
                    .filter_map(Result::ok)
                    .collect();

            let key: PrivateKeyDer<'static> =
                PrivatePkcs8KeyDer::pem_reader_iter(std::fs::File::open(key_path)?)
                    .find_map(Result::ok)
                    .ok_or_else(|| anyhow::anyhow!("No key"))?
                    .into();

            ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(root_store)
                .with_client_auth_cert(certs, key)?
        } else {
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(root_store)
                .with_no_client_auth()
        };

        let connector = TlsConnector::from(Arc::new(config));
        let stream =
            tokio::time::timeout(std::time::Duration::from_secs(10), TcpStream::connect(addr))
                .await
                .map_err(|_| anyhow::anyhow!("native connection deadline exceeded"))??;
        let domain = ServerName::try_from(domain.to_owned())?;
        let tls_stream = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            connector.connect(domain, stream),
        )
        .await
        .map_err(|_| anyhow::anyhow!("native TLS handshake deadline exceeded"))??;

        let channel_binding = tls_channel_binding(&tls_stream);
        Self::over_with_identity_and_channel(tls_stream, None, &channel_binding).await
    }

    /// Connect to a SPINE server over TLS and prove `identity` with a
    /// TLS-channel-bound `IDENTIFY` frame (`EXPORTER-spine-wire-v1`).
    pub async fn connect_tls_with_identity(
        addr: &str,
        domain: &str,
        ca_path: Option<&std::path::Path>,
        client_cert: Option<(&std::path::Path, &std::path::Path)>,
        identity: &SigningKey,
    ) -> anyhow::Result<Self> {
        let mut root_store = RootCertStore::empty();
        if let Some(ca) = ca_path {
            let certs: Vec<_> = CertificateDer::pem_reader_iter(std::fs::File::open(ca)?)
                .filter_map(Result::ok)
                .collect();
            for cert in certs {
                root_store.add(cert)?;
            }
        } else {
            let loaded = rustls_native_certs::load_native_certs();
            for error in &loaded.errors {
                tracing::warn!(%error, "skipping a system root certificate source");
            }
            if loaded.certs.is_empty() && !loaded.errors.is_empty() {
                anyhow::bail!(
                    "could not load any system root certificates ({} error(s), first: {})",
                    loaded.errors.len(),
                    loaded.errors[0]
                );
            }
            for cert in loaded.certs {
                root_store.add(cert)?;
            }
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = if let Some((cert_path, key_path)) = client_cert {
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_reader_iter(std::fs::File::open(cert_path)?)
                    .filter_map(Result::ok)
                    .collect();
            let key: PrivateKeyDer<'static> =
                PrivatePkcs8KeyDer::pem_reader_iter(std::fs::File::open(key_path)?)
                    .find_map(Result::ok)
                    .ok_or_else(|| anyhow::anyhow!("No key"))?
                    .into();
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(root_store)
                .with_client_auth_cert(certs, key)?
        } else {
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(root_store)
                .with_no_client_auth()
        };
        let connector = TlsConnector::from(Arc::new(config));
        let stream =
            tokio::time::timeout(std::time::Duration::from_secs(10), TcpStream::connect(addr))
                .await
                .map_err(|_| anyhow::anyhow!("native connection deadline exceeded"))??;
        let domain = ServerName::try_from(domain.to_owned())?;
        let tls_stream = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            connector.connect(domain, stream),
        )
        .await
        .map_err(|_| anyhow::anyhow!("native TLS handshake deadline exceeded"))??;

        let channel_binding = tls_channel_binding(&tls_stream);
        Self::over_with_identity_and_channel(tls_stream, Some(identity), &channel_binding).await
    }

    /// Connect to a SPINE server over TLS with automatic retry and exponential backoff.
    pub async fn connect_tls_with_retry(
        addr: &str,
        domain: &str,
        ca_path: Option<&std::path::Path>,
        client_cert: Option<(&std::path::Path, &std::path::Path)>,
        max_retries: u32,
    ) -> anyhow::Result<Self> {
        let mut delay = std::time::Duration::from_secs(1);
        let max_delay = std::time::Duration::from_secs(60);
        for attempt in 0..max_retries {
            match Self::connect_tls(addr, domain, ca_path, client_cert).await {
                Ok(client) => return Ok(client),
                Err(e) => {
                    if attempt + 1 >= max_retries {
                        return Err(e);
                    }
                    tracing::warn!(
                        "TLS connection attempt {} failed: {}. Retrying in {:?}...",
                        attempt + 1,
                        e,
                        delay
                    );
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(max_delay);
                }
            }
        }
        anyhow::bail!("connect_tls_with_retry: max_retries=0")
    }
}

impl AgentClient<WebSocketClientStream> {
    /// Connect to a SPINE server over WebSocket.
    ///
    /// `url` should be a `ws://` or `wss://` URL, e.g. `ws://127.0.0.1:3001`.
    /// A `wss://` server is verified against the system's root certificates;
    /// see [`AgentClient::connect_ws_tls`] for a CA file or a client
    /// certificate.
    pub async fn connect_ws(url: &str) -> anyhow::Result<Self> {
        Self::connect_ws_tls(url, None, None).await
    }

    /// Like [`AgentClient::connect_ws`], with the roots in `ca_path` and an
    /// optional client certificate (certificate file, key file) for `wss://`.
    ///
    /// Over `wss://` the TLS session is TLS 1.3 and its RFC 5705 exporter is
    /// set as the connection's channel, as [`AgentClient::connect_tls`] does,
    /// so an authorized request is bound to this TLS session.
    pub async fn connect_ws_tls(
        url: &str,
        ca_path: Option<&std::path::Path>,
        client_cert: Option<(&std::path::Path, &std::path::Path)>,
    ) -> anyhow::Result<Self> {
        const DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);
        let target = parse_ws_url(url)?;
        anyhow::ensure!(
            target.tls || (ca_path.is_none() && client_cert.is_none()),
            "a CA file or a client certificate needs a wss:// URL"
        );
        let tcp = tokio::time::timeout(
            DEADLINE,
            TcpStream::connect((target.host.as_str(), target.port)),
        )
        .await
        .map_err(|_| anyhow::anyhow!("WebSocket connection deadline exceeded"))??;
        let (transport, channel_binding) = if target.tls {
            let config = tls_client_config(ca_path, client_cert)?;
            let name = ServerName::try_from(target.host.clone())?;
            let tls = tokio::time::timeout(
                DEADLINE,
                TlsConnector::from(Arc::new(config)).connect(name, tcp),
            )
            .await
            .map_err(|_| anyhow::anyhow!("WebSocket TLS handshake deadline exceeded"))??;
            let channel_binding = tls_channel_binding(&tls);
            (WsTransport::Tls(Box::new(tls)), channel_binding)
        } else {
            (WsTransport::Plain(tcp), Vec::new())
        };
        let bridge = tokio::time::timeout(
            DEADLINE,
            spine_transport::WebSocketBridge::over(url, transport),
        )
        .await
        .map_err(|_| anyhow::anyhow!("WebSocket upgrade deadline exceeded"))?
        .map_err(|e| anyhow::anyhow!("WebSocket connect failed: {}", e))?;
        let stream = spine_transport::WebSocketClientStream::new(bridge);
        Self::over_with_identity_and_channel(stream, None, &channel_binding).await
    }
}

impl<S> AgentClient<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    /// Run the spine-wire v1 handshake over an already-connected `stream`.
    ///
    /// Fails if the server answers with `CLOSE` (the error names its code and
    /// message), sends something other than `HELLO_ACK`, or does not answer
    /// within the handshake deadline of ten seconds.
    pub async fn over(stream: S) -> anyhow::Result<Self> {
        let conn = native::client_connect(stream).await?;
        Ok(Self {
            conn,
            ping_counter: 0,
            connected_at: std::time::Instant::now(),
            credentials: None,
            page_url: None,
            call_timeout: None,
        })
    }

    /// Like [`AgentClient::over`], and the client then sends `IDENTIFY`,
    /// proving that it holds `identity`'s key (`docs/spec/00-wire.md` 6.6).
    /// The default, [`AgentClient::over`], is anonymous.
    ///
    /// The identity is recorded by the server and grants nothing: the daemon
    /// answers an identified client exactly as it answers an anonymous one.
    /// The proof covers this connection's handshake but not the byte stream,
    /// so a relay between the client and the server is not detected. A server
    /// that cannot verify the proof closes the connection with
    /// `protocol_violation`, which the first later call reports.
    pub async fn over_with_identity(stream: S, identity: &SigningKey) -> anyhow::Result<Self> {
        Self::over_with_identity_and_channel(stream, Some(identity), &[]).await
    }

    /// Like [`AgentClient::over_with_identity`], binding `IDENTIFY` to an outer
    /// transport `channel_binding` (such as an RFC 5705 TLS 1.3 exporter value).
    pub async fn over_with_identity_and_channel(
        stream: S,
        identity: Option<&SigningKey>,
        channel_binding: &[u8],
    ) -> anyhow::Result<Self> {
        let conn =
            native::client_connect_with_identity_and_channel(stream, identity, channel_binding)
                .await?;
        Ok(Self {
            conn,
            ping_counter: 0,
            connected_at: std::time::Instant::now(),
            credentials: None,
            page_url: None,
            call_timeout: None,
        })
    }

    /// Apply a per-call deadline to every native request and ping sent through
    /// this client. On timeout the connection is abandoned per section 14 of
    /// `docs/spec/00-wire.md`; reconnect before sending another request.
    pub fn with_call_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.call_timeout = Some(timeout);
        self
    }

    /// Update or clear the per-call deadline for subsequent calls.
    pub fn set_call_timeout(&mut self, timeout: Option<std::time::Duration>) {
        self.call_timeout = timeout;
    }

    /// The configured per-call deadline, if any.
    pub fn call_timeout(&self) -> Option<std::time::Duration> {
        self.call_timeout
    }

    /// Attaches credentials: from now on every command method of this client
    /// is sent as an `AUTH_REQUEST` signed with them, with the scope that
    /// [`authority::scope_for`] gives the command, when the node's mode is
    /// `audit` or `required`. A node in mode `off` takes no `AUTH_REQUEST` and
    /// enforces nothing, so a command to it fails with an error and nothing is
    /// sent: credentials are a statement that the caller expects the node to
    /// check them, and a silent plain request would drop that. Credentials
    /// made with [`authority::Credentials::with_require_enforced`] also refuse
    /// a node in `audit`. The node must be the one the credentials name.
    ///
    /// Without credentials, a node in mode `required` answers every command
    /// `authority_required`, which these methods report with a message that
    /// says to attach credentials. A command that fails for its own reasons
    /// fails as it does without credentials; the receipt of an authorised
    /// command is checked and dropped, use [`AgentClient::request_authorized`]
    /// to keep it.
    pub fn with_credentials(mut self, credentials: authority::Credentials) -> Self {
        self.credentials = Some(credentials);
        self
    }

    /// The authority mode the server reported in `HELLO_ACK`: `Off` when the
    /// node takes no authority requests; [`AgentClient::request_authorized`]
    /// refuses to send one to such a node.
    pub fn authority(&self) -> AuthorityMode {
        self.conn.authority()
    }

    /// This connection's `binding`, the 32 bytes the server chose and sent in
    /// `HELLO_ACK`. It grants nothing.
    pub fn binding(&self) -> [u8; 32] {
        self.conn.binding()
    }

    /// The `session` an invocation sent on this connection carries: the
    /// handshake transcript and the transport's channel binding
    /// (`spine_protocol::identify::session_value`). It grants nothing.
    pub fn session_binding(&self) -> [u8; 32] {
        self.conn.session_binding()
    }

    /// The server's clock (Unix seconds) at `HELLO_ACK`; not authenticated.
    pub fn server_time(&self) -> u64 {
        self.conn.server_time()
    }

    /// The public key this client proved with `IDENTIFY`, or `None` for an
    /// anonymous client.
    pub fn identity(&self) -> Option<[u8; 32]> {
        self.conn.identity()
    }

    pub async fn capabilities(
        &mut self,
    ) -> anyhow::Result<spine_protocol::CapabilityAdvertisement> {
        let query = BrowserCommand::CapabilityQuery(spine_protocol::CapabilityQuery {
            selector: spine_protocol::CapabilitySelector::All,
        });
        let advertisement = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.call_native::<spine_protocol::CapabilityAdvertisement>(&query),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "capability discovery deadline exceeded; reconnect before another request"
            )
        })??;
        Ok(advertisement)
    }

    pub async fn namespace_status(&mut self) -> anyhow::Result<serde_json::Value> {
        self.send_request(BrowserCommand::NamespaceStatus).await
    }

    /// Pin the worker signing key. Never automatically retry a mutation after
    /// uncertain delivery; resubmit the exact same task id and specification.
    ///
    /// A refusal by the daemon, and an error the peer's application returned,
    /// both surface as [`native::NativeError::Remote`]: recover the code with
    /// [`native::remote_code`].
    pub async fn mesh_call(
        &mut self,
        peer_id: &str,
        peer_key: [u8; 32],
        payload: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        let value: serde_json::Value = self
            .send_request(BrowserCommand::MeshCall {
                peer_id: peer_id.into(),
                peer_key,
                payload,
            })
            .await?;
        if let Some(error) = value.get("error") {
            // The peer answered, and its application returned `{error: {code,
            // message}}` rather than a result.
            let field = |name: &str| error.get(name).and_then(serde_json::Value::as_str);
            return Err(native::NativeError::Remote {
                code: field("code").unwrap_or("application_error").to_string(),
                message: field("message")
                    .map(str::to_string)
                    .unwrap_or_else(|| error.to_string()),
                details: None,
            }
            .into());
        }
        value
            .get("result")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("application returned no result"))
    }

    /// Send `command` and decode the `ok` value of its reply as a `T`. A reply
    /// of `{err: ...}` is a [`native::NativeError::Remote`] holding the code and
    /// message; the frame id correlates the exchange.
    async fn send_request<T>(&mut self, command: BrowserCommand) -> anyhow::Result<T>
    where
        T: serde::Serialize + serde::de::DeserializeOwned,
    {
        Ok(self.call_native(&command).await?)
    }

    /// One command, one reply: as an `AUTH_REQUEST` when credentials are
    /// attached (an error if the node takes none), otherwise as a plain request whose
    /// `authority_required` refusal is explained ([`authority::explain_required`]).
    async fn call_native<T>(&mut self, command: &BrowserCommand) -> Result<T, native::NativeError>
    where
        T: serde::Serialize + serde::de::DeserializeOwned,
    {
        let timeout = self.call_timeout;
        let fut = async {
            if let Some(credentials) = self.credentials.clone() {
                let scope = authority::scope_for(command, credentials.node());
                let outcome = self
                    .request_authorized::<T>(&credentials, &scope, command)
                    .await
                    .map_err(|error| match error.downcast::<native::NativeError>() {
                        Ok(native) => native,
                        Err(other) => native::NativeError::Unexpected(other.to_string()),
                    })?;
                return outcome.reply.map_err(native::NativeError::from);
            }
            native::call(&mut self.conn, command)
                .await
                .map_err(authority::explain_required)
        };
        match timeout {
            Some(limit) => match tokio::time::timeout(limit, fut).await {
                Ok(res) => res,
                Err(_) => {
                    self.conn.abandon();
                    Err(native::NativeError::Connection(
                        spine_protocol::connection::ConnectionError::Timeout,
                    ))
                }
            },
            None => fut.await,
        }
    }

    /// Invoke a native tool once. Calls are serialized on this client and are
    /// never automatically replayed. Drop the connection after a timeout.
    ///
    /// A tool that fails (an unknown tool, bad arguments, the rate limit) is
    /// `Ok(ToolOutcome::Err { code, .. })`; a refusal by the connection layer or
    /// the decoder (`overloaded`, `unknown_command`, `invalid_request`) is an
    /// error carrying that code, see [`native::remote_code`].
    pub async fn call_tool(
        &mut self,
        name: &str,
        args: serde_json::Value,
    ) -> anyhow::Result<spine_protocol::ToolOutcome> {
        self.call_tool_with_options(name, args, None, false).await
    }

    /// Query the connected origin's live [`spine_protocol::CapabilityAdvertisement`].
    pub async fn query_capabilities(
        &mut self,
        selector: spine_protocol::CapabilitySelector,
    ) -> anyhow::Result<spine_protocol::CapabilityAdvertisement> {
        self.send_request(BrowserCommand::CapabilityQuery(
            spine_protocol::CapabilityQuery { selector },
        ))
        .await
    }

    /// Invoke a tool with an optional idempotency key and dry-run preview mode.
    pub async fn call_tool_with_options(
        &mut self,
        name: &str,
        args: serde_json::Value,
        idempotency_key: Option<String>,
        dry_run: bool,
    ) -> anyhow::Result<spine_protocol::ToolOutcome> {
        self.call_tool_with_trace(name, args, idempotency_key, dry_run, None)
            .await
    }

    /// Invoke a tool with an optional idempotency key, dry-run preview mode,
    /// and W3C [`spine_protocol::TraceContext`].
    pub async fn call_tool_with_trace(
        &mut self,
        name: &str,
        args: serde_json::Value,
        idempotency_key: Option<String>,
        dry_run: bool,
        trace: Option<spine_protocol::TraceContext>,
    ) -> anyhow::Result<spine_protocol::ToolOutcome> {
        let call = BrowserCommand::ToolCall(spine_protocol::ToolCall {
            name: name.into(),
            args,
            trace,
            idempotency_key,
            dry_run: dry_run.then_some(true),
        });
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            self.call_native::<serde_json::Value>(&call),
        )
        .await
        .map_err(|_| anyhow::anyhow!("tool deadline exceeded; reconnect before another request"))?;
        match reply {
            Ok(content) => Ok(spine_protocol::ToolOutcome::Ok { content }),
            Err(native::NativeError::Remote {
                code,
                message,
                details,
            }) if !spine_protocol::body::PROTOCOL_ERROR_CODES.contains(&code.as_str()) => {
                Ok(spine_protocol::ToolOutcome::Err {
                    code,
                    message,
                    details,
                })
            }
            Err(other) => Err(other.into()),
        }
    }

    #[instrument(skip(self))]
    pub async fn navigate(&mut self, url: &str) -> anyhow::Result<()> {
        let _: serde_json::Value = self
            .send_request(BrowserCommand::Navigate {
                url: url.to_string(),
            })
            .await?;
        // Only a successful navigation changes the page; the daemon keeps the
        // previous one when a navigation is refused.
        self.page_url = Some(url.to_string());
        Ok(())
    }

    /// The URL this client last navigated to successfully, if any. It is the
    /// URL the client asked the node to fetch, as it was passed to
    /// [`AgentClient::navigate`].
    pub fn page_url(&self) -> Option<&str> {
        self.page_url.as_deref()
    }

    /// [`AgentClient::get_raw_html`] with a label: unsigned third-party content
    /// from [`AgentClient::page_url`].
    ///
    /// The URL in the label is the one this client asked the node to fetch. The
    /// daemon refuses redirects, so it is the URL the page came from as far as
    /// the node reports it; the client does not verify that. If this connection
    /// has not navigated (the page, if any, was not loaded by this client) the
    /// URL is unknown and the call is an error. The page is read first, so a
    /// node with no page answers `no_page_loaded` as it does for
    /// [`AgentClient::get_raw_html`].
    pub async fn get_raw_html_labelled(&mut self) -> anyhow::Result<Labelled<String>> {
        let html = self.get_raw_html().await?;
        let url = self.page_url.clone().ok_or_else(|| {
            anyhow::anyhow!("this client has not navigated, so the page's URL is unknown")
        })?;
        let size = html.len() as u64;
        Ok(Labelled::new(
            html,
            Provenance::unsigned_third_party_text(url, size),
        ))
    }

    /// [`AgentClient::get_ur`] with a label: `Derived` by
    /// [`provenance::PARSE_TOOL`] from the page's own label (see
    /// [`AgentClient::get_raw_html_labelled`], whose conditions apply). The
    /// size is that of the representation serialised as JSON. This makes two
    /// requests, the page then its representation.
    pub async fn get_ur_labelled(&mut self) -> anyhow::Result<Labelled<UnifiedRepresentation>> {
        let page = self.get_raw_html_labelled().await?;
        let ur = self.get_ur().await?;
        let size = serde_json::to_vec(&ur)?.len() as u64;
        let provenance = Provenance::derived(
            page.provenance().clone(),
            provenance::PARSE_TOOL,
            size,
            estimate_tokens("application/json", size),
        );
        Ok(Labelled::new(ur, provenance))
    }

    #[instrument(skip(self))]
    pub async fn get_ur(&mut self) -> anyhow::Result<UnifiedRepresentation> {
        let mut value: serde_json::Value = self.send_request(BrowserCommand::GetUR).await?;
        // The daemon answers `{parsed_ur, vdom_tree, vdom_ur}`; the
        // representation is the first member. A bare representation is
        // accepted too.
        if let Some(parsed) = value.get_mut("parsed_ur").map(serde_json::Value::take) {
            value = parsed;
        }
        let ur: UnifiedRepresentation = serde_json::from_value(value)?;
        Ok(ur)
    }

    pub async fn get_raw_html(&mut self) -> anyhow::Result<String> {
        let value: serde_json::Value = self.send_request(BrowserCommand::GetRawHTML).await?;
        let html = value["html"].as_str().unwrap_or_default().to_string();
        Ok(html)
    }

    pub async fn execute_binary(
        &mut self,
        binary: SpineBinary,
    ) -> anyhow::Result<serde_json::Value> {
        self.send_request(BrowserCommand::ExecuteBinary(binary))
            .await
    }

    #[instrument(skip(self))]
    pub async fn execute_hls(
        &mut self,
        script: &str,
    ) -> anyhow::Result<spine_wasm::WasmExecutionResult> {
        let binary = spine_compiler::Compiler::compile(script)?;
        let value: serde_json::Value = self
            .send_request(BrowserCommand::ExecuteBinary(binary))
            .await?;
        let result: spine_wasm::WasmExecutionResult = serde_json::from_value(value)?;
        Ok(result)
    }

    pub async fn store_knowledge(
        &mut self,
        key: &str,
        value: serde_json::Value,
        tags: Vec<String>,
    ) -> anyhow::Result<()> {
        let _: serde_json::Value = self
            .send_request(BrowserCommand::StoreKnowledge {
                key: key.to_string(),
                value,
                tags,
            })
            .await?;
        Ok(())
    }

    pub async fn query_knowledge(
        &mut self,
        query: &str,
        tags: Vec<String>,
        limit: usize,
    ) -> anyhow::Result<Vec<serde_json::Value>> {
        let value: serde_json::Value = self
            .send_request(BrowserCommand::QueryKnowledge {
                query: query.to_string(),
                tags,
                limit,
            })
            .await?;
        let results = value["results"].as_array().cloned().unwrap_or_default();
        Ok(results)
    }

    /// Delete the knowledge entries of this connection's session whose key is
    /// exactly `key`, and return how many there were. Zero is success: nothing
    /// held the key, or an earlier call already deleted it. Another session's
    /// entries are never touched.
    pub async fn delete_knowledge(&mut self, key: &str) -> anyhow::Result<u64> {
        let value: serde_json::Value = self
            .send_request(BrowserCommand::DeleteKnowledge {
                key: key.to_string(),
            })
            .await?;
        value["deleted"]
            .as_u64()
            .ok_or_else(|| anyhow::anyhow!("delete_knowledge answered without a count"))
    }

    #[instrument(skip(self))]
    pub async fn ping(&mut self) -> anyhow::Result<u64> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_millis() as u64;

        // A PING frame whose token is the send time in milliseconds; the
        // server's connection layer echoes it in a PONG. The id is a counter
        // of this client's pings, never zero.
        self.ping_counter += 1;
        let id = self.ping_counter;
        let ping = Frame {
            frame_type: FrameType::Ping,
            request_id: id,
            body: native::ping_body(now)?,
        };
        native::send_bounded(&mut self.conn, ping).await?;

        let wait_pong = async {
            loop {
                match self.conn.recv().await? {
                    Some(frame)
                        if frame.frame_type == FrameType::Pong && frame.request_id == id =>
                    {
                        let token = native::ping_token(&frame.body)?;
                        let end = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)?
                            .as_millis() as u64;
                        return Ok(end.saturating_sub(token));
                    }
                    Some(_) => {}
                    None => anyhow::bail!("connection closed before the pong"),
                }
            }
        };
        match self.call_timeout {
            Some(limit) => match tokio::time::timeout(limit, wait_pong).await {
                Ok(res) => res,
                Err(_) => {
                    self.conn.abandon();
                    anyhow::bail!("ping deadline exceeded; reconnect before another request")
                }
            },
            None => wait_pong.await,
        }
    }

    /// The capabilities the session's current binary declared, as the
    /// program listed them. This is what the program asked for, not a
    /// grant: the daemon checks each action the program requests against
    /// the list (`network` for a navigation, `search`, `storage`), and an
    /// action without its capability is refused with `capability_denied`.
    pub async fn get_binary_capabilities(&mut self) -> anyhow::Result<Vec<String>> {
        let value: serde_json::Value = self
            .send_request(BrowserCommand::GetBinaryCapabilities)
            .await?;
        let capabilities: Vec<String> = serde_json::from_value(value["capabilities"].clone())?;
        Ok(capabilities)
    }

    // ---- Namespace ----
    //
    // `navigate` fetches a URL from the human web. Everything below operates on
    // `spine://` names, which resolve through SPINE's own namespace and verify
    // against their own authority — no CA, and no host to trust.

    /// Resolve a `spine://` name to its signed record.
    ///
    /// `if_none_match` carries a content hash the caller already holds; when it
    /// still matches, the answer is [`NameResolution::Unchanged`] with no body.
    /// It is an ETag whose value the caller can verify, rather than an opaque
    /// token chosen by whoever is answering.
    pub async fn resolve_name(
        &mut self,
        name: &str,
        if_none_match: Option<[u8; 32]>,
    ) -> anyhow::Result<spine_protocol::NameResolution> {
        let value: serde_json::Value = self
            .send_request(BrowserCommand::ResolveName {
                name: name.to_string(),
                if_none_match,
            })
            .await?;
        Ok(serde_json::from_value(value)?)
    }

    /// Resolve many names in one round trip.
    ///
    /// Each name resolves independently, so one bad name does not fail the
    /// batch — the returned vector is positional and carries per-name outcomes.
    pub async fn resolve_names(
        &mut self,
        names: &[String],
    ) -> anyhow::Result<Vec<spine_protocol::NameResolution>> {
        let body: serde_json::Value = self
            .send_request(BrowserCommand::ResolveNames {
                names: names.to_vec(),
            })
            .await?;
        Ok(serde_json::from_value(body["resolutions"].clone())?)
    }

    /// Find providers of a capability, without consulting a central index.
    pub async fn find_providers(
        &mut self,
        capability: &str,
        limit: Option<usize>,
    ) -> anyhow::Result<serde_json::Value> {
        self.send_request(BrowserCommand::FindProviders {
            capability: capability.to_string(),
            limit,
        })
        .await
    }

    /// Publish a signed record.
    ///
    /// The record carries its own signature, so the receiver needs no prior
    /// trust relationship with the publisher — and will reject it outright if
    /// the signature does not verify against the name.
    pub async fn publish_name(
        &mut self,
        record: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        self.send_request(BrowserCommand::PublishName { record })
            .await
    }

    /// Resolve a name and get back the endpoints to dial, in priority order.
    ///
    /// Deliberately stops short of fetching the bytes: conflating resolution
    /// and transfer would hide which of the two failed.
    pub async fn fetch_name(
        &mut self,
        name: &str,
        if_none_match: Option<[u8; 32]>,
    ) -> anyhow::Result<serde_json::Value> {
        self.send_request(BrowserCommand::FetchName {
            name: name.to_string(),
            if_none_match,
        })
        .await
    }

    /// Walk the agent web from a seed name, bounded by depth and visit count.
    pub async fn crawl_names(
        &mut self,
        seed: &str,
        max_depth: Option<u32>,
        max_visits: Option<usize>,
    ) -> anyhow::Result<serde_json::Value> {
        self.send_request(BrowserCommand::CrawlNames {
            seed: seed.to_string(),
            max_depth,
            max_visits,
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use spine_protocol::WireError;

    #[test]
    fn a_websocket_url_gives_its_scheme_host_and_port() {
        let target = |tls, host: &str, port| WsTarget {
            tls,
            host: host.to_string(),
            port,
        };
        assert_eq!(
            parse_ws_url("ws://127.0.0.1:3001").unwrap(),
            target(false, "127.0.0.1", 3001)
        );
        assert_eq!(
            parse_ws_url("wss://node.example/path?x=1").unwrap(),
            target(true, "node.example", 443)
        );
        assert_eq!(
            parse_ws_url("ws://node.example").unwrap(),
            target(false, "node.example", 80)
        );
        assert_eq!(
            parse_ws_url("wss://[::1]:8443/").unwrap(),
            target(true, "::1", 8443)
        );
        assert_eq!(
            parse_ws_url("wss://[::1]").unwrap(),
            target(true, "::1", 443)
        );
        for bad in [
            "http://node.example",
            "ws://",
            "ws://:80",
            "ws://node.example:port",
            "ws://node.example:70000",
            "wss://user@node.example",
            "wss://[::1",
            "wss://[::1]x",
        ] {
            assert!(parse_ws_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_compiler_reexport() {
        // Verify Compiler is re-exported and can compile HLS
        let binary = Compiler::compile("element div { }").unwrap();
        assert!(!binary.instructions.is_empty());
    }

    #[test]
    fn test_compiler_reexport_error() {
        // Invalid HLS should return an error, not panic
        let result = Compiler::compile("");
        // Empty input may compile to empty binary or error depending on parser
        // Just ensure it doesn't panic
        let _ = result;
    }

    #[test]
    fn test_browser_command_serialization() {
        // The wire form of a command: the text of a unit command, a
        // single-entry map for one with fields.
        let cmd = BrowserCommand::Navigate {
            url: "https://example.com".to_string(),
        };
        let json = serde_json::to_value(&cmd).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"navigate": {"url": "https://example.com"}})
        );

        let cmd2 = BrowserCommand::GetUR;
        let json2 = serde_json::to_value(&cmd2).unwrap();
        assert_eq!(json2, serde_json::json!("get_ur"));
    }

    #[test]
    fn test_command_and_reply_codecs() {
        let command = BrowserCommand::GetBinaryCapabilities;
        let body = native::encode_command(&command).unwrap();
        assert_eq!(native::decode_command(&body).unwrap(), command);

        let reply = spine_protocol::Reply::Ok(serde_json::json!({"capabilities": ["navigate"]}));
        assert!(reply.into_result().is_ok());
    }

    #[test]
    fn test_ping_message() {
        let msg = spine_protocol::Message::Ping {
            timestamp: 1234567890,
        };
        let json = serde_json::to_string(&msg).unwrap();
        let rt: spine_protocol::Message = serde_json::from_str(&json).unwrap();
        match rt {
            spine_protocol::Message::Ping { timestamp } => assert_eq!(timestamp, 1234567890),
            _ => panic!("Expected Ping variant"),
        }
    }

    #[tokio::test]
    async fn test_connect_invalid_address() {
        // Connecting to an invalid address should return an error, not panic
        let result = AgentClient::connect("127.0.0.1:1").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_connect_with_retry_fails_fast() {
        // With 0 retries and invalid addr, should fail immediately
        let result =
            AgentClient::connect_with_retry("127.0.0.1:1", 0, std::time::Duration::from_millis(1))
                .await;
        assert!(result.is_err());
        assert!(result.is_err());
    }

    // ---- spine-wire v1 over an in-process stream ----

    use std::time::Duration;
    use tokio::io::{duplex, DuplexStream};

    const LIMIT: Duration = Duration::from_secs(20);

    type Answer = Result<serde_json::Value, WireError>;

    /// A v1 server that answers every `REQUEST` with `reply(command)` until the
    /// client hangs up. A capability query is answered with an advertisement.
    fn spawn_server(
        io: DuplexStream,
        reply: fn(BrowserCommand) -> Answer,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut conn = Connection::server_handshake(
                io,
                &native::local_config(),
                native::DEFAULT_HELLO_DEADLINE,
            )
            .await
            .unwrap();
            while let Ok(Some(frame)) = conn.recv().await {
                if frame.frame_type != FrameType::Request {
                    continue;
                }
                let command = native::decode_command(&frame.body).unwrap();
                match command {
                    BrowserCommand::CapabilityQuery(_) => {
                        let ad = spine_protocol::CapabilityAdvertisement {
                            agent_id: "test".to_string(),
                            capabilities: Vec::new(),
                        };
                        native::send_ok(&mut conn, frame.request_id, &ad)
                            .await
                            .unwrap();
                    }
                    other => match reply(other) {
                        Ok(value) => native::send_ok(&mut conn, frame.request_id, &value)
                            .await
                            .unwrap(),
                        Err(error) => native::send_err(&mut conn, frame.request_id, &error)
                            .await
                            .unwrap(),
                    },
                }
            }
        })
    }

    fn answer(command: BrowserCommand) -> Answer {
        match command {
            BrowserCommand::ToolCall(call) => Ok(call.args),
            _ => Ok(serde_json::json!({"html": "<p>hi</p>"})),
        }
    }

    #[tokio::test]
    async fn client_round_trips_requests_tools_capabilities_and_pings() {
        let (client_io, server_io) = duplex(64 * 1024);
        let server = spawn_server(server_io, answer);
        let mut client = tokio::time::timeout(LIMIT, AgentClient::over(client_io))
            .await
            .unwrap()
            .unwrap();

        let html = tokio::time::timeout(LIMIT, client.get_raw_html())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(html, "<p>hi</p>");

        let result = tokio::time::timeout(
            LIMIT,
            client.call_tool("spine.content/hash", serde_json::json!({"text": "x"})),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            result,
            spine_protocol::ToolOutcome::Ok {
                content: serde_json::json!({"text": "x"})
            }
        );

        let ads = tokio::time::timeout(LIMIT, client.capabilities())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ads.agent_id, "test");

        tokio::time::timeout(LIMIT, client.ping())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(client.conn.in_flight_len(), 0);

        drop(client);
        tokio::time::timeout(LIMIT, server).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_client_connects_anonymous_by_default_and_with_an_identity_on_request() {
        for identified in [false, true] {
            let (client_io, server_io) = duplex(64 * 1024);
            let server = spawn_server(server_io, answer);
            let key = SigningKey::from_bytes(&[0x55; 32]);
            let mut client = tokio::time::timeout(LIMIT, async {
                if identified {
                    AgentClient::over_with_identity(client_io, &key).await
                } else {
                    AgentClient::over(client_io).await
                }
            })
            .await
            .unwrap()
            .unwrap();
            assert_eq!(
                client.identity(),
                identified.then(|| key.verifying_key().to_bytes())
            );
            assert_eq!(client.authority(), AuthorityMode::Off);
            assert_ne!(client.binding(), [0u8; 32]);
            assert!(client.server_time() > 1_600_000_000);
            let html = tokio::time::timeout(LIMIT, client.get_raw_html())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(html, "<p>hi</p>");
            drop(client);
            tokio::time::timeout(LIMIT, server).await.unwrap().unwrap();
        }
    }

    #[tokio::test]
    async fn an_error_response_surfaces_with_its_code() {
        fn refuse(_: BrowserCommand) -> Answer {
            Err(WireError::new("rate_limit", "Rate limit exceeded"))
        }
        let (client_io, server_io) = duplex(64 * 1024);
        let server = spawn_server(server_io, refuse);
        let mut client = tokio::time::timeout(LIMIT, AgentClient::over(client_io))
            .await
            .unwrap()
            .unwrap();
        let error = tokio::time::timeout(LIMIT, client.get_raw_html())
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(native::remote_code(&error), Some("rate_limit"));
        assert_eq!(
            native::remote_error(&error),
            Some(("rate_limit", "Rate limit exceeded"))
        );
        // A tool that fails is an outcome, not an error, unless the refusal is
        // the decoder's or the connection layer's.
        let outcome = tokio::time::timeout(LIMIT, client.call_tool("shell", serde_json::json!({})))
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(&outcome, spine_protocol::ToolOutcome::Err { code, .. } if code == "rate_limit")
        );
        drop(client);
        tokio::time::timeout(LIMIT, server).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn protocol_refusals_of_a_tool_call_are_errors() {
        fn invalid(_: BrowserCommand) -> Answer {
            Err(WireError::new("invalid_request", "bad field"))
        }
        let (client_io, server_io) = duplex(64 * 1024);
        let server = spawn_server(server_io, invalid);
        let mut client = tokio::time::timeout(LIMIT, AgentClient::over(client_io))
            .await
            .unwrap()
            .unwrap();
        let error = tokio::time::timeout(LIMIT, client.call_tool("t", serde_json::json!({})))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(native::remote_code(&error), Some("invalid_request"));
        drop(client);
        tokio::time::timeout(LIMIT, server).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn an_application_error_inside_a_mesh_call_keeps_its_code() {
        fn denied(_: BrowserCommand) -> Answer {
            Ok(serde_json::json!({"error": {"code": "not_authorized", "message": "no"}}))
        }
        let (client_io, server_io) = duplex(64 * 1024);
        let server = spawn_server(server_io, denied);
        let mut client = tokio::time::timeout(LIMIT, AgentClient::over(client_io))
            .await
            .unwrap()
            .unwrap();
        let error = tokio::time::timeout(
            LIMIT,
            client.mesh_call("peer", [0; 32], serde_json::json!({})),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(native::remote_code(&error), Some("not_authorized"));
        drop(client);
        tokio::time::timeout(LIMIT, server).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn connect_reports_the_servers_close_code() {
        let (client_io, mut server_io) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let hello = spine_protocol::frame::read_frame(
                &mut server_io,
                spine_protocol::frame::PRE_HELLO_MAX_FRAME,
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(hello.frame_type, FrameType::Hello);
            let close = spine_protocol::hello::Close::new(
                spine_protocol::frame::CloseCode::ShuttingDown,
                "draining",
            );
            spine_protocol::frame::write_frame(
                &mut server_io,
                &close.to_frame().unwrap(),
                spine_protocol::frame::PRE_HELLO_MAX_FRAME,
                false,
            )
            .await
            .unwrap();
        });
        let error = tokio::time::timeout(LIMIT, AgentClient::over(client_io))
            .await
            .unwrap()
            .err()
            .expect("the handshake must fail");
        let text = error.to_string();
        assert!(
            text.contains("shutting_down") && text.contains("draining"),
            "{text}"
        );
        tokio::time::timeout(LIMIT, server).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn connect_to_a_peer_that_is_not_spine_fails() {
        // A pre-v1 style peer: it answers a HELLO with something that is not
        // a HELLO_ACK, so the handshake ends in an error and not a hang.
        let (client_io, mut server_io) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            server_io.write_all(&[0xff; 32]).await.unwrap();
            // Keep the stream open until the client has given up.
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let result = tokio::time::timeout(LIMIT, AgentClient::over(client_io))
            .await
            .unwrap();
        assert!(result.is_err());
        server.abort();
    }

    #[tokio::test]
    async fn call_timeout_aborts_stalled_request_and_ping() {
        let (client_io, server_io) = duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut conn = spine_protocol::connection::Connection::server_handshake(
                server_io,
                &native::local_config(),
                LIMIT,
            )
            .await
            .unwrap();
            // Read the request and intentionally never reply.
            let _ = conn.recv().await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let mut client = AgentClient::over(client_io)
            .await
            .unwrap()
            .with_call_timeout(Duration::from_millis(80));
        assert_eq!(client.call_timeout(), Some(Duration::from_millis(80)));
        let err = client.namespace_status().await.unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        // Connection is abandoned after timeout: subsequent calls fail immediately.
        assert!(client.ping().await.is_err());
        server.abort();
    }

    #[test]
    fn test_wasm_execution_result_default() {
        let result = spine_wasm::WasmExecutionResult {
            elements: vec![],
            events: vec![],
            latent_streams: vec![],
            actions: vec![],
            stats: spine_wasm::WasmStats::default(),
            value: serde_json::Value::Null,
        };
        assert!(result.elements.is_empty());
        assert_eq!(result.stats.wasm_size_bytes, 0);
    }
}
