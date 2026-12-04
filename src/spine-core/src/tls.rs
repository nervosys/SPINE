use spine_iron::pem;
use spine_iron::tls::Profile;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;
use tokio_rustls::rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::{RootCertStore, ServerConfig};
use tokio_rustls::TlsAcceptor;

/// Read every certificate in a PEM file. PEM is decoded by IronCrypto's
/// ic-pkix (through `spine_iron::pem`); a section that does not parse is
/// skipped, as it always was.
pub fn load_certs(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let text = std::fs::read(path)?;
    Ok(pem::decode_all(pem::CERTIFICATE, &text)
        .into_iter()
        .map(CertificateDer::from)
        .collect())
}

pub fn load_private_key(path: &Path) -> anyhow::Result<PrivateKeyDer<'static>> {
    let text = std::fs::read(path)?;
    // Only PKCS#8 ("PRIVATE KEY") sections count, RSA and EC sections are
    // skipped, a section that does not parse is skipped, and the first key wins.
    let key = pem::decode_first(pem::PRIVATE_KEY, &text)
        .ok_or_else(|| anyhow::anyhow!("No private key found"))?;
    Ok(PrivatePkcs8KeyDer::from(key).into())
}

pub fn create_tls_acceptor(
    cert_path: &Path,
    key_path: &Path,
    ca_path: Option<&Path>,
) -> anyhow::Result<TlsAcceptor> {
    let config = build_server_config(cert_path, key_path, ca_path, None)?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Resolve the configured TLS policy without inferring client authentication
/// from an incidental CA file. Missing explicitly required inputs fail closed.
pub fn configured_acceptor(cfg: &crate::config::TlsConfig) -> anyhow::Result<Option<TlsAcceptor>> {
    anyhow::ensure!(
        !cfg.mutual_tls || cfg.enabled,
        "mutual TLS requires enabled TLS"
    );
    anyhow::ensure!(
        cfg.crl_path.is_empty() || cfg.mutual_tls,
        "client CRL requires mutual TLS"
    );
    if !cfg.enabled {
        return Ok(None);
    }
    let ca = if cfg.mutual_tls {
        anyhow::ensure!(
            !cfg.ca_path.is_empty(),
            "mutual TLS requires an explicit CA path"
        );
        Some(Path::new(&cfg.ca_path))
    } else {
        None
    };
    let crl = if cfg.crl_path.is_empty() {
        None
    } else {
        Some(Path::new(&cfg.crl_path))
    };
    let profile = Profile::parse(&cfg.profile).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown TLS profile {:?}: expected \"default\" or \"cnsa2\"",
            cfg.profile
        )
    })?;
    let config = build_server_config_for(
        profile,
        Path::new(&cfg.cert_path),
        Path::new(&cfg.key_path),
        ca,
        crl,
    )?;
    Ok(Some(TlsAcceptor::from(Arc::new(config))))
}

/// Build a rustls `ServerConfig` with optional mTLS and CRL, in the default
/// TLS profile (CNSA 2.0 first, PQ hybrid fallback; see
/// `spine_iron::tls`).
pub fn build_server_config(
    cert_path: &Path,
    key_path: &Path,
    ca_path: Option<&Path>,
    crl_path: Option<&Path>,
) -> anyhow::Result<ServerConfig> {
    build_server_config_for(Profile::CnsaFirst, cert_path, key_path, ca_path, crl_path)
}

/// [`build_server_config`] in an explicit profile: `Profile::Cnsa2` offers
/// and accepts only SecP384r1MLKEM1024, AES-256-GCM and ECDSA P-384.
pub fn build_server_config_for(
    profile: Profile,
    cert_path: &Path,
    key_path: &Path,
    ca_path: Option<&Path>,
    crl_path: Option<&Path>,
) -> anyhow::Result<ServerConfig> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;

    // The provider is chosen explicitly, never a process-global default:
    // IronCrypto's ic-rustls, with SPINE's profile selection.
    let provider = spine_iron::tls::arc_provider(profile, spine_iron::tls::Role::Server);
    let config = if let Some(ca_path) = ca_path {
        let ca_certs = load_certs(ca_path)?;
        let mut roots = RootCertStore::empty();
        for cert in ca_certs {
            roots.add(cert)?;
        }
        let mut builder =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone());
        // Load CRL if provided
        if let Some(crl_path) = crl_path {
            let crl_data = std::fs::read(crl_path)?;
            let crls = if crl_data.starts_with(b"-----BEGIN") {
                // Unlike certificates, a CRL block that does not decode is an
                // error, as it was before: skipping it would quietly drop a
                // revocation.
                let decoded = pem::decode_all(pem::X509_CRL, &crl_data);
                let blocks = crl_data
                    .windows(b"-----BEGIN ".len())
                    .filter(|w| *w == b"-----BEGIN ")
                    .count();
                if decoded.is_empty() || decoded.len() != blocks {
                    anyhow::bail!(
                        "CRL file {} has a PEM block that is not a valid X509 CRL",
                        crl_path.display()
                    );
                }
                decoded
                    .into_iter()
                    .map(CertificateRevocationListDer::from)
                    .collect::<Vec<_>>()
            } else {
                vec![CertificateRevocationListDer::from(crl_data)]
            };
            anyhow::ensure!(
                !crls.is_empty(),
                "configured CRL file contains no revocation lists"
            );
            builder = builder.with_crls(crls);
        }
        let client_auth = builder.build()?;
        ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(spine_iron::tls::protocol_versions(
                profile,
                spine_iron::tls::Role::Server,
            ))?
            .with_client_cert_verifier(client_auth)
            .with_single_cert(certs, key)?
    } else {
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(spine_iron::tls::protocol_versions(
                profile,
                spine_iron::tls::Role::Server,
            ))?
            .with_no_client_auth()
            .with_single_cert(certs, key)?
    };

    Ok(config)
}

// ============================== Certificate Rotation ==============================

/// A TLS acceptor that supports hot-reloading certificates without restarting.
///
/// Uses `ArcSwap` semantics via `Arc<std::sync::RwLock<TlsAcceptor>>` so new
/// connections use the latest certificate while existing connections are unaffected.
pub struct RotatingTlsAcceptor {
    inner: Arc<std::sync::RwLock<TlsAcceptor>>,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
    ca_path: Option<std::path::PathBuf>,
    crl_path: Option<std::path::PathBuf>,
    last_reload: Arc<std::sync::RwLock<SystemTime>>,
}

impl RotatingTlsAcceptor {
    /// Create a new rotating acceptor from certificate files.
    pub fn new(
        cert_path: impl Into<std::path::PathBuf>,
        key_path: impl Into<std::path::PathBuf>,
        ca_path: Option<impl Into<std::path::PathBuf>>,
        crl_path: Option<impl Into<std::path::PathBuf>>,
    ) -> anyhow::Result<Self> {
        let cert_path = cert_path.into();
        let key_path = key_path.into();
        let ca_path = ca_path.map(Into::into);
        let crl_path = crl_path.map(Into::into);

        let config = build_server_config(
            &cert_path,
            &key_path,
            ca_path.as_deref(),
            crl_path.as_deref(),
        )?;
        let acceptor = TlsAcceptor::from(Arc::new(config));

        Ok(Self {
            inner: Arc::new(std::sync::RwLock::new(acceptor)),
            cert_path,
            key_path,
            ca_path,
            crl_path,
            last_reload: Arc::new(std::sync::RwLock::new(SystemTime::now())),
        })
    }

    /// Get a clone of the current TLS acceptor for accepting connections.
    pub fn acceptor(&self) -> TlsAcceptor {
        self.inner.read().unwrap().clone()
    }

    /// Reload certificates from disk. Returns `Ok(true)` if successfully reloaded,
    /// `Ok(false)` if the cert file hasn't been modified since last reload.
    pub fn reload(&self) -> anyhow::Result<bool> {
        // Check if cert file has been modified
        let cert_modified = std::fs::metadata(&self.cert_path)?
            .modified()
            .unwrap_or(SystemTime::UNIX_EPOCH);
        let last = *self.last_reload.read().unwrap();
        if cert_modified <= last {
            return Ok(false);
        }

        let config = build_server_config(
            &self.cert_path,
            &self.key_path,
            self.ca_path.as_deref(),
            self.crl_path.as_deref(),
        )?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        *self.inner.write().unwrap() = acceptor;
        *self.last_reload.write().unwrap() = SystemTime::now();
        Ok(true)
    }

    /// Spawn a background task that periodically checks for certificate changes.
    ///
    /// `interval` is how often to check (e.g., every 60 seconds).
    pub fn spawn_watcher(
        self: &Arc<Self>,
        interval: std::time::Duration,
    ) -> tokio::task::JoinHandle<()> {
        let acceptor = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                match acceptor.reload() {
                    Ok(true) => {
                        tracing::info!("TLS certificates reloaded successfully");
                    }
                    Ok(false) => {} // No change
                    Err(e) => {
                        tracing::warn!("Failed to reload TLS certificates: {e}");
                    }
                }
            }
        })
    }
}

impl Clone for RotatingTlsAcceptor {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            cert_path: self.cert_path.clone(),
            key_path: self.key_path.clone(),
            ca_path: self.ca_path.clone(),
            crl_path: self.crl_path.clone(),
            last_reload: Arc::clone(&self.last_reload),
        }
    }
}

// ============================== Self-Signed Certificate Generation ==============================

/// Parameters for generating a self-signed certificate.
pub struct CertGenParams {
    /// Common Name (CN) for the certificate subject
    pub cn: String,
    /// Subject Alternative Names (SANs): DNS names and IP addresses
    pub sans: Vec<String>,
    /// Validity in days (default: 365)
    pub validity_days: u32,
    /// Whether this is a CA certificate
    pub is_ca: bool,
}

impl Default for CertGenParams {
    fn default() -> Self {
        Self {
            cn: "spine-server".into(),
            sans: vec!["localhost".into(), "127.0.0.1".into()],
            validity_days: 365,
            is_ca: false,
        }
    }
}

/// Generate a self-signed certificate and private key, writing PEM files to disk.
///
/// This is suitable for development/testing. For production, use proper CA-signed
/// certificates or ACME (Let's Encrypt).
pub fn generate_self_signed(
    params: &CertGenParams,
    cert_out: &Path,
    key_out: &Path,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        params.validity_days > 0,
        "certificate validity must be positive"
    );
    let (not_before, not_after) = validity(u64::from(params.validity_days))?;
    let usage = if params.is_ca {
        Vec::new()
    } else {
        vec![spine_iron::pki::Purpose::TlsServer]
    };
    // An ECDSA P-384 key, issued by IronPKI (D3: ECDSA P-384 is what SPINE
    // generates while no post-quantum certificate format is released).
    let issued = spine_iron::pki::self_signed(&spine_iron::pki::Request {
        cn: params.cn.clone(),
        sans: params.sans.clone(),
        not_before,
        not_after,
        is_ca: params.is_ca,
        usage,
    })?;

    // Write PEM files
    if let Some(parent) = cert_out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(cert_out, &issued.cert_pem)?;
    write_secret(key_out, &issued.key_pem)?;

    Ok(())
}

/// `(now - 300 s, now + days)`, in Unix seconds.
fn validity(days: u64) -> anyhow::Result<(u64, u64)> {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| anyhow::anyhow!("system clock is before 1970"))?
        .as_secs();
    Ok((now.saturating_sub(300), now.saturating_add(days * 86400)))
}

/// Write a private key, readable by its owner only where the platform has
/// such permissions.
fn write_secret(path: &Path, pem: &str) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(pem.as_bytes())?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, pem)?;
        Ok(())
    }
}

/// Generate a CA + server certificate pair for development.
///
/// Creates:
///   - `dir/ca.pem` / `dir/ca-key.pem` — CA certificate
///   - `dir/cert.pem` / `dir/key.pem` — Server certificate signed by the CA
///   - `dir/client-cert.pem` / `dir/client-key.pem` — client certificate
///
/// Every key is ECDSA P-384 and every certificate is issued by IronPKI, so a
/// development deployment can run the `cnsa2` TLS profile end to end.
pub fn generate_dev_certs(dir: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dir)?;

    let (nb, ca_na) = validity(3650)?;
    let ca = spine_iron::pki::DevCa::new("SPINE Dev CA", nb, ca_na)?;
    std::fs::write(dir.join("ca.pem"), &ca.ca.cert_pem)?;
    write_secret(&dir.join("ca-key.pem"), &ca.ca.key_pem)?;

    let (nb, na) = validity(365)?;
    let server = ca.issue(&spine_iron::pki::Request {
        cn: "spine-server".to_string(),
        sans: vec!["localhost".to_string(), "127.0.0.1".to_string()],
        not_before: nb,
        not_after: na,
        is_ca: false,
        usage: vec![spine_iron::pki::Purpose::TlsServer],
    })?;
    std::fs::write(dir.join("cert.pem"), &server.cert_pem)?;
    write_secret(&dir.join("key.pem"), &server.key_pem)?;

    // Client cert signed by the same CA (for mTLS testing)
    let client = ca.issue(&spine_iron::pki::Request {
        cn: "spine-agent".to_string(),
        sans: Vec::new(),
        not_before: nb,
        not_after: na,
        is_ca: false,
        usage: vec![spine_iron::pki::Purpose::TlsClient],
    })?;
    std::fs::write(dir.join("client-cert.pem"), &client.cert_pem)?;
    write_secret(&dir.join("client-key.pem"), &client.key_pem)?;

    Ok(())
}

// ============================== ACME (Let's Encrypt) ==============================

/// ACME certificate manager for automatic Let's Encrypt certificates.
///
/// This provides HTTP-01 challenge solving for domain validation.
/// Certificates are automatically renewed before expiry.
pub struct AcmeCertManager {
    /// Domain names to obtain certificates for
    pub domains: Vec<String>,
    /// Directory to store certificates and account keys
    pub cert_dir: std::path::PathBuf,
    /// Use the staging environment (for testing)
    pub staging: bool,
    /// Contact email for the ACME account
    pub contact_email: Option<String>,
    /// Renewal threshold in days — renew when cert expires within this many days
    pub renew_before_days: u32,
}

impl AcmeCertManager {
    pub fn new(domains: Vec<String>, cert_dir: impl Into<std::path::PathBuf>) -> Self {
        Self {
            domains,
            cert_dir: cert_dir.into(),
            staging: false,
            contact_email: None,
            renew_before_days: 30,
        }
    }

    /// Check if an existing certificate needs renewal.
    ///
    /// Returns `true` if the cert doesn't exist or expires within `renew_before_days`.
    pub fn needs_renewal(&self) -> bool {
        let cert_path = self.cert_dir.join("acme-cert.pem");
        if !cert_path.exists() {
            return true;
        }
        match self.cert_expiry() {
            Some(expiry) => {
                let threshold =
                    std::time::Duration::from_secs(self.renew_before_days as u64 * 86400);
                let now = SystemTime::now();
                match expiry.duration_since(now) {
                    Ok(remaining) => remaining < threshold,
                    Err(_) => true, // Already expired
                }
            }
            None => true,
        }
    }

    /// Get the certificate expiry time by reading the PEM and extracting Not After.
    ///
    /// Returns `None` if the certificate can't be read or parsed. PEM is
    /// decoded by IronCrypto's ic-pkix and the certificate parsed by IronPKI.
    fn cert_expiry(&self) -> Option<SystemTime> {
        let cert_path = self.cert_dir.join("acme-cert.pem");
        let pem_data = std::fs::read(&cert_path).ok()?;
        let cert_der = pem::decode_first(pem::CERTIFICATE, &pem_data)?;
        let not_after = spine_iron::pki::not_after(&cert_der)?;
        Some(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(not_after))
    }

    /// Get the path where the ACME cert is stored.
    pub fn cert_path(&self) -> std::path::PathBuf {
        self.cert_dir.join("acme-cert.pem")
    }

    /// Get the path where the ACME key is stored.
    pub fn key_path(&self) -> std::path::PathBuf {
        self.cert_dir.join("acme-key.pem")
    }

    /// Get the ACME directory URL based on staging flag.
    pub fn directory_url(&self) -> &str {
        if self.staging {
            "https://acme-staging-v02.api.letsencrypt.org/directory"
        } else {
            "https://acme-v02.api.letsencrypt.org/directory"
        }
    }

    /// Spawn a background task that checks for certificate renewal periodically.
    ///
    /// The actual ACME protocol interaction requires an HTTP server on port 80
    /// for HTTP-01 challenges. This task only checks and logs when renewal is needed.
    /// Full ACME challenge solving requires external tooling (certbot) or
    /// integration with the gateway's HTTP listener.
    pub fn spawn_renewal_checker(
        self: Arc<Self>,
        check_interval: std::time::Duration,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(check_interval);
            loop {
                ticker.tick().await;
                if self.needs_renewal() {
                    tracing::warn!(
                        "ACME certificate needs renewal for domains: {:?}. \
                         Run `spine cert renew` or configure external ACME client.",
                        self.domains
                    );
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn install_crypto_provider() {
        // Nothing to install: every config here names IronCrypto's provider.
    }

    #[test]
    fn configured_tls_policy_requires_explicit_inputs() {
        install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        generate_dev_certs(dir.path()).unwrap();
        let mut cfg = crate::config::TlsConfig {
            enabled: true,
            cert_path: dir.path().join("cert.pem").to_string_lossy().into_owned(),
            key_path: dir.path().join("key.pem").to_string_lossy().into_owned(),
            ca_path: dir
                .path()
                .join("missing-ca.pem")
                .to_string_lossy()
                .into_owned(),
            ..Default::default()
        };
        assert!(
            configured_acceptor(&cfg).unwrap().is_some(),
            "server-only TLS ignores unused CA paths"
        );
        cfg.mutual_tls = true;
        assert!(configured_acceptor(&cfg).is_err());
        cfg.ca_path = dir.path().join("ca.pem").to_string_lossy().into_owned();
        assert!(configured_acceptor(&cfg).unwrap().is_some());
        cfg.crl_path = dir
            .path()
            .join("missing-crl.pem")
            .to_string_lossy()
            .into_owned();
        assert!(configured_acceptor(&cfg).is_err());
        cfg.enabled = false;
        assert!(configured_acceptor(&cfg).is_err());
    }

    #[test]
    fn test_generate_self_signed() {
        let dir = tempfile::tempdir().unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");

        generate_self_signed(&CertGenParams::default(), &cert_path, &key_path).unwrap();

        assert!(cert_path.exists());
        assert!(key_path.exists());

        // Verify we can load them back
        let certs = load_certs(&cert_path).unwrap();
        assert!(!certs.is_empty());
        let _key = load_private_key(&key_path).unwrap();
    }

    #[test]
    fn test_generate_dev_certs() {
        let dir = tempfile::tempdir().unwrap();
        generate_dev_certs(dir.path()).unwrap();

        // All 6 files should exist
        assert!(dir.path().join("ca.pem").exists());
        assert!(dir.path().join("ca-key.pem").exists());
        assert!(dir.path().join("cert.pem").exists());
        assert!(dir.path().join("key.pem").exists());
        assert!(dir.path().join("client-cert.pem").exists());
        assert!(dir.path().join("client-key.pem").exists());

        // Verify CA can load
        let ca_certs = load_certs(&dir.path().join("ca.pem")).unwrap();
        assert_eq!(ca_certs.len(), 1);

        // Verify server cert chain
        let server_certs = load_certs(&dir.path().join("cert.pem")).unwrap();
        assert!(!server_certs.is_empty());
    }

    #[test]
    fn test_build_server_config_no_client_auth() {
        install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        generate_self_signed(
            &CertGenParams::default(),
            &dir.path().join("cert.pem"),
            &dir.path().join("key.pem"),
        )
        .unwrap();

        let config = build_server_config(
            &dir.path().join("cert.pem"),
            &dir.path().join("key.pem"),
            None,
            None,
        )
        .unwrap();
        assert!(config.alpn_protocols.is_empty());
    }

    #[test]
    fn test_build_server_config_with_mtls() {
        install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        generate_dev_certs(dir.path()).unwrap();

        let config = build_server_config(
            &dir.path().join("cert.pem"),
            &dir.path().join("key.pem"),
            Some(&dir.path().join("ca.pem")),
            None,
        )
        .unwrap();
        // mTLS config should have been built successfully with client cert verifier
        // In rustls 0.23, client auth is configured by passing a verifier at build time
        assert!(config.alpn_protocols.is_empty()); // just verify the config is valid
    }

    #[test]
    fn a_pem_crl_block_that_does_not_decode_is_an_error() {
        // Skipping it would drop a revocation without a word.
        let dir = tempfile::tempdir().unwrap();
        generate_dev_certs(dir.path()).unwrap();
        let crl = dir.path().join("bad.crl");
        std::fs::write(
            &crl,
            "-----BEGIN X509 CRL-----
!!!!
-----END X509 CRL-----
",
        )
        .unwrap();
        let error = build_server_config(
            &dir.path().join("cert.pem"),
            &dir.path().join("key.pem"),
            Some(&dir.path().join("ca.pem")),
            Some(&crl),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("not a valid X509 CRL"),
            "{error}"
        );
    }

    #[test]
    fn dev_certificates_are_p384_and_the_default_server_is_pq_only() {
        let dir = tempfile::tempdir().unwrap();
        generate_dev_certs(dir.path()).unwrap();
        for name in ["ca.pem", "cert.pem", "client-cert.pem"] {
            let der = load_certs(&dir.path().join(name)).unwrap().remove(0);
            assert_eq!(
                spine_iron::tls::peer_key_of(der.as_ref()),
                spine_iron::tls::PeerKey::EcdsaP384,
                "{name}"
            );
        }
        let config = build_server_config(
            &dir.path().join("cert.pem"),
            &dir.path().join("key.pem"),
            None,
            None,
        )
        .unwrap();
        let groups: Vec<u16> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| u16::from(g.name()))
            .collect();
        assert_eq!(groups, vec![0x11ED, 0x11EC]);
    }

    #[test]
    fn test_rotating_acceptor_reload() {
        install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        generate_self_signed(
            &CertGenParams::default(),
            &dir.path().join("cert.pem"),
            &dir.path().join("key.pem"),
        )
        .unwrap();

        let acceptor = RotatingTlsAcceptor::new(
            dir.path().join("cert.pem"),
            dir.path().join("key.pem"),
            None::<PathBuf>,
            None::<PathBuf>,
        )
        .unwrap();

        // First reload: no change (cert not modified since creation)
        let result = acceptor.reload().unwrap();
        assert!(!result);

        // Touch the cert file to simulate modification
        std::thread::sleep(std::time::Duration::from_millis(50));
        let params = CertGenParams {
            cn: "spine-server-v2".into(),
            ..Default::default()
        };
        generate_self_signed(
            &params,
            &dir.path().join("cert.pem"),
            &dir.path().join("key.pem"),
        )
        .unwrap();

        // Now reload should succeed
        let result = acceptor.reload().unwrap();
        assert!(result);
    }

    #[test]
    fn test_acme_cert_manager_needs_renewal() {
        let dir = tempfile::tempdir().unwrap();
        let manager = AcmeCertManager::new(vec!["example.com".into()], dir.path());

        // No cert exists → needs renewal
        assert!(manager.needs_renewal());

        // Staging URL check
        let mut staging_manager = AcmeCertManager::new(vec!["example.com".into()], dir.path());
        staging_manager.staging = true;
        assert!(staging_manager.directory_url().contains("staging"));
    }

    #[test]
    fn test_create_tls_acceptor_self_signed() {
        install_crypto_provider();
        let dir = tempfile::tempdir().unwrap();
        generate_self_signed(
            &CertGenParams::default(),
            &dir.path().join("cert.pem"),
            &dir.path().join("key.pem"),
        )
        .unwrap();

        let acceptor = create_tls_acceptor(
            &dir.path().join("cert.pem"),
            &dir.path().join("key.pem"),
            None,
        );
        assert!(acceptor.is_ok());
    }
}
