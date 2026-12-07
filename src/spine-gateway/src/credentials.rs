//! Authority credentials for the gateway's own calls to its backend node
//! (`docs/spec/03-authority.md`, decision P67 and "The gateway and authority").
//!
//! Opt-in and off by default. With none of the three variables below set, the
//! gateway behaves as it always has: it connects with no credentials and a node
//! in `authority.mode = "required"` refuses everything it sends. With all three
//! set, every command the gateway sends to the backend is an `AUTH_REQUEST`
//! signed with the gateway's own key and covered by the gateway's own chain.
//!
//! | Variable | Value |
//! | --- | --- |
//! | `SPINE_GATEWAY_AUTH_CHAIN` | Path of a chain file (`spine authority issue-root`, `delegate`): one hex grant per line, root first. |
//! | `SPINE_GATEWAY_AUTH_KEY` | Path of the key file of the chain's last audience (`spine authority keygen`): 64 hex characters. A path only, never the key itself, so the secret is not in the process environment. |
//! | `SPINE_GATEWAY_AUTH_NODE_KEY` | The backend node's public key: 64 hex characters, or the path of a public key file (`keygen --public-out`). |
//!
//! The files are the ones the CLI reads for `--auth-chain`, `--auth-key` and
//! `--auth-node-key` (`spine_core::authority_files`); no new format is defined.
//!
//! # What this does and does not mean
//!
//! * **Fails closed at start.** Some of the three set and not the others, a
//!   variable that is set but empty, an unreadable or malformed file, a chain
//!   whose last grant is not for the key: the gateway refuses to start. It
//!   never falls back to calling the node without credentials.
//! * **Fails closed per call.** The credentials are built with
//!   `require_enforced(true)`: the client refuses, before it signs or sends
//!   anything, a node whose mode is not `required` (a node in `audit` runs a
//!   command its gate refused, so the chain would limit nothing), and a node in
//!   `off` is refused whatever that setting is. A command the chain does not
//!   cover is answered `authority_step_N` by the node and becomes a 403 here;
//!   it is not retried, and not retried without credentials.
//! * **The bearer token is still the only thing that authenticates an HTTP
//!   caller.** With credentials configured, anyone who holds the gateway's
//!   bearer token (or, with `SPINE_GATEWAY_ALLOW_UNAUTH=1`, anyone who can
//!   reach the listener) can exercise everything the gateway's chain grants.
//!   The gateway holds that authority for all of its callers. The chain is the
//!   bound on what the gateway can do on the node, so issue it narrow (only the
//!   areas the deployment needs, the lowest effect ceiling, no delegation),
//!   short-lived, and revoke it at the node when the token leaks.
//! * **Per-caller authority is not implemented.** A caller cannot present its
//!   own chain through the gateway; that needs a gateway protocol change.
//! * **The chain expires.** An expired chain is refused at step 7 on every
//!   call (403); restart the gateway with a fresh chain file. The gateway
//!   looks at the chain's window (the tightest across its grants) when it
//!   starts: a chain that has already expired refuses start-up, one that
//!   expires within 24 hours is a warning, and `GET /health` reports the expiry
//!   as `credentials_expires_at` (Unix seconds). After that time a node's
//!   authority refusal is answered 403 saying the gateway's credentials have
//!   expired.
//! * **One node.** The credentials name one node's key. A session may not ask
//!   for another backend address while they are configured (see
//!   `select_backend_addr_for` in `main.rs`).

use std::path::Path;

use anyhow::{bail, ensure, Context, Result};
use spine_agent::authority::Credentials;
use spine_agent::AgentClient;
use spine_core::authority_files as files;
use tokio::net::TcpStream;

/// The chain file.
pub const CHAIN_ENV: &str = "SPINE_GATEWAY_AUTH_CHAIN";
/// The key file of the chain's last audience.
pub const KEY_ENV: &str = "SPINE_GATEWAY_AUTH_KEY";
/// The backend node's public key, as hex or a file.
pub const NODE_KEY_ENV: &str = "SPINE_GATEWAY_AUTH_NODE_KEY";

/// The credentials the three settings name: `None` when none is set, an error
/// when only some are or when a setting cannot be used.
///
/// Takes the values, not the environment, so that it can be tested without
/// touching process-wide state. The credentials require a node in mode
/// `required` (`Credentials::with_require_enforced(true)`).
pub fn credentials_from_settings(
    chain: Option<&str>,
    key: Option<&str>,
    node_key: Option<&str>,
) -> Result<Option<Credentials>> {
    let (chain, key, node_key) = match (chain, key, node_key) {
        (None, None, None) => return Ok(None),
        (Some(chain), Some(key), Some(node_key)) => (chain, key, node_key),
        _ => bail!(
            "{CHAIN_ENV}, {KEY_ENV} and {NODE_KEY_ENV} go together: the grant chain file, the key \
             file of the chain's last audience and the backend node's public key. Set all three \
             or none; the gateway does not start with half a credential set"
        ),
    };
    for (name, value) in [(CHAIN_ENV, chain), (KEY_ENV, key), (NODE_KEY_ENV, node_key)] {
        ensure!(!value.trim().is_empty(), "{name} is set but empty");
    }
    let signer = files::read_signing_key(Path::new(key))
        .with_context(|| format!("{KEY_ENV}: reading the key file"))?;
    let chain = files::read_chain(Path::new(chain))
        .with_context(|| format!("{CHAIN_ENV}: reading the chain file"))?;
    let node = files::read_public_key_argument(node_key)
        .with_context(|| format!("{NODE_KEY_ENV}: reading the node's public key"))?;
    let credentials = Credentials::new(signer, chain, node)
        .context("the gateway's credentials")?
        .with_require_enforced(true);
    Ok(Some(credentials))
}

/// One variable's value: `None` when it is not set, an error when it is set to
/// something that is not text.
fn env_value(name: &str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => bail!("{name} is not valid text"),
    }
}

/// [`credentials_from_settings`] over the process environment.
pub fn credentials_from_env() -> Result<Option<Credentials>> {
    credentials_from_settings(
        env_value(CHAIN_ENV)?.as_deref(),
        env_value(KEY_ENV)?.as_deref(),
        env_value(NODE_KEY_ENV)?.as_deref(),
    )
}

/// A chain that expires within this many seconds is reported at start-up.
pub const EXPIRY_WARNING_SECS: u64 = 24 * 60 * 60;

/// The validity window of the gateway's chain as a whole: the latest `nbf` and
/// the earliest `exp` of its grants, Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainWindow {
    pub not_before: u64,
    pub expires: u64,
}

/// The window of `credentials`' chain.
pub fn chain_window(credentials: &Credentials) -> Result<ChainWindow> {
    let (not_before, expires) = files::chain_window(credentials.chain())
        .with_context(|| format!("{CHAIN_ENV}: the chain's validity window"))?;
    Ok(ChainWindow {
        not_before,
        expires,
    })
}

/// The Unix time now, in seconds, from the clock the credentials code uses.
pub fn now() -> u64 {
    files::unix_now()
}

/// What to make of `window` at `now`: an error when the chain has expired (a
/// gateway holding only an expired chain can do nothing), `Some(warning)` when
/// it expires within [`EXPIRY_WARNING_SECS`] or is not valid yet, `None`
/// otherwise. A node's skew allowance is not applied: it softens the start only.
pub fn check_window(window: ChainWindow, now: u64) -> Result<Option<String>> {
    if now >= window.expires {
        bail!(
            "the gateway's authority chain ({CHAIN_ENV}) expired {} seconds ago (at Unix time {}); \
             issue a fresh chain and restart the gateway",
            now - window.expires,
            window.expires
        );
    }
    if now < window.not_before {
        return Ok(Some(format!(
            "the gateway's authority chain is not valid yet: it starts in {} seconds (at Unix time \
             {}); the node refuses every command until then",
            window.not_before - now,
            window.not_before
        )));
    }
    let left = window.expires - now;
    if left <= EXPIRY_WARNING_SECS {
        return Ok(Some(format!(
            "the gateway's authority chain expires in {left} seconds (at Unix time {}); after \
             that the node refuses every command until the gateway is restarted with a fresh chain",
            window.expires
        )));
    }
    Ok(None)
}

/// `client` with `credentials` attached when there are any. Every command
/// method of the client is then sent as an `AUTH_REQUEST`.
pub fn attach(
    credentials: Option<&Credentials>,
    client: AgentClient<TcpStream>,
) -> AgentClient<TcpStream> {
    match credentials {
        Some(credentials) => client.with_credentials(credentials.clone()),
        None => client,
    }
}

/// Whether `error` is the node's refusal of a command for lack of authority
/// (`authority_required`, `authority_step_N`, ...), as opposed to a failure of
/// the connection, of a receipt or of the command itself.
pub fn is_authority_refusal(error: &anyhow::Error) -> bool {
    spine_protocol::native::remote_code(error).is_some_and(|code| code.starts_with("authority_"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use spine_agent::authority::{Action, Effect};
    use spine_protocol::identify::SigningKey;
    use spine_protocol::native::NativeError;
    use std::path::PathBuf;

    /// A directory of its own for one test, removed at the end of it.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> TempDir {
            let dir = std::env::temp_dir().join(format!(
                "spine-gateway-credentials-{}-{label}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }

        fn path(&self, name: &str) -> String {
            self.0.join(name).to_str().unwrap().to_string()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Writes a key file, a chain file (a root grant from the node's key to the
    /// gateway's key over the `names` area) and returns the node's public key as
    /// hex.
    fn write_credentials(dir: &TempDir, gateway_seed: u8) -> String {
        write_credentials_at(dir, gateway_seed, files::unix_now(), 3_600)
    }

    /// [`write_credentials`] with the chain's `nbf` (`now`) and lifetime chosen.
    fn write_credentials_at(dir: &TempDir, gateway_seed: u8, now: u64, ttl_secs: u64) -> String {
        let node = SigningKey::from_bytes(&[9; 32]);
        let gateway = SigningKey::from_bytes(&[gateway_seed; 32]);
        std::fs::write(
            dir.path("gateway.key"),
            format!("{}\n", files::to_hex(&[gateway_seed; 32])),
        )
        .unwrap();
        let request = files::GrantRequest {
            audience: gateway.verifying_key().to_bytes(),
            role: "service".to_string(),
            areas: vec!["names".to_string()],
            actions: vec![Action::Invoke],
            effect: Effect::Reversible,
            delegable: 0,
            limits: files::limits(None, None, None, None),
            now,
            ttl_secs,
            nonce: [1; 16],
        };
        let grant = files::issue_root(&node, &request).unwrap();
        let chain = files::chain_text(&[grant.encode().unwrap()]);
        std::fs::write(dir.path("gateway.chain"), chain).unwrap();
        files::to_hex(&node.verifying_key().to_bytes())
    }

    #[test]
    fn no_settings_means_no_credentials() {
        assert!(credentials_from_settings(None, None, None)
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_partial_set_is_an_error() {
        let some = Some("x");
        for (chain, key, node) in [
            (some, None, None),
            (None, some, None),
            (None, None, some),
            (some, some, None),
            (some, None, some),
            (None, some, some),
        ] {
            let error = credentials_from_settings(chain, key, node).unwrap_err();
            assert!(
                error.to_string().contains("go together"),
                "{chain:?} {key:?} {node:?}: {error}"
            );
        }
    }

    #[test]
    fn an_empty_setting_is_an_error() {
        let error = credentials_from_settings(Some(""), Some("k"), Some("n")).unwrap_err();
        assert!(error.to_string().contains(CHAIN_ENV), "{error}");
        let error = credentials_from_settings(Some("c"), Some("  "), Some("n")).unwrap_err();
        assert!(error.to_string().contains(KEY_ENV), "{error}");
    }

    #[test]
    fn an_unreadable_file_is_an_error() {
        let dir = TempDir::new("unreadable");
        let node = write_credentials(&dir, 3);
        let key = dir.path("gateway.key");
        let chain = dir.path("gateway.chain");
        let missing = dir.path("missing");

        let error = credentials_from_settings(Some(&missing), Some(&key), Some(&node)).unwrap_err();
        assert!(format!("{error:#}").contains(CHAIN_ENV), "{error:#}");
        let error =
            credentials_from_settings(Some(&chain), Some(&missing), Some(&node)).unwrap_err();
        assert!(format!("{error:#}").contains(KEY_ENV), "{error:#}");
        let error =
            credentials_from_settings(Some(&chain), Some(&key), Some(&missing)).unwrap_err();
        assert!(format!("{error:#}").contains(NODE_KEY_ENV), "{error:#}");
    }

    #[test]
    fn a_chain_that_is_not_for_the_key_is_an_error() {
        let dir = TempDir::new("wrong-key");
        let node = write_credentials(&dir, 3);
        // A different key file than the one the chain's last grant names.
        std::fs::write(
            dir.path("other.key"),
            format!("{}\n", files::to_hex(&[4; 32])),
        )
        .unwrap();
        let error = credentials_from_settings(
            Some(&dir.path("gateway.chain")),
            Some(&dir.path("other.key")),
            Some(&node),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("not for the signing key"),
            "{error:#}"
        );
    }

    #[test]
    fn good_settings_make_credentials_that_require_enforcement() {
        let dir = TempDir::new("good");
        let node = write_credentials(&dir, 3);
        let credentials = credentials_from_settings(
            Some(&dir.path("gateway.chain")),
            Some(&dir.path("gateway.key")),
            Some(&node),
        )
        .unwrap()
        .expect("all three are set");
        assert!(credentials.require_enforced());
        assert_eq!(
            credentials.invoker(),
            SigningKey::from_bytes(&[3; 32]).verifying_key().to_bytes()
        );
        assert_eq!(
            credentials.node(),
            SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes()
        );
        assert_eq!(credentials.chain().len(), 1);
    }

    /// The window of a chain written with `write_credentials_at`.
    fn window_of(label: &str, now: u64, ttl_secs: u64) -> ChainWindow {
        let dir = TempDir::new(label);
        let node = write_credentials_at(&dir, 3, now, ttl_secs);
        let credentials = credentials_from_settings(
            Some(&dir.path("gateway.chain")),
            Some(&dir.path("gateway.key")),
            Some(&node),
        )
        .unwrap()
        .expect("all three are set");
        chain_window(&credentials).unwrap()
    }

    #[test]
    fn the_window_is_the_chains_own() {
        let window = window_of("window", 1_000_000, 3_600);
        assert_eq!(window.not_before, 1_000_000);
        assert_eq!(window.expires, 1_003_600);
    }

    #[test]
    fn an_expired_chain_refuses_start() {
        let window = window_of("expired", now() - 7_200, 3_600);
        let error = check_window(window, now()).unwrap_err();
        assert!(error.to_string().contains("expired"), "{error}");
        // The expiry instant itself is expired, as at the node.
        let error = check_window(window, window.expires).unwrap_err();
        assert!(error.to_string().contains("expired"), "{error}");
    }

    #[test]
    fn a_chain_expiring_soon_is_a_warning() {
        let window = window_of("soon", now(), 3_600);
        let warning = check_window(window, now()).unwrap().expect("a warning");
        assert!(warning.contains("expires in"), "{warning}");
    }

    #[test]
    fn the_warning_starts_at_24_hours_left() {
        let window = window_of("boundary", now(), 3 * 24 * 3_600);
        assert!(check_window(window, window.expires - EXPIRY_WARNING_SECS)
            .unwrap()
            .is_some());
        assert!(
            check_window(window, window.expires - EXPIRY_WARNING_SECS - 1)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_long_lived_chain_is_quiet() {
        let window = window_of("long", now(), 3 * 24 * 3_600);
        assert_eq!(check_window(window, now()).unwrap(), None);
    }

    #[test]
    fn a_chain_not_valid_yet_is_a_warning() {
        let window = window_of("future", now() + 1_000, 7 * 24 * 3_600);
        let warning = check_window(window, now()).unwrap().expect("a warning");
        assert!(warning.contains("not valid yet"), "{warning}");
    }

    #[test]
    fn only_authority_codes_are_authority_refusals() {
        let remote = |code: &str| {
            anyhow::Error::from(NativeError::Remote {
                code: code.to_string(),
                message: "refused".to_string(),
                details: None,
            })
        };
        assert!(is_authority_refusal(&remote("authority_step_10")));
        assert!(is_authority_refusal(&remote("authority_required")));
        assert!(!is_authority_refusal(&remote("invalid_request")));
        assert!(!is_authority_refusal(&anyhow::anyhow!("the receipt: bad")));
        assert!(!is_authority_refusal(&anyhow::Error::from(
            NativeError::Eof
        )));
    }
}
