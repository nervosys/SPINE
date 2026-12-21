//! The credentials every connecting subcommand attaches when given
//! (against a node in mode `off` they make a command fail, not go unsigned) (`--auth-chain`, `--auth-key`, `--auth-node-key`, or `SPINE_CHAIN`, `SPINE_KEY`,
//! `SPINE_NODE_KEY`).
//!
//! Given all three, the CLI sends each command as an `AUTH_REQUEST` signed
//! with the key, covered by the chain, for the node with that public key; that
//! is what a node in `authority.mode = "required"` needs. Given none, commands
//! go as plain requests, which a node in `required` refuses with
//! `authority_required`. Given only some, the CLI stops: half a credential set
//! is a mistake, not a choice.

use std::path::PathBuf;
use std::sync::OnceLock;

use anyhow::{bail, Result};
use spine_agent::authority::Credentials;
use spine_agent::AgentClient;
use spine_core::authority_files as files;
use tokio::io::{AsyncRead, AsyncWrite};

static CREDENTIALS: OnceLock<Credentials> = OnceLock::new();

/// Reads the three settings, from the command line first and the environment
/// second, and keeps the credentials they make for the rest of the process.
pub fn init(chain: Option<PathBuf>, key: Option<String>, node_key: Option<String>) -> Result<()> {
    let chain = chain.or_else(|| std::env::var_os("SPINE_CHAIN").map(PathBuf::from));
    let key = key.or_else(|| std::env::var("SPINE_KEY").ok());
    let node_key = node_key.or_else(|| std::env::var("SPINE_NODE_KEY").ok());
    let (chain, key, node_key) = match (chain, key, node_key) {
        (None, None, None) => return Ok(()),
        (Some(chain), Some(key), Some(node_key)) => (chain, key, node_key),
        _ => bail!(
            "--auth-chain, --auth-key and --auth-node-key (or SPINE_CHAIN, SPINE_KEY and SPINE_NODE_KEY) go \
             together: the grant chain file, the key file of the chain's last audience, and the \
             node's public key"
        ),
    };
    let signer = files::read_key_argument(&key)?;
    let chain = files::read_chain(&chain)?;
    let node = files::read_public_key_argument(&node_key)?;
    let credentials = Credentials::new(signer, chain, node)?;
    let _ = CREDENTIALS.set(credentials);
    Ok(())
}

/// `client` with the credentials attached, when there are any.
pub fn attach<S>(client: AgentClient<S>) -> AgentClient<S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    match CREDENTIALS.get() {
        Some(credentials) => client.with_credentials(credentials.clone()),
        None => client,
    }
}
