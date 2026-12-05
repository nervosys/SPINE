//! `spine authority` — the operator's tools for the authority carrier.
//!
//! These run on the machine that holds the keys, not against a running node:
//! they read and write files. Whoever can read the node key file
//! (`[namespace] key_path`) is the root of authority of that node: it can issue
//! a root grant for any scope. Guard that file like the node's private key,
//! because it is.
//!
//! The files are text: a key file holds 64 hexadecimal characters (the seed of
//! an Ed25519 key), a chain file one hex-encoded grant per line, root first,
//! and a revocation file one hex-encoded signed revocation. Lines starting
//! with `#` are comments.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, ensure, Result};
use clap::{Args, Subcommand};
use spine_core::authority_files as files;

#[derive(Subcommand)]
pub enum AuthorityAction {
    /// Make a new key and write its seed to a file that must not exist yet.
    /// Prints the public key.
    Keygen {
        /// The key file to create (readable by its owner only, on Unix)
        #[arg(long)]
        out: PathBuf,
        /// Also write the public key to this file (what `--auth-node-key` and
        /// `--to` accept)
        #[arg(long)]
        public_out: Option<PathBuf>,
    },
    /// Print the public key of a key file or of 64 hex characters of seed
    Pubkey {
        /// The key file, or its 64 hex characters
        #[arg(long)]
        signing_key: String,
    },
    /// Issue a root grant from this node's key. Run it on the node's machine;
    /// whoever can read the node key file can do this.
    IssueRoot {
        /// The node's key file (`[namespace] key_path`)
        #[arg(long)]
        node_key_file: String,
        #[command(flatten)]
        grant: GrantArgs,
        /// The chain file to create: the one grant
        #[arg(long)]
        out: PathBuf,
    },
    /// Extend a chain with a grant from the holder of its last grant, no
    /// broader than that grant
    Delegate {
        /// The chain file to extend (it is not changed)
        #[arg(long)]
        chain_file: PathBuf,
        /// The key file of the chain's last audience
        #[arg(long)]
        signing_key: String,
        #[command(flatten)]
        grant: GrantArgs,
        /// The chain file to create: the longer chain
        #[arg(long)]
        out: PathBuf,
    },
    /// Describe a chain file: each grant, its limits and window, and which
    /// of the 21 commands the last grant covers. Does not verify the chain
    /// against a node, which may still refuse it.
    Inspect {
        /// The chain file
        chain_file: PathBuf,
    },
    /// Sign a revocation of one grant of a chain. The signer must be the
    /// issuer of that grant or of one above it. Put the file in the node's
    /// `[authority] revocations_path` (a directory takes files named `*.rev`);
    /// the node picks it up at its next reload.
    Revoke {
        /// The key file of the revoker
        #[arg(long)]
        signing_key: String,
        /// The chain that holds the grant
        #[arg(long)]
        chain_file: PathBuf,
        /// Which grant of the chain, counting from 1 (default: the last)
        #[arg(long)]
        grant_index: Option<usize>,
        /// The revocation file to create
        #[arg(long)]
        out: PathBuf,
    },
    /// Lower the authority ledger's low-water mark to now plus the accepted
    /// clock skew, when it is ahead of that. For a node whose clock was
    /// stepped far forward and then corrected: until real time reaches the
    /// mark, every invocation is refused. Deletes the nonce rows dated below
    /// the new mark. Run it with the node STOPPED: it opens the ledger store
    /// named by the node's configuration, and running it against a live node
    /// is not detected (the store has no lock this command can test), so the
    /// node's own writes could race it. Prints the old and the new mark, and
    /// does nothing when the mark is not ahead.
    ResetFloor {
        /// The node's configuration file (`spine.toml`): its
        /// `namespace.records_path` is the ledger store and its
        /// `authority.skew_secs` is the future-dating the node accepts
        #[arg(long)]
        config: PathBuf,
        /// Confirm that the node is stopped and that invocations dated in the
        /// next `skew_secs` seconds may be refused as the cost of the reset
        #[arg(long)]
        yes_the_node_is_stopped: bool,
    },
}

/// What a grant allows. Every grant has an expiry: there is no option for none.
#[derive(Args)]
pub struct GrantArgs {
    /// The public key the grant is for: 64 hex characters or a public key file
    #[arg(long)]
    to: String,
    /// An audit label: principal, operator, agent or service
    #[arg(long, default_value = "agent")]
    role: String,
    /// Areas of the node's resource tree, comma separated: session, outbound,
    /// binaries, knowledge, names, resources, status, mesh, tools; or `all`
    #[arg(long, value_delimiter = ',', required = true)]
    areas: Vec<String>,
    /// Actions, comma separated: read, invoke, publish, admin
    #[arg(long, default_value = "read")]
    actions: String,
    /// Ceiling on the effect class: read, reversible or irreversible
    #[arg(long, default_value = "read")]
    effect: String,
    /// How many further links may follow this grant
    #[arg(long, default_value_t = 0)]
    delegable: u32,
    /// Most invocations over the life of the grant
    #[arg(long)]
    calls: Option<u64>,
    /// Most declared cost over the life of the grant
    #[arg(long)]
    cost: Option<u64>,
    /// Most bytes over the life of the grant
    #[arg(long)]
    bytes: Option<u64>,
    /// Most invocations in any rolling minute
    #[arg(long)]
    rate: Option<u64>,
    /// How long the grant is valid, in seconds (default 24 hours; at most a
    /// year)
    #[arg(long, default_value_t = files::DEFAULT_TTL_SECS)]
    ttl_secs: u64,
}

impl GrantArgs {
    fn request(&self) -> Result<files::GrantRequest> {
        Ok(files::GrantRequest {
            audience: files::read_public_key_argument(&self.to)?,
            role: self.role.clone(),
            areas: self.areas.clone(),
            actions: files::parse_actions(&self.actions)?,
            effect: files::parse_effect(&self.effect)?,
            delegable: self.delegable,
            limits: files::limits(self.calls, self.cost, self.bytes, self.rate),
            now: files::unix_now(),
            ttl_secs: self.ttl_secs,
            nonce: rand::random(),
        })
    }
}

pub fn run(action: AuthorityAction) -> Result<()> {
    match action {
        AuthorityAction::Keygen { out, public_out } => keygen(&out, public_out.as_deref()),
        AuthorityAction::Pubkey { signing_key } => {
            let key = files::read_key_argument(&signing_key)?;
            println!("{}", files::to_hex(&key.verifying_key().to_bytes()));
            Ok(())
        }
        AuthorityAction::IssueRoot {
            node_key_file,
            grant,
            out,
        } => {
            let node = files::read_key_argument(&node_key_file)?;
            let root = files::issue_root(&node, &grant.request()?)?;
            let bytes = root
                .encode()
                .map_err(|e| anyhow!("encoding the grant: {e}"))?;
            files::create_file(
                &out,
                &files::chain_text(std::slice::from_ref(&bytes)),
                false,
            )?;
            let text = files::describe_chain(&[bytes], files::unix_now())?;
            println!("{text}");
            println!(
                "wrote {}. The node key file is the root of authority for this node: \
                 whoever can read it can issue any grant.",
                out.display()
            );
            Ok(())
        }
        AuthorityAction::Delegate {
            chain_file,
            signing_key,
            grant,
            out,
        } => {
            let chain = files::read_chain(&chain_file)?;
            let holder = files::read_key_argument(&signing_key)?;
            let longer = files::delegate(&holder, &chain, &grant.request()?)?;
            files::create_file(&out, &files::chain_text(&longer), false)?;
            println!("{}", files::describe_chain(&longer, files::unix_now())?);
            println!("wrote {}", out.display());
            Ok(())
        }
        AuthorityAction::Inspect { chain_file } => {
            let chain = files::read_chain(&chain_file)?;
            println!("{}", files::describe_chain(&chain, files::unix_now())?);
            Ok(())
        }
        AuthorityAction::Revoke {
            signing_key,
            chain_file,
            grant_index,
            out,
        } => revoke(&signing_key, &chain_file, grant_index, &out),
        AuthorityAction::ResetFloor {
            config,
            yes_the_node_is_stopped,
        } => reset_floor(&config, yes_the_node_is_stopped),
    }
}

fn reset_floor(config: &Path, node_is_stopped: bool) -> Result<()> {
    ensure!(
        node_is_stopped,
        "reset-floor changes the ledger of a node that must not be running; stop the node and \
         pass --yes-the-node-is-stopped (a running node is not detected)"
    );
    let config = spine_core::SpineConfig::from_file(config)?;
    let done = spine_core::authority_ledger::reset_floor_at_path(
        &config.namespace.records_path,
        files::unix_now(),
        config.authority.skew_secs,
    )?;
    println!(
        "low-water mark: was {} ({} s ahead of now), now {}; {} nonce row(s) deleted, {} kept",
        done.old_floor,
        done.old_floor.saturating_sub(files::unix_now()),
        done.new_floor,
        done.nonces_removed,
        done.nonces_kept
    );
    println!(
        "invocations dated before {} are refused. Start the node again.",
        done.new_floor
    );
    Ok(())
}

fn keygen(out: &Path, public_out: Option<&Path>) -> Result<()> {
    let seed: [u8; 32] = rand::random();
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let public = files::to_hex(&key.verifying_key().to_bytes());
    // Written before the public file, so that a failure leaves no public key
    // for a secret that was never saved.
    files::create_file(out, &format!("{}\n", files::to_hex(&seed)), true)?;
    if let Some(path) = public_out {
        files::create_file(path, &format!("# SPINE public key\n{public}\n"), false)?;
    }
    println!("{public}");
    eprintln!(
        "wrote the secret key to {}. Anyone who can read that file can act as this key; on \
         systems other than Unix its access control is whatever its directory gives it.",
        out.display()
    );
    Ok(())
}

fn revoke(signing_key: &str, chain_file: &Path, index: Option<usize>, out: &Path) -> Result<()> {
    let signer = files::read_key_argument(signing_key)?;
    let chain = files::read_chain(chain_file)?;
    let ids = files::grant_ids(&chain)?;
    let position = match index {
        Some(n) => {
            ensure!(
                (1..=ids.len()).contains(&n),
                "the chain has {} grant(s); --grant-index counts from 1",
                ids.len()
            );
            n - 1
        }
        None => ids.len() - 1,
    };
    let revocation =
        files::issue_revocation(&signer, ids[position], files::unix_now(), rand::random())?;
    if !files::revocation_applies(&revocation, &chain)? {
        bail!(
            "this key did not issue grant {} or any grant above it in the chain, so a node would \
             ignore the revocation; sign it with the key that issued that grant (the node key for \
             a root grant)",
            position + 1
        );
    }
    files::create_file(out, &files::revocation_text(&revocation)?, false)?;
    println!(
        "wrote {}: revokes grant {} of the chain, and with it every chain through that grant. \
         It takes effect on a node when the node next reloads its revocations.",
        out.display(),
        position + 1
    );
    Ok(())
}
