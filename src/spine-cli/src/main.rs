//! SPINE CLI — Command-line interface for the SPINE agentic web stack
//!
//! # Commands
//!
//! - `spine init` — Scaffold a new SPINE project with config and examples
//! - `spine connect <addr>` — Connect to a SPINE server and start interactive session
//! - `spine query <subcommand>` — Send queries (navigate, knowledge, html, exec)
//! - `spine deploy` — Start a SPINE server from config
//! - `spine benchmark <addr>` — Run performance benchmarks against a server
//! - `spine status <addr>` — Check server health and metrics
//! - `spine authority <subcommand>` — Issue, delegate, inspect and revoke grants
//!
//! `--auth-chain`, `--auth-key` and `--auth-node-key` (or `SPINE_CHAIN`, `SPINE_KEY`,
//! `SPINE_NODE_KEY`) attach authority to the commands that connect to a node,
//! which a node in `authority.mode = "required"` needs for every one of them.

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

mod commands;

/// SPINE — The Agentic Web Stack
#[derive(Parser)]
#[command(name = "spine", version, about = "CLI for the SPINE agentic web stack")]
#[command(propagate_version = true)]
struct Cli {
    /// Enable verbose logging
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Grant chain file (or SPINE_CHAIN): attach authority to every request,
    /// for a node in `authority.mode = "required"`. With --auth-key and
    /// --auth-node-key.
    #[arg(long, global = true)]
    auth_chain: Option<PathBuf>,

    /// Key file or 64 hex characters of the chain's last audience (or
    /// SPINE_KEY). Prefer a file: a command line is visible to other users.
    #[arg(long, global = true)]
    auth_key: Option<String>,

    /// The node's public key, 64 hex characters or a public key file (or
    /// SPINE_NODE_KEY)
    #[arg(long, global = true)]
    auth_node_key: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Serve the native core's read-only tools over MCP stdio
    Mcp(commands::mcp::McpArgs),
    /// Submit and inspect durable work over the signed mesh
    Task {
        #[arg(long, default_value = "127.0.0.1:8080")]
        addr: String,
        #[arg(long)]
        peer: String,
        #[arg(long)]
        peer_key: String,
        #[command(subcommand)]
        action: commands::tasks::TaskAction,
    },
    /// Publish, discover, renew, and retrieve signed agent-web resources
    Name {
        #[arg(long, default_value = "127.0.0.1:8080")]
        addr: String,
        #[command(subcommand)]
        action: commands::names::NameAction,
    },
    /// Initialize a new SPINE project
    Init {
        /// Project directory (default: current directory)
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Project name
        #[arg(short, long)]
        name: Option<String>,

        /// Enable TLS configuration
        #[arg(long)]
        tls: bool,

        /// Include example agent code
        #[arg(long, default_value_t = true)]
        examples: bool,
    },

    /// Connect to a SPINE server
    Connect {
        /// Server address (host:port)
        #[arg(default_value = "127.0.0.1:8080")]
        addr: String,

        /// Use WebSocket transport (ws:// or wss://)
        #[arg(long)]
        ws: bool,

        /// Use TLS
        #[arg(long)]
        tls: bool,

        /// TLS CA certificate path
        #[arg(long)]
        ca: Option<PathBuf>,

        /// TLS domain name
        #[arg(long)]
        domain: Option<String>,

        /// Client certificate path (for mTLS)
        #[arg(long)]
        client_cert: Option<PathBuf>,

        /// Client private key path (for mTLS)
        #[arg(long)]
        client_key: Option<PathBuf>,
    },

    /// Query a SPINE server
    Query {
        #[command(subcommand)]
        action: QueryAction,
    },

    /// Start a SPINE server
    Deploy {
        /// Config file path
        #[arg(short, long, default_value = "spine.toml")]
        config: PathBuf,

        /// Override listen port
        #[arg(short, long)]
        port: Option<u16>,

        /// Override listen host
        #[arg(long)]
        host: Option<String>,
    },

    /// Run performance benchmarks
    Benchmark {
        /// Server address
        #[arg(default_value = "127.0.0.1:8080")]
        addr: String,

        /// Number of iterations
        #[arg(short = 'n', long, default_value_t = 100)]
        iterations: usize,

        /// Number of concurrent connections
        #[arg(short, long, default_value_t = 1)]
        concurrency: usize,
    },

    /// Check server health and metrics
    Status {
        /// Server address
        #[arg(default_value = "127.0.0.1:8080")]
        addr: String,
    },

    /// Certificate management
    #[command(subcommand)]
    Cert(CertAction),

    /// Issue, delegate, inspect and revoke grants (run where the keys are)
    #[command(subcommand)]
    Authority(commands::authority::AuthorityAction),
}

#[derive(Subcommand)]
enum CertAction {
    /// Generate development certificates (CA + server + client)
    Generate {
        /// Output directory for certificates
        #[arg(short, long, default_value = "certs")]
        output: PathBuf,
    },

    /// Show certificate information
    Info {
        /// Path to certificate PEM file
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum QueryAction {
    /// Navigate to a URL and fetch its Unified Representation
    Navigate {
        /// URL to navigate to
        url: String,

        /// Server address
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        addr: String,

        /// Output format: text, json, or compact
        #[arg(short, long, default_value = "text")]
        format: String,
    },

    /// Store knowledge
    Store {
        /// Key
        key: String,

        /// JSON value
        value: String,

        /// Tags (comma-separated)
        #[arg(short, long, default_value = "")]
        tags: String,

        /// Server address
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        addr: String,
    },

    /// Query knowledge base
    Knowledge {
        /// Query string
        query: String,

        /// Tags filter (comma-separated)
        #[arg(short, long, default_value = "")]
        tags: String,

        /// Max results
        #[arg(short, long, default_value_t = 10)]
        limit: usize,

        /// Server address
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        addr: String,
    },

    /// Delete this connection's knowledge entries with a key.
    ///
    /// Knowledge belongs to a session, and each one-shot command starts a new
    /// one, so this finds nothing that an earlier `store` left (it answers 0).
    /// It exists for completeness; an SDK client deletes within its own session.
    DeleteKnowledge {
        /// Key of the entries to delete
        key: String,

        /// Server address
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        addr: String,
    },

    /// Get raw HTML from current page
    Html {
        /// URL to fetch
        url: String,

        /// Server address
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        addr: String,
    },

    /// Execute an HLS script
    Exec {
        /// HLS script file or inline code
        script: String,

        /// Server address
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        addr: String,
    },

    /// Ping the server
    Ping {
        /// Server address
        #[arg(short, long, default_value = "127.0.0.1:8080")]
        addr: String,

        /// Number of pings
        #[arg(short = 'n', long, default_value_t = 5)]
        count: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if cli.verbose {
        std::env::set_var("RUST_LOG", "debug");
    } else if std::env::var("RUST_LOG").is_err() {
        std::env::set_var("RUST_LOG", "info");
    }
    env_logger::init();
    commands::credentials::init(cli.auth_chain, cli.auth_key, cli.auth_node_key)?;

    match cli.command {
        Commands::Mcp(args) => commands::mcp::run(args).await,
        Commands::Name { addr, action } => commands::names::run(addr, action).await,
        Commands::Task {
            addr,
            peer,
            peer_key,
            action,
        } => commands::tasks::run(addr, peer, peer_key, action).await,
        Commands::Init {
            path,
            name,
            tls,
            examples,
        } => commands::init::run(path, name, tls, examples).await,

        Commands::Connect {
            addr,
            ws,
            tls,
            ca,
            domain,
            client_cert,
            client_key,
        } => commands::connect::run(addr, ws, tls, ca, domain, client_cert, client_key).await,

        Commands::Query { action } => match action {
            QueryAction::Navigate { url, addr, format } => {
                commands::query::navigate(addr, url, format).await
            }
            QueryAction::Store {
                key,
                value,
                tags,
                addr,
            } => commands::query::store(addr, key, value, tags).await,
            QueryAction::Knowledge {
                query,
                tags,
                limit,
                addr,
            } => commands::query::knowledge(addr, query, tags, limit).await,
            QueryAction::DeleteKnowledge { key, addr } => {
                commands::query::delete_knowledge(addr, key).await
            }
            QueryAction::Html { url, addr } => commands::query::html(addr, url).await,
            QueryAction::Exec { script, addr } => commands::query::exec(addr, script).await,
            QueryAction::Ping { addr, count } => commands::query::ping(addr, count).await,
        },

        Commands::Deploy { config, port, host } => commands::deploy::run(config, port, host).await,

        Commands::Benchmark {
            addr,
            iterations,
            concurrency,
        } => commands::benchmark::run(addr, iterations, concurrency).await,

        Commands::Status { addr } => commands::status::run(addr).await,

        Commands::Cert(action) => commands::cert::run(action).await,

        Commands::Authority(action) => commands::authority::run(action),
    }
}
