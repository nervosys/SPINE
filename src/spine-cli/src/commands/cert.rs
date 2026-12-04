//! `spine cert` — Certificate management commands

use anyhow::Result;
use colored::Colorize;
use std::path::PathBuf;

use crate::CertAction;

pub async fn run(action: CertAction) -> Result<()> {
    match action {
        CertAction::Generate { output } => generate(output).await,
        CertAction::Info { path } => info(path).await,
    }
}

async fn generate(output: PathBuf) -> Result<()> {
    eprintln!(
        "{} Generating development certificates in {}...",
        "▸".green().bold(),
        output.display()
    );

    std::fs::create_dir_all(&output)?;
    spine_core::tls::generate_dev_certs(&output)?;

    eprintln!("{} Generated certificates:", "✓".green().bold());
    eprintln!("  CA:     {}/ca.pem", output.display());
    eprintln!("  Server: {}/cert.pem + key.pem", output.display());
    eprintln!(
        "  Client: {}/client-cert.pem + client-key.pem",
        output.display()
    );
    eprintln!();
    eprintln!("{}", "Usage:".bold());
    eprintln!("  Server: spine deploy --config spine.toml  (set tls.cert_path/key_path/ca_path)");
    eprintln!(
        "  Client: spine connect <addr> --tls --ca {}/ca.pem --client-cert {}/client-cert.pem --client-key {}/client-key.pem",
        output.display(), output.display(), output.display()
    );

    Ok(())
}

async fn info(path: PathBuf) -> Result<()> {
    use spine_iron::tls::PeerKey;
    let pem_data = std::fs::read(&path)?;
    // PEM through IronCrypto's ic-pkix; the key algorithm through IronPKI.
    let certs = spine_iron::pem::decode_all(spine_iron::pem::CERTIFICATE, &pem_data);

    if certs.is_empty() {
        eprintln!(
            "{} No certificates found in {}",
            "✗".red().bold(),
            path.display()
        );
        return Ok(());
    }

    for (i, der) in certs.iter().enumerate() {
        let key = match spine_iron::tls::peer_key_of(der) {
            PeerKey::EcdsaP384 => "ECDSA P-384 (the CNSA profile's key)".to_string(),
            PeerKey::Classical(id) => format!(
                "{id}: not ECDSA P-384; TLS profile `cnsa2` refuses it, `spine cert generate` issues P-384"
            ),
            PeerKey::Unreadable => "unreadable certificate".to_string(),
        };
        eprintln!(
            "{} Certificate {} ({} bytes DER), key {}",
            "▸".green().bold(),
            i + 1,
            der.len(),
            key
        );
    }

    Ok(())
}
