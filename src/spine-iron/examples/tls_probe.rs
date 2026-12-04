//! Probe SPINE's TLS profiles against another TLS stack, and print what was
//! negotiated and whether it reached CNSA 2.0 (`spine_iron::tls::assess`).
//!
//! ```text
//! tls_probe client <host:port> <server-name> <ca.pem> [default|cnsa2]
//! tls_probe server <host:port> [default|cnsa2]
//! ```
//!
//! `client` connects once in the client role and prints the report. `server`
//! issues a throwaway P-384 certificate with IronPKI, accepts one connection
//! in the server role, and prints the report (or the handshake error). Used
//! for the OpenSSL 3.5 interoperability runs recorded in the CHANGELOG.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use spine_iron::tls::{self, Profile};

fn profile(arg: Option<&String>) -> Profile {
    arg.map(|a| Profile::parse(a).expect("profile: default or cnsa2"))
        .unwrap_or_default()
}

fn print(report: &tls::TlsReport) {
    println!(
        "negotiated: {} {} {}",
        report.protocol, report.key_exchange, report.cipher_suite
    );
    println!("peer key: {:?}", report.peer_key);
    println!(
        "cnsa2: {}  quantum_safe: {}",
        report.cnsa2, report.quantum_safe
    );
    println!("summary: {}", report.summary());
}

fn client(
    addr: &str,
    name: &str,
    ca: &str,
    profile: Profile,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut roots = rustls::RootCertStore::empty();
    for der in spine_iron::pem::decode_all(spine_iron::pem::CERTIFICATE, &std::fs::read(ca)?) {
        roots.add(CertificateDer::from(der))?;
    }
    let config = tls::client_config_builder(profile)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), ServerName::try_from(name.to_string())?)?;
    let mut sock = TcpStream::connect(addr)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock)?;
    }
    print(&tls::assess_connection(&conn));
    let mut stream = rustls::Stream::new(&mut conn, &mut sock);
    let _ = stream.write_all(b"spine tls_probe\n");
    let _ = stream.flush();
    Ok(())
}

fn server(addr: &str, profile: Profile) -> Result<(), Box<dyn std::error::Error>> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let issued = spine_iron::pki::self_signed(&spine_iron::pki::Request {
        cn: "localhost".into(),
        sans: vec!["localhost".into(), "127.0.0.1".into()],
        not_before: now - 300,
        not_after: now + 3600,
        is_ca: false,
        usage: vec![spine_iron::pki::Purpose::TlsServer],
    })?;
    let config = tls::server_config_builder(profile)?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(issued.cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(issued.key_der.clone())),
        )?;
    let listener = TcpListener::bind(addr)?;
    println!("listening on {}", listener.local_addr()?);
    let (mut sock, _) = listener.accept()?;
    let mut conn = rustls::ServerConnection::new(Arc::new(config))?;
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            println!("handshake refused: {e}");
            return Ok(());
        }
    }
    print(&tls::assess_connection(&conn));
    let mut buf = [0u8; 64];
    let mut stream = rustls::Stream::new(&mut conn, &mut sock);
    let _ = stream.read(&mut buf);
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("client") if args.len() >= 5 => {
            client(&args[2], &args[3], &args[4], profile(args.get(5)))
        }
        Some("server") if args.len() >= 3 => server(&args[2], profile(args.get(3))),
        _ => {
            eprintln!("usage: tls_probe client <host:port> <server-name> <ca.pem> [default|cnsa2]");
            eprintln!("       tls_probe server <host:port> [default|cnsa2]");
            std::process::exit(2);
        }
    }
}
