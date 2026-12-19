//! # SPINE Session
//!
//! Authenticated, forward-secret hybrid session layer for SPINE:
//! a 3-message signed handshake (SIGMA-I style; not the Noise XX pattern,
//! despite the `noise` in its wire label) combining ephemeral X25519 and
//! ephemeral ML-KEM-768 (FIPS 203), mutual Ed25519 identity authentication
//! with encrypted peer identities, optional channel-binding prologue (e.g.
//! RFC 5705 TLS 1.3 exporter over QUIC), key confirmation, HKDF-SHA256
//! exporter, and deterministic forward-secret key ratcheting with AES-256-GCM.
//!
//! Independent external cryptographic review is tracked in `HANDSHAKE-REVIEW.md`.

pub mod handshake;
