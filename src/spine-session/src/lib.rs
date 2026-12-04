//! # SPINE Session
//!
//! The authenticated, forward-secret session handshake used by the SPINE mesh:
//! a signed ephemeral MLKEM1024-P384 exchange (X-Wing as the named fallback)
//! with ECDSA P-384 identities (Ed25519 still verified), deriving AES-256-GCM
//! session keys with HKDF-SHA-384. Every primitive is IronCrypto's, through
//! `spine-iron`; it depends on no other workspace crate.
//!
//! This is custom cryptography that **has not had external cryptographic
//! review**. See the [`handshake`] module documentation for the construction
//! and its stated limits.

pub mod handshake;
