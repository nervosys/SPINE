//! Key material from IronCrypto's SP 800-90A HMAC_DRBG, seeded from the
//! operating system (`ic_drbg::Rng::from_os`). Never raw OS bytes.

use ic_core::Zeroizing;

/// The DRBG could not be seeded or refused to generate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RngError(pub String);

impl std::fmt::Display for RngError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "random generation failed: {}", self.0)
    }
}

impl std::error::Error for RngError {}

/// Fill `out` from a freshly seeded DRBG.
pub fn fill(out: &mut [u8]) -> Result<(), RngError> {
    let mut rng = ic_drbg::Rng::from_os().map_err(|e| RngError(e.to_string()))?;
    rng.fill(out).map_err(|e| RngError(e.to_string()))
}

/// `N` secret bytes, wiped when dropped.
pub fn secret_array<const N: usize>() -> Result<Zeroizing<[u8; N]>, RngError> {
    let mut out = Zeroizing::new([0u8; N]);
    fill(&mut out[..])?;
    Ok(out)
}
