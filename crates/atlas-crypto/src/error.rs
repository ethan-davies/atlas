use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("random number generation failed")]
    Rng,
    #[error("invalid key length")]
    InvalidKey,
    #[error("invalid nonce length")]
    InvalidNonce,
    #[error("invalid signature length")]
    InvalidSignature,
    #[error("signature verification failed")]
    Verify,
    #[error("sealing failed")]
    Seal,
    #[error("opening sealed bytes failed")]
    Open,
}
