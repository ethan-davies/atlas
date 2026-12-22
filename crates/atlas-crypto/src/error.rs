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
    #[error("key wrapping failed")]
    Wrap,
    #[error("key unwrapping failed")]
    Unwrap,
    #[error("invalid wrapping key")]
    InvalidWrappingKey,
    #[error("invalid OpenSSH key")]
    InvalidSshKey,
    #[error("encrypted OpenSSH keys are not supported")]
    EncryptedSshKey,
}
