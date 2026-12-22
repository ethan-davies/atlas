use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Core(#[from] atlas_core::Error),
    #[error(transparent)]
    Crypto(#[from] atlas_crypto::Error),
    #[error("access log is empty")]
    Empty,
    #[error("access log must start with genesis")]
    MissingGenesis,
    #[error("access log hash chain is broken at seq {0}")]
    BrokenChain(u64),
    #[error("access log sequence {0} is out of order")]
    BadSequence(u64),
    #[error("access log signature verification failed at seq {0}")]
    BadSignature(u64),
    #[error("unknown principal {0}")]
    UnknownPrincipal(String),
    #[error("unknown scope {0}")]
    UnknownScope(String),
    #[error("scope label {0} already exists")]
    DuplicateScope(String),
    #[error("principal {0} already exists")]
    DuplicatePrincipal(String),
    #[error("group {0} already exists")]
    DuplicateGroup(String),
    #[error("unknown group {0}")]
    UnknownGroup(String),
    #[error("access log signer is not authorized")]
    Unauthorized,
    #[error("access log entry is truncated")]
    Truncated,
    #[error("{0}")]
    Invalid(String),
}
