use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("canonical encoding failed: {0}")]
    Encode(String),
    #[error("object decoding failed: {0}")]
    Decode(String),
    #[error("input is not a single well-formed CBOR item")]
    Malformed,
    #[error("input is not canonical CBOR")]
    NonCanonical,
    #[error("unsupported object version {0}")]
    UnsupportedVersion(u16),
    #[error("invalid identifier length")]
    InvalidId,
    #[error("commit layers are not sorted by scope id")]
    UnsortedLayers,
    #[error("layer salt must be 32 bytes")]
    InvalidSalt,
    #[error("sealed layer nonce must be 24 bytes")]
    InvalidNonce,
    #[error("signature must be 64 bytes")]
    InvalidSignature,
    #[error("invalid repository path: {0}")]
    InvalidPath(String),
    #[error("tree entries are not sorted by path")]
    UnsortedTree,
    #[error("tree contains duplicate path {0}")]
    DuplicatePath(String),
}
