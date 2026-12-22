use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Core(#[from] atlas_core::Error),
    #[error(transparent)]
    Store(#[from] atlas_store::Error),
    #[error(transparent)]
    Crypto(#[from] atlas_crypto::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("config error: {0}")]
    Config(String),
    #[error("not an atlas repository")]
    NotARepository,
    #[error("repository already exists")]
    AlreadyExists,
    #[error("{0}")]
    Message(String),
    #[error("random number generation failed")]
    Rng,
    #[error("unsupported file type at {0}")]
    UnsupportedFile(String),
    #[error("working copy has unsnapshotted changes")]
    DirtyWorkingCopy,
    #[error("nothing to commit")]
    NothingToCommit,
    #[error("branch {0} already exists")]
    BranchExists(String),
    #[error("branch {0} not found")]
    BranchNotFound(String),
    #[error("commit {0} not found")]
    CommitNotFound(String),
    #[error("operation {0} not found")]
    OperationNotFound(i64),
    #[error("nothing to undo")]
    NothingToUndo,
    #[error("commit signature verification failed")]
    BadSignature,
}
