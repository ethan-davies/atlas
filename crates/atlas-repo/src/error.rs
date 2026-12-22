use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Core(#[from] atlas_core::Error),
    #[error(transparent)]
    Store(#[from] atlas_store::Error),
    #[error(transparent)]
    Crypto(#[from] atlas_crypto::Error),
    #[error(transparent)]
    Policy(#[from] atlas_policy::Error),
    #[error(transparent)]
    AccessLog(#[from] atlas_accesslog::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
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
    #[error("layer commitment mismatch")]
    BadCommitment,
    #[error("principal {0} is not in the local keyring")]
    MissingPrincipalKey(String),
    #[error("scope {0} is not readable")]
    ScopeUnreadable(String),
    #[error("verification failed: {0}")]
    Verify(String),
    #[error("change to {path} would move content from {from} into wider scope {to}")]
    Taint {
        path: String,
        from: String,
        to: String,
    },
    #[error("conflict at {0}")]
    Conflict(String),
    #[error("{0}")]
    Unauthorized(String),
}
