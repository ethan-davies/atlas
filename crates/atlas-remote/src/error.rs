use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("object store error: {0}")]
    ObjectStore(String),
    #[error("invalid remote url: {0}")]
    Url(String),
    #[error("remote object {0} is missing")]
    Missing(String),
    #[error("ssh error: {0}")]
    Ssh(String),
    #[error("{0}")]
    Message(String),
}
