use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    Message(String),
    #[error("not found")]
    NotFound,
    #[error("unauthorized")]
    Unauthorized,
    #[error("rate limited")]
    RateLimited,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Toml(#[from] toml::de::Error),
}

impl Error {
    pub fn status(&self) -> tonic::Status {
        match self {
            Self::NotFound => tonic::Status::not_found("not found"),
            Self::Unauthorized => tonic::Status::not_found("not found"),
            Self::RateLimited => tonic::Status::resource_exhausted("rate limited"),
            other => tonic::Status::invalid_argument(other.to_string()),
        }
    }
}

impl From<atlas_core::Error> for Error {
    fn from(err: atlas_core::Error) -> Self {
        Self::Message(err.to_string())
    }
}

impl From<atlas_accesslog::Error> for Error {
    fn from(err: atlas_accesslog::Error) -> Self {
        Self::Message(err.to_string())
    }
}

impl From<atlas_store::Error> for Error {
    fn from(err: atlas_store::Error) -> Self {
        Self::Message(err.to_string())
    }
}

impl From<atlas_repo::Error> for Error {
    fn from(err: atlas_repo::Error) -> Self {
        Self::Message(err.to_string())
    }
}

impl From<atlas_crypto::Error> for Error {
    fn from(err: atlas_crypto::Error) -> Self {
        Self::Message(err.to_string())
    }
}

impl From<atlas_remote::Error> for Error {
    fn from(err: atlas_remote::Error) -> Self {
        Self::Message(err.to_string())
    }
}

impl From<atlas_policy::Error> for Error {
    fn from(err: atlas_policy::Error) -> Self {
        Self::Message(err.to_string())
    }
}
