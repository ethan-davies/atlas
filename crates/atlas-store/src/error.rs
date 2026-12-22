use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error(transparent)]
    Core(#[from] atlas_core::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("object {kind} {id} is missing")]
    Missing { kind: &'static str, id: String },
    #[error("object {kind} {id} failed integrity check")]
    Corrupt { kind: &'static str, id: String },
    #[error("invalid index value: {0}")]
    Index(String),
}
