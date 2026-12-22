use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("policy parse error: {0}")]
    Parse(String),
    #[error("invalid glob {pattern}: {reason}")]
    InvalidGlob { pattern: String, reason: String },
    #[error("policy rules {first} and {second} tie for path {path}")]
    Tie {
        first: String,
        second: String,
        path: String,
    },
    #[error("path {0} is unclassified")]
    Unclassified(String),
    #[error("duplicate policy match {0}")]
    DuplicateMatch(String),
}
