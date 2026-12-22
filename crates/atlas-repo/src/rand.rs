use atlas_core::{ChangeId, CommentId, FileId, PullRequestId, ScopeId};

use crate::error::Error;

pub fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Rng)?;
    Ok(bytes)
}

pub fn random_scope_id() -> Result<ScopeId, Error> {
    Ok(ScopeId::from_bytes(random_bytes()?))
}

pub fn random_change_id() -> Result<ChangeId, Error> {
    Ok(ChangeId::from_bytes(random_bytes()?))
}

pub fn random_file_id() -> Result<FileId, Error> {
    Ok(FileId::from_bytes(random_bytes()?))
}

pub fn random_pull_id() -> Result<PullRequestId, Error> {
    Ok(PullRequestId::from_bytes(random_bytes()?))
}

pub fn random_comment_id() -> Result<CommentId, Error> {
    Ok(CommentId::from_bytes(random_bytes()?))
}

pub fn random_salt() -> Result<Vec<u8>, Error> {
    Ok(random_bytes::<32>()?.to_vec())
}

pub fn unix_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}
