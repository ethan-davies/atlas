use std::fs;

use atlas_core::{Commit, CommitId, RefLogEntry};

use crate::error::Error;
use crate::repo::HostedRepo;

pub struct PendingCommit {
    pub commit: Commit,
    pub reflog: RefLogEntry,
}

pub fn pending_path(repo: &HostedRepo, id: CommitId) -> std::path::PathBuf {
    repo.root.join("pending").join(id.to_string())
}

pub fn store_pending(
    repo: &HostedRepo,
    id: CommitId,
    commit: &Commit,
    reflog: &RefLogEntry,
) -> Result<(), Error> {
    fs::create_dir_all(repo.root.join("pending"))?;
    fs::write(pending_path(repo, id), commit.encode()?)?;
    fs::write(
        pending_path(repo, id).with_extension("ref"),
        reflog.encode()?,
    )?;
    Ok(())
}

pub fn load_pending(repo: &HostedRepo, id: CommitId) -> Result<PendingCommit, Error> {
    let path = pending_path(repo, id);
    let reflog_path = path.with_extension("ref");
    if !path.exists() || !reflog_path.exists() {
        return Err(Error::NotFound);
    }
    Ok(PendingCommit {
        commit: Commit::decode(&fs::read(path)?)?,
        reflog: RefLogEntry::decode(&fs::read(reflog_path)?)?,
    })
}

pub fn clear_pending(repo: &HostedRepo, id: CommitId) {
    let path = pending_path(repo, id);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(path.with_extension("ref"));
}
