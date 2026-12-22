use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use tempfile::TempDir;

use crate::error::Error;
use crate::object::HashKind;

pub struct OpenedGit {
    pub repo: gix::Repository,
    pub hash_kind: HashKind,
    _clone: Option<TempDir>,
}

pub fn open_source(source: &str) -> Result<OpenedGit, Error> {
    if is_url(source) {
        let dir = tempfile::tempdir()?;
        let mut prep = gix::prepare_clone_bare(source, dir.path())
            .map_err(|err| Error::Message(err.to_string()))?;
        let interrupt = AtomicBool::new(false);
        let (repo, _) = prep
            .fetch_only(gix::progress::Discard, &interrupt)
            .map_err(|err| Error::Message(err.to_string()))?;
        let hash_kind = hash_kind(&repo);
        return Ok(OpenedGit {
            repo,
            hash_kind,
            _clone: Some(dir),
        });
    }
    let path = PathBuf::from(source);
    let repo = open_local(&path)?;
    let hash_kind = hash_kind(&repo);
    Ok(OpenedGit {
        repo,
        hash_kind,
        _clone: None,
    })
}

fn open_local(path: &Path) -> Result<gix::Repository, Error> {
    if path.join(".git").exists() || path.join("HEAD").exists() {
        gix::open(path).map_err(|err| Error::Message(err.to_string()))
    } else {
        gix::discover(path).map_err(|err| Error::Message(err.to_string()))
    }
}

fn hash_kind(repo: &gix::Repository) -> HashKind {
    match repo.object_hash() {
        gix::hash::Kind::Sha256 => HashKind::Sha256,
        _ => HashKind::Sha1,
    }
}

fn is_url(source: &str) -> bool {
    source.contains("://") || source.starts_with("git@")
}
