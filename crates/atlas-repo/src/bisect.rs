use atlas_core::CommitId;

use crate::error::Error;
use crate::history::{ancestors, is_ancestor};
use crate::repo::Repository;
use crate::view::load_commit;

#[derive(Clone, Debug)]
pub struct BisectStatus {
    pub current: Option<CommitId>,
    pub remaining: usize,
    pub warning: Option<String>,
}

pub fn start(repo: &mut Repository) -> Result<BisectStatus, Error> {
    repo.index.set_meta("bisect_active", "1")?;
    repo.index.delete_meta("bisect_bad")?;
    repo.index.delete_meta("bisect_good")?;
    Ok(BisectStatus {
        current: repo.head_commit()?,
        remaining: 0,
        warning: repo.partial_view_warning()?,
    })
}

pub fn mark_bad(repo: &mut Repository, spec: Option<&str>) -> Result<BisectStatus, Error> {
    ensure_active(repo)?;
    let id = match spec {
        Some(spec) => repo.resolve_commit(spec)?,
        None => repo
            .head_commit()?
            .ok_or_else(|| Error::Message("no current commit".into()))?,
    };
    repo.index.set_meta("bisect_bad", &id.to_string())?;
    advance(repo)
}

pub fn mark_good(repo: &mut Repository, spec: Option<&str>) -> Result<BisectStatus, Error> {
    ensure_active(repo)?;
    let id = match spec {
        Some(spec) => repo.resolve_commit(spec)?,
        None => repo
            .head_commit()?
            .ok_or_else(|| Error::Message("no current commit".into()))?,
    };
    repo.index.set_meta("bisect_good", &id.to_string())?;
    advance(repo)
}

pub fn reset(repo: &mut Repository) -> Result<(), Error> {
    repo.index.delete_meta("bisect_active")?;
    repo.index.delete_meta("bisect_bad")?;
    repo.index.delete_meta("bisect_good")?;
    Ok(())
}

fn advance(repo: &mut Repository) -> Result<BisectStatus, Error> {
    let warning = repo.partial_view_warning()?;
    let Some(bad) = parse_meta_commit(repo, "bisect_bad")? else {
        return Ok(BisectStatus {
            current: repo.head_commit()?,
            remaining: 0,
            warning,
        });
    };
    let Some(good) = parse_meta_commit(repo, "bisect_good")? else {
        return Ok(BisectStatus {
            current: Some(bad),
            remaining: 0,
            warning,
        });
    };
    if !is_ancestor(&repo.store, &repo.access.state, good, bad)? {
        return Err(Error::Message(
            "good commit is not an ancestor of the bad commit".into(),
        ));
    }
    let mut candidates = Vec::new();
    for id in ancestors(&repo.store, &repo.access.state, bad)? {
        if id != good && is_ancestor(&repo.store, &repo.access.state, good, id)? {
            candidates.push(id);
        }
    }
    candidates.sort_by_key(|id| {
        load_commit(&repo.store, &repo.access.state, *id)
            .map(|commit| commit.time)
            .unwrap_or(0)
    });
    if candidates.is_empty() {
        return Ok(BisectStatus {
            current: Some(bad),
            remaining: 0,
            warning,
        });
    }
    let mid = candidates[candidates.len() / 2];
    repo.checkout_commit(mid)?;
    Ok(BisectStatus {
        current: Some(mid),
        remaining: candidates.len(),
        warning,
    })
}

fn ensure_active(repo: &Repository) -> Result<(), Error> {
    if repo.index.get_meta("bisect_active")?.as_deref() != Some("1") {
        return Err(Error::Message("bisect has not been started".into()));
    }
    Ok(())
}

fn parse_meta_commit(repo: &Repository, key: &str) -> Result<Option<CommitId>, Error> {
    match repo.index.get_meta(key)? {
        Some(hex) => Ok(Some(repo.resolve_commit(&hex)?)),
        None => Ok(None),
    }
}
