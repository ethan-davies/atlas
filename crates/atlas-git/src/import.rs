use atlas_repo::{ImportMapping, Repository};

use crate::error::Error;
use crate::open::open_source;
use crate::read::read_history;

#[derive(Clone, Debug)]
pub struct ImportOptions {
    pub mapping: ImportMapping,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            mapping: ImportMapping::Scope("public".into()),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ImportReport {
    pub commits: usize,
    pub branches: usize,
    pub tags: usize,
}

pub fn import(
    repo: &mut Repository,
    source: &str,
    options: &ImportOptions,
) -> Result<ImportReport, Error> {
    if let ImportMapping::Policy = options.mapping {
        repo.policy_check()?;
    }
    repo.prepare_git_import(&options.mapping)?;
    let opened = open_source(source)?;
    let history = read_history(&opened.repo, opened.hash_kind)?;
    if history.commits.is_empty() {
        return Err(Error::Message("git repository has no commits".into()));
    }
    for commit in &history.commits {
        repo.write_imported_commit(commit, &options.mapping)?;
    }
    repo.finish_git_import(&history.branches, &history.tags, history.head.as_deref())?;
    Ok(ImportReport {
        commits: history.commits.len(),
        branches: history.branches.len(),
        tags: history.tags.len(),
    })
}
