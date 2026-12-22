mod export;
mod import;

use atlas_core::{CommitId, PrincipalId};

#[derive(Clone, Debug)]
pub struct GitFile {
    pub path: String,
    pub mode: u32,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub enum ImportMapping {
    Scope(String),
    Policy,
}

#[derive(Clone, Debug)]
pub struct GitImportCommit {
    pub git_sha: String,
    pub tree_sha: String,
    pub commit_bytes: Vec<u8>,
    pub parents: Vec<String>,
    pub message: String,
    pub time: i64,
    pub files: Vec<GitFile>,
}

#[derive(Clone, Debug)]
pub enum ExportView {
    Current,
    Public,
    Principal(PrincipalId),
}

#[derive(Clone, Debug)]
pub struct GitExportCommit {
    pub commit_id: CommitId,
    pub parents: Vec<CommitId>,
    pub message: String,
    pub time: i64,
    pub author: PrincipalId,
    pub files: Vec<GitFile>,
    pub imported_sha: Option<String>,
    pub imported_tree: Option<String>,
    pub imported_bytes: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct GitExportSnapshot {
    pub view_key: String,
    pub commits: Vec<GitExportCommit>,
    pub refs: std::collections::BTreeMap<String, CommitId>,
    pub head: Option<String>,
}
