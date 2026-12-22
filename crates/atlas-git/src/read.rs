use std::collections::{BTreeMap, VecDeque};

use atlas_core::validate_path;
use atlas_repo::{GitFile, GitImportCommit};

use crate::error::Error;
use crate::object::HashKind;

pub struct GitHistory {
    pub commits: Vec<GitImportCommit>,
    pub branches: BTreeMap<String, String>,
    pub tags: BTreeMap<String, String>,
    pub head: Option<String>,
}

pub fn read_history(repo: &gix::Repository, hash_kind: HashKind) -> Result<GitHistory, Error> {
    let mut branches = BTreeMap::new();
    let mut tags = BTreeMap::new();
    let mut tips = Vec::new();

    for reference in repo
        .references()
        .map_err(|err| Error::Message(err.to_string()))?
        .local_branches()
        .map_err(|err| Error::Message(err.to_string()))?
        .peeled()
        .map_err(|err| Error::Message(err.to_string()))?
    {
        let reference = reference.map_err(|err| Error::Message(err.to_string()))?;
        let name = reference
            .name()
            .as_bstr()
            .to_string()
            .strip_prefix("refs/heads/")
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let commit = reference
            .into_fully_peeled_id()
            .map_err(|err| Error::Message(err.to_string()))?;
        let sha = commit.to_string();
        branches.insert(name, sha.clone());
        tips.push(sha);
    }

    for reference in repo
        .references()
        .map_err(|err| Error::Message(err.to_string()))?
        .tags()
        .map_err(|err| Error::Message(err.to_string()))?
        .peeled()
        .map_err(|err| Error::Message(err.to_string()))?
    {
        let reference = reference.map_err(|err| Error::Message(err.to_string()))?;
        let name = reference
            .name()
            .as_bstr()
            .to_string()
            .strip_prefix("refs/tags/")
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        let Ok(id) = reference.into_fully_peeled_id() else {
            continue;
        };
        let object = repo
            .find_object(id)
            .map_err(|err| Error::Message(err.to_string()))?;
        if object.kind != gix::objs::Kind::Commit {
            continue;
        }
        let sha = id.to_string();
        tags.insert(name, sha.clone());
        tips.push(sha);
    }

    if tips.is_empty()
        && let Ok(id) = repo.head_id()
    {
        tips.push(id.to_string());
        branches.insert("main".into(), id.to_string());
    }

    let commits = walk_commits(repo, hash_kind, &tips)?;
    let head = repo.head_name().ok().flatten().and_then(|name| {
        name.as_bstr()
            .to_string()
            .strip_prefix("refs/heads/")
            .map(ToOwned::to_owned)
    });
    Ok(GitHistory {
        commits,
        branches,
        tags,
        head,
    })
}

fn walk_commits(
    repo: &gix::Repository,
    hash_kind: HashKind,
    tips: &[String],
) -> Result<Vec<GitImportCommit>, Error> {
    let mut pending = BTreeMap::new();
    let mut stack = tips.to_vec();
    while let Some(sha) = stack.pop() {
        if pending.contains_key(&sha) {
            continue;
        }
        let commit = load_commit(repo, hash_kind, &sha)?;
        for parent in &commit.parents {
            stack.push(parent.clone());
        }
        pending.insert(sha, commit);
    }

    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
    for (sha, commit) in &pending {
        let mut remaining = 0;
        for parent in &commit.parents {
            if pending.contains_key(parent) {
                remaining += 1;
                children
                    .entry(parent.clone())
                    .or_default()
                    .push(sha.clone());
            }
        }
        indegree.insert(sha.clone(), remaining);
    }
    let mut ready: VecDeque<_> = indegree
        .iter()
        .filter(|(_, degree)| **degree == 0)
        .map(|(sha, _)| sha.clone())
        .collect();
    let mut ordered = Vec::new();
    while let Some(sha) = ready.pop_front() {
        ordered.push(pending.remove(&sha).expect("pending commit"));
        if let Some(next) = children.get(&sha) {
            for child in next {
                let degree = indegree.get_mut(child).expect("child indegree");
                *degree -= 1;
                if *degree == 0 {
                    ready.push_back(child.clone());
                }
            }
        }
    }
    if !pending.is_empty() {
        return Err(Error::Message("cyclic git history".into()));
    }
    Ok(ordered)
}

fn load_commit(
    repo: &gix::Repository,
    hash_kind: HashKind,
    sha: &str,
) -> Result<GitImportCommit, Error> {
    let id =
        gix::ObjectId::from_hex(sha.as_bytes()).map_err(|err| Error::Message(err.to_string()))?;
    if sha.len() != hash_kind.hex_len() {
        return Err(Error::Message(format!("unexpected git object id {sha}")));
    }
    let commit = repo
        .find_commit(id)
        .map_err(|err| Error::Message(err.to_string()))?;
    let parents = commit
        .parent_ids()
        .map(|parent| parent.to_string())
        .collect();
    let message = commit
        .message_raw()
        .map_err(|err| Error::Message(err.to_string()))?
        .to_string();
    let time = commit
        .time()
        .map_err(|err| Error::Message(err.to_string()))?
        .seconds;
    let tree = commit
        .tree()
        .map_err(|err| Error::Message(err.to_string()))?;
    let files = flatten_tree(repo, &tree)?;
    Ok(GitImportCommit {
        git_sha: sha.to_string(),
        tree_sha: tree.id.to_string(),
        commit_bytes: commit.data.clone(),
        parents,
        message,
        time,
        files,
    })
}

fn flatten_tree(repo: &gix::Repository, tree: &gix::Tree<'_>) -> Result<Vec<GitFile>, Error> {
    let entries = tree
        .traverse()
        .breadthfirst
        .files()
        .map_err(|err| Error::Message(err.to_string()))?;
    let mut files = Vec::new();
    for entry in entries {
        if entry.mode.is_tree() {
            continue;
        }
        if entry.mode.is_commit() {
            return Err(Error::Message(format!(
                "submodule {} is not supported",
                entry.filepath
            )));
        }
        if !entry.mode.is_blob_or_symlink() {
            return Err(Error::Message(format!(
                "unsupported git file mode at {}",
                entry.filepath
            )));
        }
        let path = entry.filepath.to_string();
        validate_path(&path).map_err(|err| Error::Message(err.to_string()))?;
        let blob = repo
            .find_blob(entry.oid)
            .map_err(|err| Error::Message(err.to_string()))?;
        let mode = if entry.mode.is_link() {
            0o120000
        } else if entry.mode.is_executable() {
            0o100755
        } else {
            0o100644
        };
        files.push(GitFile {
            path,
            mode,
            bytes: blob.data.clone(),
        });
    }
    files.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(files)
}
