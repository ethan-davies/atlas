use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use atlas_core::PrincipalId;
use atlas_repo::{ExportView, GitExportCommit, Repository};

use crate::error::Error;
use crate::object::{
    HashKind, encode_commit, infer_hash_kind, parse_commit_identity, parse_commit_parents,
    write_loose_object, write_tree,
};

#[derive(Clone, Debug)]
pub struct ExportReport {
    pub commits: usize,
    pub refs: usize,
}

pub fn parse_export_view(repo: &Repository, view: &str) -> Result<ExportView, Error> {
    if view == "public" {
        return Ok(ExportView::Public);
    }
    if view == "current" {
        return Ok(ExportView::Current);
    }
    let bytes = hex::decode(view).map_err(|_| Error::Message(format!("unknown view {view}")))?;
    let id = PrincipalId::try_from_slice(&bytes)
        .map_err(|_| Error::Message(format!("unknown view {view}")))?;
    if id == repo.principal_id() {
        Ok(ExportView::Current)
    } else {
        Ok(ExportView::Principal(id))
    }
}

pub fn export(repo: &Repository, dest: &Path, view: &ExportView) -> Result<ExportReport, Error> {
    let snapshot = repo.export_git_snapshot(view)?;
    let kind = infer_hash_kind(
        dest,
        snapshot
            .commits
            .iter()
            .filter_map(|commit| commit.imported_sha.as_deref()),
    );
    let git_dir = prepare_git_dir(dest, kind)?;
    let mut sha_for = BTreeMap::new();
    for commit in &snapshot.commits {
        let parents: Vec<String> = commit
            .parents
            .iter()
            .map(|parent| {
                sha_for
                    .get(parent)
                    .cloned()
                    .ok_or_else(|| Error::Message(format!("missing exported parent {parent}")))
            })
            .collect::<Result<_, _>>()?;
        let tree = write_tree(&git_dir, kind, &commit.files)?;
        let sha = write_export_commit(&git_dir, kind, commit, &tree, &parents)?;
        repo.record_git_export(&snapshot.view_key, commit.commit_id, &sha)?;
        sha_for.insert(commit.commit_id, sha);
    }
    update_refs(&git_dir, &snapshot.refs, snapshot.head.as_deref(), &sha_for)?;
    if dest.join(".git").is_dir() {
        checkout_head(dest, &snapshot)?;
    }
    Ok(ExportReport {
        commits: snapshot.commits.len(),
        refs: snapshot.refs.len(),
    })
}

fn checkout_head(dest: &Path, snapshot: &atlas_repo::GitExportSnapshot) -> Result<(), Error> {
    let Some(head) = snapshot
        .head
        .as_deref()
        .and_then(|name| snapshot.refs.get(name).copied())
        .or_else(|| snapshot.refs.values().next().copied())
    else {
        return Ok(());
    };
    let Some(commit) = snapshot
        .commits
        .iter()
        .find(|commit| commit.commit_id == head)
    else {
        return Ok(());
    };
    let wanted: BTreeSet<_> = commit.files.iter().map(|file| file.path.as_str()).collect();
    remove_stale_files(dest, dest, &wanted)?;
    for file in &commit.files {
        let mut path = dest.to_path_buf();
        for part in file.path.split('/') {
            path.push(part);
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, &file.bytes)?;
    }
    Ok(())
}

fn remove_stale_files(root: &Path, dir: &Path, wanted: &BTreeSet<&str>) -> Result<(), Error> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.file_name().is_some_and(|name| name == ".git") {
            continue;
        }
        if path.is_dir() {
            remove_stale_files(root, &path, wanted)?;
            if fs::read_dir(&path)?.next().is_none() {
                fs::remove_dir(&path)?;
            }
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .map_err(|err| Error::Message(err.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        if !wanted.contains(relative.as_str()) {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

fn write_export_commit(
    git_dir: &Path,
    kind: HashKind,
    commit: &GitExportCommit,
    tree: &str,
    parents: &[String],
) -> Result<String, Error> {
    if let (Some(imported_sha), Some(imported_tree), Some(bytes)) = (
        commit.imported_sha.as_deref(),
        commit.imported_tree.as_deref(),
        commit.imported_bytes.as_deref(),
    ) && imported_tree == tree
        && parse_commit_parents(bytes) == parents
    {
        write_loose_object(git_dir, kind, "commit", bytes)?;
        return Ok(imported_sha.to_string());
    }
    let author = commit
        .imported_bytes
        .as_deref()
        .and_then(|bytes| parse_commit_identity(bytes, "author"))
        .unwrap_or_else(|| {
            format!(
                "Atlas <{}@atlas.invalid> {} +0000",
                commit.author, commit.time
            )
        });
    let committer = commit
        .imported_bytes
        .as_deref()
        .and_then(|bytes| parse_commit_identity(bytes, "committer"))
        .unwrap_or_else(|| format!("Atlas <atlas@invalid> {} +0000", commit.time));
    let bytes = encode_commit(tree, parents, &author, &committer, &commit.message);
    write_loose_object(git_dir, kind, "commit", &bytes)
}

fn prepare_git_dir(dest: &Path, kind: HashKind) -> Result<std::path::PathBuf, Error> {
    fs::create_dir_all(dest)?;
    let git_dir = if dest.join(".git").is_dir() {
        dest.join(".git")
    } else if dest.join("HEAD").exists() {
        dest.to_path_buf()
    } else {
        let git_dir = dest.join(".git");
        fs::create_dir_all(git_dir.join("objects"))?;
        fs::create_dir_all(git_dir.join("refs").join("heads"))?;
        let config = match kind {
            HashKind::Sha1 => {
                "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n"
            }
            HashKind::Sha256 => {
                "[core]\n\trepositoryformatversion = 1\n\tfilemode = false\n\tbare = false\n[extensions]\n\tobjectformat = sha256\n"
            }
        };
        fs::write(git_dir.join("config"), config)?;
        fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n")?;
        git_dir
    };
    fs::create_dir_all(git_dir.join("objects"))?;
    Ok(git_dir)
}

fn update_refs(
    git_dir: &Path,
    refs: &BTreeMap<String, atlas_core::CommitId>,
    head: Option<&str>,
    sha_for: &BTreeMap<atlas_core::CommitId, String>,
) -> Result<(), Error> {
    for (name, commit_id) in refs {
        let sha = sha_for
            .get(commit_id)
            .ok_or_else(|| Error::Message(format!("missing exported commit {commit_id}")))?;
        let path = if name.starts_with("tags/") {
            git_dir.join("refs").join(name)
        } else {
            git_dir.join("refs").join("heads").join(name)
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if path.exists() {
            let previous = fs::read_to_string(&path)?.trim().to_string();
            if previous != *sha && !is_ancestor_sha(git_dir, &previous, sha)? {
                return Err(Error::Message(format!(
                    "export of {name} is not a fast-forward"
                )));
            }
        }
        fs::write(path, format!("{sha}\n"))?;
    }
    let head_name = head
        .filter(|name| refs.contains_key(*name))
        .or_else(|| refs.keys().next().map(String::as_str))
        .unwrap_or("main");
    let head_ref = if head_name.starts_with("tags/") {
        format!("ref: refs/{head_name}\n")
    } else {
        format!("ref: refs/heads/{head_name}\n")
    };
    fs::write(git_dir.join("HEAD"), head_ref)?;
    Ok(())
}

fn is_ancestor_sha(git_dir: &Path, ancestor: &str, descendant: &str) -> Result<bool, Error> {
    if ancestor == descendant {
        return Ok(true);
    }
    let repo = match git_dir.file_name().and_then(|name| name.to_str()) {
        Some(".git") => gix::open(git_dir.parent().unwrap_or(git_dir)),
        _ => gix::open(git_dir),
    }
    .map_err(|err| Error::Message(err.to_string()))?;
    let ancestor_id = gix::ObjectId::from_hex(ancestor.as_bytes())
        .map_err(|err| Error::Message(err.to_string()))?;
    let descendant_id = gix::ObjectId::from_hex(descendant.as_bytes())
        .map_err(|err| Error::Message(err.to_string()))?;
    let mut stack = vec![descendant_id];
    let mut seen = std::collections::BTreeSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        if id == ancestor_id {
            return Ok(true);
        }
        let commit = repo
            .find_commit(id)
            .map_err(|err| Error::Message(err.to_string()))?;
        stack.extend(commit.parent_ids().map(|parent| parent.detach()));
    }
    Ok(false)
}
