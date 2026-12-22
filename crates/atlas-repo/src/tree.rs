use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use atlas_core::{Op, TreeEntry, validate_path};
use atlas_store::ObjectStore;

use crate::error::Error;

pub fn tree_map(entries: &[TreeEntry]) -> BTreeMap<String, TreeEntry> {
    entries
        .iter()
        .cloned()
        .map(|entry| (entry.path.clone(), entry))
        .collect()
}

pub fn tree_vec(map: &BTreeMap<String, TreeEntry>) -> Vec<TreeEntry> {
    map.values().cloned().collect()
}

pub fn ops_between(before: &[TreeEntry], after: &[TreeEntry]) -> Vec<Op> {
    let before = tree_map(before);
    let after = tree_map(after);
    let mut ops = Vec::new();
    for (path, entry) in &before {
        match after.get(path) {
            None => ops.push(Op::Delete { path: path.clone() }),
            Some(next)
                if entry.blob_refs != next.blob_refs
                    || entry.mode != next.mode
                    || entry.file_id != next.file_id =>
            {
                ops.push(Op::Put {
                    path: path.clone(),
                    file_id: next.file_id,
                    blob_refs: next.blob_refs.clone(),
                    mode: next.mode,
                });
            }
            Some(_) => {}
        }
    }
    for (path, entry) in &after {
        if !before.contains_key(path) {
            ops.push(Op::Put {
                path: path.clone(),
                file_id: entry.file_id,
                blob_refs: entry.blob_refs.clone(),
                mode: entry.mode,
            });
        }
    }
    ops.sort_by(|a, b| op_path(a).cmp(op_path(b)));
    ops
}

pub fn apply_ops(base: &[TreeEntry], ops: &[Op]) -> Result<Vec<TreeEntry>, Error> {
    let mut tree = tree_map(base);
    for op in ops {
        match op {
            Op::Put {
                path,
                file_id,
                blob_refs,
                mode,
            } => {
                validate_path(path)?;
                tree.insert(
                    path.clone(),
                    TreeEntry {
                        path: path.clone(),
                        file_id: *file_id,
                        blob_refs: blob_refs.clone(),
                        mode: *mode,
                    },
                );
            }
            Op::Delete { path } => {
                tree.remove(path);
            }
            Op::Rename { from, to, file_id } => {
                validate_path(to)?;
                let mut entry = tree
                    .remove(from)
                    .ok_or_else(|| Error::Message(format!("rename source missing: {from}")))?;
                entry.path = to.clone();
                entry.file_id = *file_id;
                tree.insert(to.clone(), entry);
            }
            Op::SetMode { path, mode } => {
                let entry = tree
                    .get_mut(path)
                    .ok_or_else(|| Error::Message(format!("mode path missing: {path}")))?;
                entry.mode = *mode;
            }
        }
    }
    Ok(tree_vec(&tree))
}

pub fn materialize(
    root: &Path,
    store: &ObjectStore,
    current: &[TreeEntry],
    target: &[TreeEntry],
) -> Result<(), Error> {
    let current_map = tree_map(current);
    let target_map = tree_map(target);

    for path in current_map.keys() {
        if !target_map.contains_key(path) {
            let fs_path = repo_fs_path(root, path)?;
            if fs_path.exists() {
                fs::remove_file(&fs_path)?;
                remove_empty_parents(root, &fs_path)?;
            }
        }
    }

    for entry in target {
        let fs_path = repo_fs_path(root, &entry.path)?;
        if let Some(parent) = fs_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if entry.blob_refs.len() != 1 {
            return Err(Error::Message(format!(
                "expected one blob for {}",
                entry.path
            )));
        }
        let bytes = store.get_blob(entry.blob_refs[0])?;
        if fs_path.is_dir() {
            fs::remove_dir_all(&fs_path)?;
        }
        fs::write(&fs_path, bytes)?;
        set_mode(&fs_path, entry.mode)?;
    }
    Ok(())
}

fn repo_fs_path(root: &Path, path: &str) -> Result<PathBuf, Error> {
    validate_path(path)?;
    let mut out = root.to_path_buf();
    for part in path.split('/') {
        out.push(part);
    }
    Ok(out)
}

fn remove_empty_parents(root: &Path, path: &Path) -> Result<(), Error> {
    let mut current = path.parent();
    while let Some(dir) = current {
        if dir == root {
            break;
        }
        if fs::read_dir(dir)?.next().is_none() {
            fs::remove_dir(dir)?;
            current = dir.parent();
        } else {
            break;
        }
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perm = if mode & 0o111 != 0 { 0o755 } else { 0o644 };
        fs::set_permissions(path, fs::Permissions::from_mode(perm))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

fn op_path(op: &Op) -> &str {
    match op {
        Op::Put { path, .. } | Op::Delete { path } | Op::SetMode { path, .. } => path,
        Op::Rename { to, .. } => to,
    }
}
