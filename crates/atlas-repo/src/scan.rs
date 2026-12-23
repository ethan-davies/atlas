use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use atlas_core::{FileId, TreeEntry, normalize_path};
use ignore::WalkBuilder;

use crate::error::Error;
use crate::rand::random_file_id;
use crate::rename::{PendingRename, destination_id};

pub struct ScannedFile {
    pub path: String,
    pub file_id: FileId,
    pub mode: u32,
    pub bytes: Vec<u8>,
}

pub fn scan_working_copy(
    root: &Path,
    previous: &[TreeEntry],
    renames: &[PendingRename],
) -> Result<Vec<ScannedFile>, Error> {
    let previous_ids: BTreeMap<_, _> = previous
        .iter()
        .map(|entry| (entry.path.clone(), entry.file_id))
        .collect();
    let previous_modes: BTreeMap<_, _> = previous
        .iter()
        .map(|entry| (entry.path.clone(), entry.mode))
        .collect();
    let mut files = Vec::new();
    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .require_git(false)
        .git_global(false)
        .git_exclude(false)
        .add_custom_ignore_filename(".atlasignore")
        .filter_entry(|entry| {
            let name = entry.file_name();
            name != ".atlas" && name != ".git"
        })
        .build();

    for result in walker {
        let entry = result.map_err(|err| Error::Message(err.to_string()))?;
        let path = entry.path();
        if path == root {
            continue;
        }
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() {
            return Err(Error::UnsupportedFile(path.display().to_string()));
        }
        if metadata.is_dir() {
            continue;
        }
        if !metadata.is_file() {
            return Err(Error::UnsupportedFile(path.display().to_string()));
        }
        let relative = path
            .strip_prefix(root)
            .map_err(|_| Error::Message("path escaped repository root".into()))?;
        let relative = relative
            .to_str()
            .ok_or_else(|| Error::Message("path is not valid UTF-8".into()))?;
        let repo_path = normalize_path(relative)?;
        let bytes = fs::read(path)?;
        let file_id = previous_ids
            .get(&repo_path)
            .copied()
            .or_else(|| destination_id(renames, &repo_path))
            .unwrap_or(random_file_id()?);
        let detected = file_mode(&metadata);
        let mode =
            crate::platform::preserved_mode(previous_modes.get(&repo_path).copied(), detected);
        files.push(ScannedFile {
            path: repo_path,
            file_id,
            mode,
            bytes,
        });
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));
    crate::platform::reject_case_collisions(root, files.iter().map(|file| file.path.clone()))?;
    Ok(files)
}

fn file_mode(metadata: &fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 != 0 {
            0o100755
        } else {
            0o100644
        }
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        0o100644
    }
}
