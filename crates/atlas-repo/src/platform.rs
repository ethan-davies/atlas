use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use atlas_core::{TreeEntry, case_collision};

use crate::error::Error;

pub fn probe_dir(root: &Path) -> std::path::PathBuf {
    let atlas = root.join(".atlas");
    if atlas.is_dir() {
        atlas
    } else {
        root.to_path_buf()
    }
}

pub fn case_insensitive(dir: &Path) -> bool {
    let probe = probe_dir(dir);
    let lower = probe.join("atlas-case-probe");
    let upper = probe.join("ATLAS-CASE-PROBE");
    if fs::write(&lower, b"x").is_err() {
        return cfg!(windows) || cfg!(target_os = "macos");
    }
    let insensitive = upper.exists();
    let _ = fs::remove_file(&lower);
    insensitive
}

pub fn reject_case_collisions(
    root: &Path,
    paths: impl IntoIterator<Item = String>,
) -> Result<(), Error> {
    if !case_insensitive(root) {
        return Ok(());
    }
    let mut seen = BTreeSet::new();
    let mut originals = std::collections::BTreeMap::new();
    for path in paths {
        let folded = path.to_lowercase();
        if !seen.insert(folded.clone()) {
            let previous = originals.get(&folded).cloned().unwrap_or_default();
            return Err(Error::Message(format!(
                "case collision between {previous} and {path}"
            )));
        }
        originals.insert(folded, path);
    }
    Ok(())
}

pub fn reject_tree_case_collisions(root: &Path, entries: &[TreeEntry]) -> Result<(), Error> {
    if !case_insensitive(root) {
        return Ok(());
    }
    if let Some((left, right)) = case_collision(entries) {
        return Err(Error::Message(format!(
            "case collision between {left} and {right}"
        )));
    }
    Ok(())
}

pub fn preserved_mode(previous: Option<u32>, detected: u32) -> u32 {
    #[cfg(unix)]
    {
        let _ = previous;
        detected
    }
    #[cfg(not(unix))]
    {
        previous.unwrap_or(detected)
    }
}
