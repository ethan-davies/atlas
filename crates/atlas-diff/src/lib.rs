use std::collections::BTreeMap;

use atlas_core::TreeEntry;
use imara_diff::{Algorithm, BasicLineDiffPrinter, Diff, InternedInput, UnifiedDiffConfig};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Deleted,
    Modified,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathChange {
    pub path: String,
    pub kind: ChangeKind,
}

pub fn tree_changes(before: &[TreeEntry], after: &[TreeEntry]) -> Vec<PathChange> {
    let before_map: BTreeMap<_, _> = before.iter().map(|e| (e.path.as_str(), e)).collect();
    let after_map: BTreeMap<_, _> = after.iter().map(|e| (e.path.as_str(), e)).collect();
    let mut changes = Vec::new();
    for (path, entry) in &before_map {
        match after_map.get(path) {
            None => changes.push(PathChange {
                path: (*path).to_string(),
                kind: ChangeKind::Deleted,
            }),
            Some(after_entry)
                if entry.blob_refs != after_entry.blob_refs || entry.mode != after_entry.mode =>
            {
                changes.push(PathChange {
                    path: (*path).to_string(),
                    kind: ChangeKind::Modified,
                });
            }
            Some(_) => {}
        }
    }
    for path in after_map.keys() {
        if !before_map.contains_key(path) {
            changes.push(PathChange {
                path: (*path).to_string(),
                kind: ChangeKind::Added,
            });
        }
    }
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    changes
}

pub fn is_binary(bytes: &[u8]) -> bool {
    bytes.contains(&0) || std::str::from_utf8(bytes).is_err()
}

pub fn unified_file_diff(path: &str, before: Option<&[u8]>, after: Option<&[u8]>) -> String {
    match (before, after) {
        (None, None) => String::new(),
        (Some(old), Some(new)) if old == new => String::new(),
        (Some(old), Some(new)) if is_binary(old) || is_binary(new) => {
            format!("Binary files a/{path} and b/{path} differ\n")
        }
        (None, Some(new)) if is_binary(new) => {
            format!("Binary files /dev/null and b/{path} differ\n")
        }
        (Some(old), None) if is_binary(old) => {
            format!("Binary files a/{path} and /dev/null differ\n")
        }
        (old, new) => {
            let old_text = old.map(bytes_to_text).unwrap_or_default();
            let new_text = new.map(bytes_to_text).unwrap_or_default();
            let input = InternedInput::new(old_text.as_str(), new_text.as_str());
            let mut diff = Diff::compute(Algorithm::Histogram, &input);
            diff.postprocess_lines(&input);
            let body = diff
                .unified_diff(
                    &BasicLineDiffPrinter(&input.interner),
                    UnifiedDiffConfig::default(),
                    &input,
                )
                .to_string();
            let mut out = String::new();
            out.push_str(&format!("--- a/{path}\n"));
            out.push_str(&format!("+++ b/{path}\n"));
            out.push_str(&body);
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out
        }
    }
}

fn bytes_to_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
