mod merge;

use std::collections::BTreeMap;

use atlas_core::{FileId, TreeEntry};
use imara_diff::{Algorithm, BasicLineDiffPrinter, Diff, InternedInput, UnifiedDiffConfig};

pub use merge::{MergeOutcome, merge_bytes, merge_text};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Deleted,
    Modified,
    Renamed { from: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathChange {
    pub path: String,
    pub kind: ChangeKind,
}

pub fn tree_changes(before: &[TreeEntry], after: &[TreeEntry]) -> Vec<PathChange> {
    let before_by_path: BTreeMap<_, _> = before.iter().map(|e| (e.path.as_str(), e)).collect();
    let after_by_path: BTreeMap<_, _> = after.iter().map(|e| (e.path.as_str(), e)).collect();
    let before_by_id: BTreeMap<FileId, _> = before.iter().map(|e| (e.file_id, e)).collect();
    let after_by_id: BTreeMap<FileId, _> = after.iter().map(|e| (e.file_id, e)).collect();
    let mut changes = Vec::new();

    for (id, entry) in &before_by_id {
        match after_by_id.get(id) {
            None => changes.push(PathChange {
                path: entry.path.clone(),
                kind: ChangeKind::Deleted,
            }),
            Some(next) => {
                if entry.path != next.path {
                    changes.push(PathChange {
                        path: next.path.clone(),
                        kind: ChangeKind::Renamed {
                            from: entry.path.clone(),
                        },
                    });
                }
                if entry.blob_refs != next.blob_refs || entry.mode != next.mode {
                    changes.push(PathChange {
                        path: next.path.clone(),
                        kind: ChangeKind::Modified,
                    });
                }
            }
        }
    }
    for (id, entry) in &after_by_id {
        if !before_by_id.contains_key(id) {
            changes.push(PathChange {
                path: entry.path.clone(),
                kind: ChangeKind::Added,
            });
        }
    }

    if before_by_id.len() != before_by_path.len() || after_by_id.len() != after_by_path.len() {
        changes.clear();
        for (path, entry) in &before_by_path {
            match after_by_path.get(path) {
                None => changes.push(PathChange {
                    path: (*path).to_string(),
                    kind: ChangeKind::Deleted,
                }),
                Some(after_entry)
                    if entry.blob_refs != after_entry.blob_refs
                        || entry.mode != after_entry.mode =>
                {
                    changes.push(PathChange {
                        path: (*path).to_string(),
                        kind: ChangeKind::Modified,
                    });
                }
                Some(_) => {}
            }
        }
        for path in after_by_path.keys() {
            if !before_by_path.contains_key(path) {
                changes.push(PathChange {
                    path: (*path).to_string(),
                    kind: ChangeKind::Added,
                });
            }
        }
    }

    changes.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(kind_order(&a.kind).cmp(&kind_order(&b.kind)))
    });
    changes
}

fn kind_order(kind: &ChangeKind) -> u8 {
    match kind {
        ChangeKind::Deleted => 0,
        ChangeKind::Renamed { .. } => 1,
        ChangeKind::Modified => 2,
        ChangeKind::Added => 3,
    }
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
