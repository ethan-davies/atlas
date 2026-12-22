use atlas_core::{BlobId, FileId, TreeEntry};
use atlas_diff::{ChangeKind, merge_text, tree_changes, unified_file_diff};

fn entry(path: &str, blob: u8) -> TreeEntry {
    TreeEntry {
        path: path.into(),
        file_id: FileId::from_bytes([1; 16]),
        blob_refs: vec![BlobId::from_bytes([blob; 32])],
        mode: 0o100644,
    }
}

#[test]
fn detects_tree_changes() {
    let before = vec![entry("a.txt", 1), entry("b.txt", 2)];
    let after = vec![entry("b.txt", 3), entry("c.txt", 4)];
    let changes = tree_changes(&before, &after);
    assert_eq!(changes[0].path, "a.txt");
    assert_eq!(changes[0].kind, ChangeKind::Deleted);
    assert_eq!(changes[1].path, "b.txt");
    assert_eq!(changes[1].kind, ChangeKind::Modified);
    assert_eq!(changes[2].path, "c.txt");
    assert_eq!(changes[2].kind, ChangeKind::Added);
}

#[test]
fn unified_diff_marks_line_changes() {
    let diff = unified_file_diff("readme.txt", Some(b"one\n"), Some(b"two\n"));
    assert!(diff.contains("--- a/readme.txt"));
    assert!(diff.contains("+++ b/readme.txt"));
    assert!(diff.contains("-one"));
    assert!(diff.contains("+two"));
}

#[test]
fn detects_renames_by_file_id() {
    let before = vec![TreeEntry {
        path: "old.txt".into(),
        file_id: FileId::from_bytes([9; 16]),
        blob_refs: vec![BlobId::from_bytes([1; 32])],
        mode: 0o100644,
    }];
    let after = vec![TreeEntry {
        path: "new.txt".into(),
        file_id: FileId::from_bytes([9; 16]),
        blob_refs: vec![BlobId::from_bytes([1; 32])],
        mode: 0o100644,
    }];
    let changes = tree_changes(&before, &after);
    assert_eq!(changes.len(), 1);
    assert_eq!(
        changes[0].kind,
        ChangeKind::Renamed {
            from: "old.txt".into()
        }
    );
    assert_eq!(changes[0].path, "new.txt");
}

#[test]
fn merges_non_overlapping_edits() {
    let merged = merge_text("a\nb\nc\n", "a\nB\nc\n", "a\nb\nC\n").unwrap();
    assert_eq!(merged, "a\nB\nC\n");
}

#[test]
fn conflicting_edits_are_detected() {
    assert!(merge_text("a\nb\nc\n", "a\nX\nc\n", "a\nY\nc\n").is_none());
}
