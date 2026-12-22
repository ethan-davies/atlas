use std::fs;
use std::path::Path;

use atlas_repo::Repository;
use tempfile::tempdir;

fn write(root: &Path, path: &str, contents: &str) {
    let mut full = root.to_path_buf();
    for part in path.split('/') {
        full.push(part);
    }
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, contents).unwrap();
}

fn read(root: &Path, path: &str) -> String {
    let mut full = root.to_path_buf();
    for part in path.split('/') {
        full.push(part);
    }
    fs::read_to_string(full).unwrap()
}

#[test]
fn commit_branch_log_diff_undo() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    write(root, "README.md", "hello\n");
    write(root, "src/lib.rs", "fn main() {}\n");
    let first = repo.commit("initial").unwrap();

    write(root, "README.md", "hello world\n");
    let status = repo.status().unwrap();
    assert!(
        status
            .changes
            .iter()
            .any(|change| change.path == "README.md")
    );
    let diff = repo.diff(None).unwrap();
    assert!(diff.contains("hello world"));

    repo.create_branch("feature").unwrap();
    let second = repo.commit("update readme").unwrap();
    let log = repo.log().unwrap();
    assert_eq!(log[0].id, second);
    assert_eq!(log[1].id, first);

    repo.checkout("feature").unwrap();
    assert_eq!(read(root, "README.md"), "hello\n");
    repo.checkout("main").unwrap();
    assert_eq!(read(root, "README.md"), "hello world\n");

    repo.undo().unwrap();
    assert_eq!(read(root, "README.md"), "hello\n");
}

#[test]
fn ignore_and_path_normalization() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    write(root, ".gitignore", "target/\n");
    write(root, "src/main.rs", "fn main() {}\n");
    write(root, "target/debug/app", "bin");
    repo.commit("track sources").unwrap();
    let status = repo.status().unwrap();
    assert!(status.changes.is_empty());
    let log = repo.log().unwrap();
    let diff = repo.diff(Some(&log[0].id.to_string())).unwrap();
    assert!(diff.contains("src/main.rs"));
    assert!(!diff.contains("target/debug/app"));
}

#[test]
fn undo_restores_previous_commit() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    write(root, "file.txt", "one\n");
    repo.commit("one").unwrap();
    write(root, "file.txt", "two\n");
    repo.commit("two").unwrap();
    repo.undo().unwrap();
    assert_eq!(read(root, "file.txt"), "one\n");
    let log = repo.log().unwrap();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].message, "one");
}
