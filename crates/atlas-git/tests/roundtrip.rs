use std::fs;
use std::path::Path;
use std::process::Command;

use atlas_git::{ExportView, ImportMapping, ImportOptions};
use atlas_repo::Repository;
use tempfile::tempdir;

fn git(dir: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Ada")
        .env("GIT_AUTHOR_EMAIL", "ada@example.com")
        .env("GIT_COMMITTER_NAME", "Ada")
        .env("GIT_COMMITTER_EMAIL", "ada@example.com")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
}

fn git_stdout(dir: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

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

fn init_git(root: &Path) {
    git(root, &["init", "-b", "main"]);
    git(root, &["config", "user.name", "Ada"]);
    git(root, &["config", "user.email", "ada@example.com"]);
    git(root, &["config", "commit.gpgsign", "false"]);
}

fn import_repo(atlas_root: &Path, git_root: &Path) -> Repository {
    let mut repo = Repository::init(atlas_root).unwrap();
    atlas_git::import(
        &mut repo,
        git_root.to_str().unwrap(),
        &ImportOptions {
            mapping: ImportMapping::Scope("public".into()),
        },
    )
    .unwrap();
    repo
}

fn flatten_head(git_root: &Path) -> Vec<(String, Vec<u8>)> {
    let repo = gix::open(git_root).unwrap();
    let tree = repo.head_commit().unwrap().tree().unwrap();
    let mut files = Vec::new();
    for entry in tree.traverse().breadthfirst.files().unwrap() {
        if entry.mode.is_tree() {
            continue;
        }
        let blob = repo.find_blob(entry.oid).unwrap();
        files.push((entry.filepath.to_string(), blob.data.clone()));
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

#[test]
fn import_round_trip_and_fast_forward() {
    let git_dir = tempdir().unwrap();
    let atlas_dir = tempdir().unwrap();
    let export_dir = tempdir().unwrap();
    init_git(git_dir.path());
    write(git_dir.path(), "README.md", "hello\n");
    git(git_dir.path(), &["add", "README.md"]);
    git(git_dir.path(), &["commit", "-m", "initial"]);
    write(git_dir.path(), "src/lib.rs", "pub fn n() -> i32 { 1 }\n");
    git(git_dir.path(), &["add", "src/lib.rs"]);
    git(git_dir.path(), &["commit", "-m", "add lib"]);
    git(git_dir.path(), &["branch", "feature"]);
    git(git_dir.path(), &["checkout", "feature"]);
    write(git_dir.path(), "src/lib.rs", "pub fn n() -> i32 { 2 }\n");
    git(git_dir.path(), &["add", "src/lib.rs"]);
    git(git_dir.path(), &["commit", "-m", "feature"]);
    git(git_dir.path(), &["checkout", "main"]);
    git(
        git_dir.path(),
        &["merge", "--no-ff", "feature", "-m", "merge feature"],
    );
    let original_head = git_stdout(git_dir.path(), &["rev-parse", "HEAD"]);
    let original_files = flatten_head(git_dir.path());

    let mut repo = import_repo(atlas_dir.path(), git_dir.path());
    let mapped = repo
        .git_commit_for_sha(&original_head)
        .unwrap()
        .expect("mapped head");
    assert_eq!(
        repo.git_sha_for_commit(mapped).unwrap().as_deref(),
        Some(original_head.as_str())
    );

    atlas_git::export(&repo, export_dir.path(), &ExportView::Public).unwrap();
    let exported_head = git_stdout(export_dir.path(), &["rev-parse", "HEAD"]);
    assert_eq!(exported_head, original_head);
    assert_eq!(flatten_head(export_dir.path()), original_files);
    assert_eq!(
        fs::read_to_string(export_dir.path().join("README.md")).unwrap(),
        "hello\n"
    );
    git(export_dir.path(), &["fsck", "--strict"]);

    write(atlas_dir.path(), "README.md", "hello again\n");
    repo.commit_with_scope("atlas follow-up", Some("public"))
        .unwrap();
    atlas_git::export(&repo, export_dir.path(), &ExportView::Public).unwrap();
    let next_head = git_stdout(export_dir.path(), &["rev-parse", "HEAD"]);
    assert_ne!(next_head, original_head);
    git(
        export_dir.path(),
        &["merge-base", "--is-ancestor", &original_head, &next_head],
    );
    assert_eq!(
        fs::read_to_string(export_dir.path().join("README.md")).unwrap(),
        "hello again\n"
    );
    atlas_git::export(&repo, export_dir.path(), &ExportView::Public).unwrap();
    assert_eq!(
        git_stdout(export_dir.path(), &["rev-parse", "HEAD"]),
        next_head
    );
}

#[test]
fn large_history_round_trip() {
    let git_dir = tempdir().unwrap();
    let atlas_dir = tempdir().unwrap();
    let export_dir = tempdir().unwrap();
    init_git(git_dir.path());
    for index in 0..120 {
        let path = format!("files/f{}.txt", index % 30);
        write(
            git_dir.path(),
            &path,
            &format!("commit {index}\nline {}\n", index * 3),
        );
        git(git_dir.path(), &["add", &path]);
        git(
            git_dir.path(),
            &["commit", "-m", &format!("change {index}")],
        );
    }
    let original_head = git_stdout(git_dir.path(), &["rev-parse", "HEAD"]);
    let original_files = flatten_head(git_dir.path());
    let original_count = git_stdout(git_dir.path(), &["rev-list", "--count", "HEAD"]);

    let repo = import_repo(atlas_dir.path(), git_dir.path());
    atlas_git::export(&repo, export_dir.path(), &ExportView::Public).unwrap();
    assert_eq!(
        git_stdout(export_dir.path(), &["rev-parse", "HEAD"]),
        original_head
    );
    assert_eq!(
        git_stdout(export_dir.path(), &["rev-list", "--count", "HEAD"]),
        original_count
    );
    assert_eq!(flatten_head(export_dir.path()), original_files);
    git(export_dir.path(), &["fsck", "--strict"]);
}

#[test]
fn public_export_hides_restricted_files() {
    let atlas_dir = tempdir().unwrap();
    let export_dir = tempdir().unwrap();
    let mut repo = Repository::init(atlas_dir.path()).unwrap();
    repo.write_policy(
        br#"
[[rule]]
match = "README.md"
scope = "public"

[[rule]]
match = "secret/**"
scope = "restricted"

[defaults]
unmatched = "restricted"
"#,
    )
    .unwrap();
    write(atlas_dir.path(), "README.md", "hello\n");
    write(atlas_dir.path(), "secret/token.txt", "classified\n");
    repo.commit("mixed").unwrap();
    atlas_git::export(&repo, export_dir.path(), &ExportView::Public).unwrap();
    let files = flatten_head(export_dir.path());
    assert!(files.iter().any(|(path, _)| path == "README.md"));
    assert!(!files.iter().any(|(path, _)| path.starts_with("secret/")));
}
