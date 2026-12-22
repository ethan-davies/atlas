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

fn policy() -> &'static [u8] {
    br#"
[[rule]]
match = "README.md"
scope = "public"

[[rule]]
match = "secret/**"
scope = "restricted"

[defaults]
unmatched = "restricted"
"#
}

#[test]
fn explicit_rename_keeps_file_id_and_log_path() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    write(root, "old.txt", "hello\n");
    let first = repo.commit("add file").unwrap();
    repo.mv("old.txt", "new.txt").unwrap();
    let second = repo.commit("rename file").unwrap();
    assert!(!root.join("old.txt").exists());
    assert_eq!(read(root, "new.txt"), "hello\n");
    let log = repo.log_path(Some("new.txt")).unwrap();
    assert!(log.iter().any(|entry| entry.id == first));
    assert!(log.iter().any(|entry| entry.id == second));
    repo.verify(true).unwrap();
}

#[test]
fn merge_combines_independent_changes() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    write(root, "a.txt", "a\n");
    repo.commit("base").unwrap();
    repo.create_branch("feature").unwrap();
    write(root, "a.txt", "a\nmain\n");
    repo.commit("main change").unwrap();
    repo.checkout("feature").unwrap();
    write(root, "b.txt", "b\n");
    repo.commit("feature change").unwrap();
    repo.checkout("main").unwrap();
    repo.merge("feature").unwrap();
    assert_eq!(read(root, "a.txt"), "a\nmain\n");
    assert_eq!(read(root, "b.txt"), "b\n");
    repo.verify(true).unwrap();
}

#[test]
fn merge_records_conflicts_as_data() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    write(root, "file.txt", "base\n");
    repo.commit("base").unwrap();
    repo.create_branch("feature").unwrap();
    write(root, "file.txt", "main\n");
    repo.commit("main edit").unwrap();
    repo.checkout("feature").unwrap();
    write(root, "file.txt", "feature\n");
    repo.commit("feature edit").unwrap();
    repo.checkout("main").unwrap();
    repo.merge("feature").unwrap();
    let status = repo.status().unwrap();
    assert!(status.conflicts.iter().any(|path| path == "file.txt"));
    let text = read(root, "file.txt");
    assert!(text.contains("<<<<<<<"));
    write(root, "file.txt", "resolved\n");
    repo.commit("resolve").unwrap();
    assert!(repo.status().unwrap().conflicts.is_empty());
    repo.verify(true).unwrap();
}

#[test]
fn rebase_keeps_change_ids() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    write(root, "file.txt", "one\n");
    repo.commit("one").unwrap();
    repo.create_branch("feature").unwrap();
    write(root, "main.txt", "main\n");
    repo.commit("main").unwrap();
    repo.checkout("feature").unwrap();
    write(root, "file.txt", "two\n");
    let feature = repo.commit("two").unwrap();
    let change = repo
        .log()
        .unwrap()
        .into_iter()
        .find(|entry| entry.id == feature)
        .unwrap()
        .change_id;
    repo.rebase("main").unwrap();
    let log = repo.log().unwrap();
    assert!(log.iter().any(|entry| entry.change_id == change));
    assert_eq!(read(root, "file.txt"), "two\n");
    assert_eq!(read(root, "main.txt"), "main\n");
    repo.verify(true).unwrap();
}

#[test]
fn blame_and_bisect_run_on_history() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    write(root, "file.txt", "one\n");
    let first = repo.commit("one").unwrap();
    write(root, "file.txt", "one\ntwo\n");
    let second = repo.commit("two").unwrap();
    let blame = repo.blame("file.txt").unwrap();
    assert_eq!(blame.len(), 2);
    assert_eq!(blame[0].commit, first);
    assert_eq!(blame[1].commit, second);

    repo.bisect_start().unwrap();
    repo.bisect_bad(Some(&second.to_string())).unwrap();
    let status = repo.bisect_good(Some(&first.to_string())).unwrap();
    assert!(status.warning.is_none());
    repo.bisect_reset().unwrap();
}

#[test]
fn cross_scope_merge_hides_restricted_conflict_side() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    repo.write_policy(policy()).unwrap();
    let founder = repo.principal_id();
    write(root, "README.md", "base\n");
    repo.commit("base").unwrap();
    repo.create_branch("feature").unwrap();
    write(root, "README.md", "public-edit\n");
    repo.commit("public edit").unwrap();
    repo.checkout("feature").unwrap();
    write(root, "README.md", "restricted-edit\n");
    repo.commit_with_scope("restricted edit", Some("restricted"))
        .unwrap();
    repo.checkout("main").unwrap();
    repo.merge("feature").unwrap();
    let founder_text = read(root, "README.md");
    assert!(founder_text.contains("public-edit"));
    assert!(founder_text.contains("restricted-edit"));
    let guest = repo.add_principal().unwrap();
    repo.grant_scope("public", &guest.to_string()).unwrap();
    repo.use_principal(&guest.to_string()).unwrap();
    let text = read(root, "README.md");
    assert!(!text.contains("restricted-edit"));
    assert!(text.contains("<<<<<<<") || text.contains("[hidden]"));
    repo.use_principal(&founder.to_string()).unwrap();
    repo.verify(true).unwrap();
}

#[test]
fn taint_rule_blocks_widening_restricted_content() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    repo.write_policy(policy()).unwrap();
    write(root, "secret/token.txt", "classified\n");
    repo.commit("secret").unwrap();
    write(root, "secret/token.txt", "classified-v2\n");
    let err = repo
        .commit_with_scope("widen", Some("public"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("wider scope") || err.contains("public"));
}

#[test]
fn amend_preserves_change_id() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    write(root, "file.txt", "one\n");
    let first = repo.commit("one").unwrap();
    let change = repo.log().unwrap()[0].change_id;
    write(root, "file.txt", "two\n");
    let amended = repo.amend(Some("two")).unwrap();
    assert_ne!(first, amended);
    assert_eq!(repo.log().unwrap()[0].change_id, change);
    assert_eq!(read(root, "file.txt"), "two\n");
}
