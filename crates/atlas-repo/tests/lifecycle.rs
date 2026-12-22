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

fn exists(root: &Path, path: &str) -> bool {
    let mut full = root.to_path_buf();
    for part in path.split('/') {
        full.push(part);
    }
    full.exists()
}

fn read(root: &Path, path: &str) -> String {
    let mut full = root.to_path_buf();
    for part in path.split('/') {
        full.push(part);
    }
    fs::read_to_string(full).unwrap()
}

#[test]
fn embargoed_fix_publish_keeps_commit_ids() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    let founder = repo.principal_id();
    repo.write_policy(
        br#"
[[rule]]
match = "README.md"
scope = "public"

[[rule]]
match = "fix.txt"
scope = "embargo-CVE"

[defaults]
unmatched = "restricted"
"#,
    )
    .unwrap();

    write(root, "README.md", "release\n");
    let release = repo.commit("cut release").unwrap();

    repo.create_scope("embargo-CVE").unwrap();
    write(root, "fix.txt", "patched\n");
    let embargo = repo
        .commit_with_scope("embargoed fix", Some("embargo-CVE"))
        .unwrap();

    let guest = repo.add_principal().unwrap();
    repo.grant_scope("public", &guest.to_string()).unwrap();
    repo.use_principal(&guest.to_string()).unwrap();
    assert!(exists(root, "README.md"));
    assert!(!exists(root, "fix.txt"));
    let guest_ids: Vec<_> = repo
        .log()
        .unwrap()
        .into_iter()
        .map(|entry| entry.id)
        .collect();
    assert!(guest_ids.contains(&release));
    assert!(!guest_ids.contains(&embargo));
    repo.verify(true).unwrap();

    repo.use_principal(&founder.to_string()).unwrap();
    repo.publish_scope("embargo-CVE", "full").unwrap();
    let published_ids: Vec<_> = repo
        .log()
        .unwrap()
        .into_iter()
        .map(|entry| entry.id)
        .collect();
    assert!(published_ids.contains(&embargo));

    repo.use_principal(&guest.to_string()).unwrap();
    assert!(exists(root, "fix.txt"));
    assert_eq!(read(root, "fix.txt"), "patched\n");
    let after: Vec<_> = repo
        .log()
        .unwrap()
        .into_iter()
        .map(|entry| entry.id)
        .collect();
    assert!(after.contains(&release));
    assert!(after.contains(&embargo));
    repo.verify(true).unwrap();
}

#[test]
fn shredded_scope_still_verifies() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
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
    write(root, "README.md", "hello\n");
    write(root, "secret/token.txt", "classified\n");
    repo.commit("initial").unwrap();
    repo.delete_scope("restricted", true).unwrap();
    repo.verify(true).unwrap();
    assert!(exists(root, "README.md"));
    assert!(!exists(root, "secret/token.txt"));
}

#[test]
fn rotate_keeps_old_layers_readable() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    write(root, "README.md", "one\n");
    repo.commit("first").unwrap();
    repo.rotate_scope("restricted").unwrap();
    write(root, "README.md", "two\n");
    repo.commit("second").unwrap();
    repo.verify(true).unwrap();
    assert_eq!(read(root, "README.md"), "two\n");
    let log = repo.log().unwrap();
    assert_eq!(log.len(), 2);
}

#[test]
fn rescope_and_from_here_cut_reveal_current_state() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    let founder = repo.principal_id();
    repo.write_policy(
        br#"
[[rule]]
match = "README.md"
scope = "public"

[[rule]]
match = "fix.txt"
scope = "embargo-CVE"

[defaults]
unmatched = "restricted"
"#,
    )
    .unwrap();
    write(root, "README.md", "release\n");
    repo.commit("cut release").unwrap();
    repo.create_scope("embargo-CVE").unwrap();
    write(root, "fix.txt", "v1\n");
    repo.commit_with_scope("first embargo", Some("embargo-CVE"))
        .unwrap();
    write(root, "fix.txt", "v2\n");
    let tip = repo
        .commit_with_scope("second embargo", Some("embargo-CVE"))
        .unwrap();

    let guest = repo.add_principal().unwrap();
    repo.grant_scope("public", &guest.to_string()).unwrap();
    repo.publish_scope("embargo-CVE", "from-here").unwrap();
    repo.use_principal(&guest.to_string()).unwrap();
    assert_eq!(read(root, "fix.txt"), "v2\n");
    let log = repo.log().unwrap();
    assert!(log.iter().any(|entry| entry.id == tip));
    repo.verify(true).unwrap();

    repo.use_principal(&founder.to_string()).unwrap();
    repo.create_scope("disclosed").unwrap();
    repo.rescope_scope("embargo-CVE", "disclosed").unwrap();
    repo.verify(true).unwrap();
}

#[test]
fn secrets_stay_out_of_the_tree() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    repo.secret_set("prod/db_url", "postgres://local", Some("restricted"))
        .unwrap();
    assert_eq!(repo.secret_get("prod/db_url").unwrap(), "postgres://local");
    write(root, "db.tpl", "url={{prod/db_url}}\n");
    let rendered = repo.secret_render("db.tpl", Some(".env")).unwrap();
    assert_eq!(rendered, "url=postgres://local\n");
    assert!(root.join(".env").exists());
    repo.commit("template").unwrap();
    assert!(
        !repo
            .status()
            .unwrap()
            .changes
            .iter()
            .any(|change| change.path == ".env")
    );
}
