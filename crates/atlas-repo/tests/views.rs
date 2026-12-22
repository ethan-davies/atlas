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

#[test]
fn two_principals_see_different_views_of_the_same_commits() {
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
match = "secret/**"
scope = "restricted"

[defaults]
unmatched = "restricted"
"#,
    )
    .unwrap();

    write(root, "README.md", "hello\n");
    write(root, "secret/token.txt", "classified\n");
    let public_commit = repo.commit("public readme").unwrap();
    write(root, "secret/token.txt", "classified-v2\n");
    let secret_commit = repo.commit("rotate secret").unwrap();

    let founder_log = repo.log().unwrap();
    assert!(founder_log.iter().any(|entry| entry.id == public_commit));
    assert!(founder_log.iter().any(|entry| entry.id == secret_commit));
    assert!(exists(root, "secret/token.txt"));

    let guest = repo.add_principal().unwrap();
    repo.grant_scope("public", &guest.to_string()).unwrap();
    repo.use_principal(&guest.to_string()).unwrap();

    assert!(exists(root, "README.md"));
    assert!(!exists(root, "secret/token.txt"));
    let guest_log = repo.log().unwrap();
    assert!(guest_log.iter().any(|entry| entry.id == public_commit));
    assert!(!guest_log.iter().any(|entry| entry.id == secret_commit));

    repo.verify(true).unwrap();
    repo.use_principal(&founder.to_string()).unwrap();
    repo.verify(true).unwrap();
    assert_eq!(
        repo.log().unwrap().iter().map(|e| e.id).collect::<Vec<_>>(),
        founder_log.iter().map(|e| e.id).collect::<Vec<_>>()
    );
}

#[test]
fn forged_commitment_is_detected() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    write(root, "README.md", "hello\n");
    repo.commit("initial").unwrap();
    repo.verify(false).unwrap();

    let layers = root.join(".atlas/store/layers");
    let mut forged = false;
    for prefix in fs::read_dir(&layers).unwrap() {
        let prefix = prefix.unwrap().path();
        if !prefix.is_dir() {
            continue;
        }
        for object in fs::read_dir(&prefix).unwrap() {
            let path = object.unwrap().path();
            let mut bytes = fs::read(&path).unwrap();
            if let Some(last) = bytes.last_mut() {
                *last ^= 0xff;
                fs::write(&path, bytes).unwrap();
                forged = true;
                break;
            }
        }
        if forged {
            break;
        }
    }
    assert!(forged);
    assert!(repo.verify(false).is_err());
}
