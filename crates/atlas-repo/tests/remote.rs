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
fn team_collaborates_through_a_shared_folder() {
    let founder_dir = tempdir().unwrap();
    let remote_dir = tempdir().unwrap();
    let guest_dir = tempdir().unwrap();
    let founder_root = founder_dir.path();
    let guest_root = guest_dir.path();

    let mut founder = Repository::init(founder_root).unwrap();
    founder.write_policy(policy()).unwrap();
    write(founder_root, "README.md", "hello\n");
    write(founder_root, "secret/token.txt", "classified\n");
    let commit = founder.commit("share").unwrap();
    founder
        .remote_add("origin", remote_dir.path().to_str().unwrap())
        .unwrap();
    founder.push(Some("origin")).unwrap();

    let (mut guest, guest_id) =
        Repository::clone_repo(remote_dir.path().to_str().unwrap(), guest_root, None).unwrap();
    assert!(exists(guest_root, "README.md"));
    assert!(!exists(guest_root, "secret/token.txt"));

    let exported = guest.export_principal().unwrap();
    founder.add_principal_key(&exported).unwrap();
    founder
        .grant_scope("public", &guest_id.to_string())
        .unwrap();
    founder.push(Some("origin")).unwrap();

    guest.fetch(Some("origin")).unwrap();
    assert_eq!(guest.log().unwrap()[0].id, commit);
    guest.verify(true).unwrap();
    founder.verify(true).unwrap();
}

#[test]
fn group_grant_and_removal_round_trip() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    repo.write_policy(policy()).unwrap();
    write(root, "README.md", "hello\n");
    write(root, "secret/token.txt", "classified\n");
    repo.commit("group").unwrap();

    let guest = repo.add_principal().unwrap();
    repo.create_group("readers", &[guest.to_string()]).unwrap();
    repo.grant_scope_group("restricted", "readers").unwrap();
    let founder = repo.principal_id();
    repo.use_principal(&guest.to_string()).unwrap();
    assert!(exists(root, "secret/token.txt"));
    repo.use_principal(&founder.to_string()).unwrap();
    repo.remove_group_member("readers", &guest.to_string())
        .unwrap();
    write(root, "secret/token.txt", "classified-v2\n");
    repo.commit("rotate secret").unwrap();
    repo.use_principal(&guest.to_string()).unwrap();
    assert_eq!(
        fs::read_to_string(root.join("secret/token.txt")).unwrap(),
        "classified\n"
    );
}

#[test]
fn file_url_uses_object_store_backend() {
    let founder_dir = tempdir().unwrap();
    let remote_dir = tempdir().unwrap();
    let guest_dir = tempdir().unwrap();
    let mut founder = Repository::init(founder_dir.path()).unwrap();
    founder.write_policy(policy()).unwrap();
    write(founder_dir.path(), "README.md", "hello\n");
    founder.commit("file remote").unwrap();
    let url = format!("file://{}", remote_dir.path().display());
    founder.remote_add("origin", &url).unwrap();
    founder.push(Some("origin")).unwrap();

    let (mut guest, _) = Repository::clone_repo(&url, guest_dir.path(), None).unwrap();
    assert_eq!(guest.log().unwrap().len(), 1);
}

#[test]
fn malicious_store_is_detected() {
    let founder_dir = tempdir().unwrap();
    let remote_dir = tempdir().unwrap();
    let mut founder = Repository::init(founder_dir.path()).unwrap();
    founder.write_policy(policy()).unwrap();
    write(founder_dir.path(), "README.md", "hello\n");
    founder.commit("one").unwrap();
    write(founder_dir.path(), "README.md", "hello again\n");
    founder.commit("two").unwrap();
    founder
        .remote_add("origin", remote_dir.path().to_str().unwrap())
        .unwrap();
    founder.push(Some("origin")).unwrap();
    founder.fetch(Some("origin")).unwrap();

    let access = remote_dir.path().join("access.log");
    let original = fs::read(&access).unwrap();
    fs::write(&access, &original[..original.len() / 2]).unwrap();
    assert!(founder.fetch(Some("origin")).is_err());
    fs::write(&access, &original).unwrap();

    let reflog = remote_dir.path().join("reflogs").join("main");
    let log = fs::read(&reflog).unwrap();
    fs::write(&reflog, &log[..log.len() / 2]).unwrap();
    assert!(founder.fetch(Some("origin")).is_err());
    fs::write(&reflog, &log).unwrap();

    let mut forged = log.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    fs::write(&reflog, forged).unwrap();
    assert!(founder.fetch(Some("origin")).is_err());
    fs::write(&reflog, &log).unwrap();

    let commits = remote_dir.path().join("store").join("commits");
    let mut replaced = false;
    for prefix in fs::read_dir(&commits).unwrap() {
        let prefix = prefix.unwrap().path();
        if let Some(entry) = fs::read_dir(prefix).unwrap().next() {
            let path = entry.unwrap().path();
            let mut bytes = fs::read(&path).unwrap();
            if let Some(byte) = bytes.last_mut() {
                *byte ^= 1;
            }
            fs::write(&path, bytes).unwrap();
            replaced = true;
            break;
        }
    }
    assert!(replaced);
    assert!(founder.fetch(Some("origin")).is_err() || founder.verify(true).is_err());
}
