use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::time::Duration;

use atlas_repo::Repository;
use atlas_server::config::ServerConfig;
use atlas_server::identity::ServerIdentity;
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

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn policy() -> &'static [u8] {
    br#"
[[rule]]
match = "README.md"
scope = "public"

[[rule]]
match = "secret/**"
scope = "restricted"

[[rule]]
match = "fix/**"
scope = "embargo-CVE"

[defaults]
unmatched = "restricted"
"#
}

#[test]
fn scheduled_publish_hidden_refs_and_rejected_push() {
    let data = tempdir().unwrap();
    let founder_dir = tempdir().unwrap();
    let reader_dir = tempdir().unwrap();
    let stranger_dir = tempdir().unwrap();
    let grpc = free_port();
    let http = free_port();
    let config = ServerConfig {
        data_dir: data.path().to_path_buf(),
        listen: format!("127.0.0.1:{grpc}"),
        http_listen: format!("127.0.0.1:{http}"),
        ..ServerConfig::default()
    };
    let identity = ServerIdentity::load_or_create(&data.path().join("server.key")).unwrap();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(atlas_server::serve(config)).unwrap();
    });
    std::thread::sleep(Duration::from_millis(400));
    let server_id = identity.record.id.to_string();
    let server_key = format!(
        "{} {} {}",
        identity.record.id,
        hex::encode(&identity.record.verifying_key),
        hex::encode(&identity.record.wrapping_key)
    );

    let founder_root = founder_dir.path();
    let mut founder = Repository::init(founder_root).unwrap();
    founder.write_policy(policy()).unwrap();
    founder.create_scope("embargo-CVE").unwrap();
    write(founder_root, "README.md", "hello\n");
    write(founder_root, "secret/token.txt", "classified\n");
    founder.commit("share").unwrap();
    write(founder_root, "fix/patch.txt", "embargoed\n");
    let embargo_commit = founder
        .commit_with_scope("fix", Some("embargo-CVE"))
        .unwrap();
    founder.create_branch("secret-work").unwrap();
    founder
        .set_branch_meta("secret-work", Some("restricted"), false, false)
        .unwrap();
    founder.add_principal_key(&server_key).unwrap();
    founder.grant_scope("embargo-CVE", &server_id).unwrap();
    founder.grant_scope("meta", &server_id).unwrap();
    let publish_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 2;
    founder
        .schedule_publish("embargo-CVE", publish_at, &server_id)
        .unwrap();

    let url = format!("atlas://127.0.0.1:{grpc}/demo");
    founder.remote_add("origin", &url).unwrap();
    founder.push(Some("origin")).unwrap();

    let mut reader = Repository::init(reader_dir.path()).unwrap();
    let reader_export = reader.export_principal().unwrap();
    founder.add_principal_key(&reader_export).unwrap();
    founder.push(Some("origin")).unwrap();

    reader.remote_add("origin", &url).unwrap();
    reader.fetch(Some("origin")).unwrap();
    let reader_branches: Vec<_> = reader
        .branches()
        .unwrap()
        .into_iter()
        .map(|branch| branch.name)
        .collect();
    assert!(reader_branches.iter().any(|name| name == "main"));
    assert!(!reader_branches.iter().any(|name| name == "secret-work"));
    assert!(!reader_dir.path().join("fix/patch.txt").exists());

    let mut stranger = Repository::init(stranger_dir.path()).unwrap();
    write(stranger_dir.path(), "README.md", "nope\n");
    stranger.commit("unauthorized").unwrap();
    stranger.remote_add("origin", &url).unwrap();
    assert!(stranger.push(Some("origin")).is_err());

    std::thread::sleep(Duration::from_secs(3));
    reader.fetch(Some("origin")).unwrap();
    assert_eq!(reader.log().unwrap()[0].id, embargo_commit);
    reader.checkout("main").unwrap();
    assert!(reader_dir.path().join("fix/patch.txt").exists());
    reader.verify(true).unwrap();
}
