use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::time::Duration;

use atlas_crypto::{SigningSecret, verifying_key};
use atlas_proto::{Client, parse_server_url};
use atlas_repo::Repository;
use atlas_server::config::ServerConfig;
use atlas_server::ratelimit::RateLimiter;
use atlas_server::webhook::sign_payload;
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

[defaults]
unmatched = "restricted"
"#
}

fn start_server(data: &Path, rate_limit: u32) -> (u16, ServerConfig) {
    let grpc = free_port();
    let http = free_port();
    let config = ServerConfig {
        data_dir: data.to_path_buf(),
        listen: format!("127.0.0.1:{grpc}"),
        http_listen: format!("127.0.0.1:{http}"),
        rate_limit,
        rate_window: 60,
        ..ServerConfig::default()
    };
    let serve = config.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(atlas_server::serve(serve)).unwrap();
    });
    std::thread::sleep(Duration::from_millis(400));
    (grpc, config)
}

fn seed_repo(root: &Path, url: &str) -> Repository {
    let mut founder = Repository::init(root).unwrap();
    founder.write_policy(policy()).unwrap();
    write(root, "README.md", "hello\n");
    write(root, "secret/token.txt", "classified\n");
    founder.commit("share").unwrap();
    founder.create_branch("secret-work").unwrap();
    founder
        .set_branch_meta("secret-work", Some("restricted"), true, true)
        .unwrap();
    founder.remote_add("origin", url).unwrap();
    founder.push(Some("origin")).unwrap();
    founder
}

#[test]
fn auth_failure_is_rejected() {
    let data = tempdir().unwrap();
    let (grpc, _) = start_server(data.path(), 120);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let url = parse_server_url(&format!("atlas://127.0.0.1:{grpc}/demo")).unwrap();
        let mut client = Client::connect(url).await.unwrap();
        let secret = SigningSecret::generate().unwrap();
        let principal = atlas_core::principal_id(verifying_key(&secret).as_bytes());
        let other = SigningSecret::generate().unwrap();
        let challenge = {
            client
                .authenticate(principal, &other)
                .await
                .expect_err("forged signature must fail");
            client.authenticate(principal, &secret).await
        };
        assert!(challenge.is_ok());
    });
}

#[test]
fn hidden_refs_partial_fetch_and_unauthorized_push() {
    let data = tempdir().unwrap();
    let founder_dir = tempdir().unwrap();
    let reader_dir = tempdir().unwrap();
    let stranger_dir = tempdir().unwrap();
    let (grpc, _) = start_server(data.path(), 120);
    let url = format!("atlas://127.0.0.1:{grpc}/demo");
    let mut founder = seed_repo(founder_dir.path(), &url);

    let mut reader = Repository::init(reader_dir.path()).unwrap();
    let reader_export = reader.export_principal().unwrap();
    founder.add_principal_key(&reader_export).unwrap();
    founder.push(Some("origin")).unwrap();

    reader.remote_add("origin", &url).unwrap();
    reader.fetch(Some("origin")).unwrap();
    let names: Vec<_> = reader
        .branches()
        .unwrap()
        .into_iter()
        .map(|branch| branch.name)
        .collect();
    assert!(names.iter().any(|name| name == "main"));
    assert!(!names.iter().any(|name| name == "secret-work"));
    assert!(reader_dir.path().join("README.md").exists());
    assert!(!reader_dir.path().join("secret/token.txt").exists());
    reader.verify(true).unwrap();

    let mut stranger = Repository::init(stranger_dir.path()).unwrap();
    write(stranger_dir.path(), "README.md", "nope\n");
    stranger.commit("unauthorized").unwrap();
    stranger.remote_add("origin", &url).unwrap();
    assert!(stranger.push(Some("origin")).is_err());
}

#[test]
fn protected_fast_forward_only_rejects_rewrite() {
    let data = tempdir().unwrap();
    let founder_dir = tempdir().unwrap();
    let writer_dir = tempdir().unwrap();
    let (grpc, _) = start_server(data.path(), 120);
    let url = format!("atlas://127.0.0.1:{grpc}/demo");
    let mut founder = seed_repo(founder_dir.path(), &url);
    founder.set_branch_meta("main", None, true, true).unwrap();
    founder.push(Some("origin")).unwrap();

    let mut writer = Repository::init(writer_dir.path()).unwrap();
    let writer_export = writer.export_principal().unwrap();
    founder.add_principal_key(&writer_export).unwrap();
    founder.push(Some("origin")).unwrap();
    writer.remote_add("origin", &url).unwrap();
    writer.fetch(Some("origin")).unwrap();
    write(writer_dir.path(), "README.md", "rewrite\n");
    writer.commit("rewrite").unwrap();
    write(founder_dir.path(), "README.md", "forward\n");
    founder.commit("forward").unwrap();
    founder.push(Some("origin")).unwrap();
    assert!(writer.push(Some("origin")).is_err());
}

#[test]
fn rate_limit_trips_after_budget() {
    let limiter = RateLimiter::new(2, 60);
    let principal = atlas_core::PrincipalId::from_bytes([1u8; 32]);
    assert!(limiter.check(principal).is_ok());
    assert!(limiter.check(principal).is_ok());
    assert!(limiter.check(principal).is_err());
}

#[test]
fn webhook_signatures_are_stable() {
    let signature = sign_payload(&hex::encode([7u8; 16]), b"{\"kind\":\"ref.updated\"}").unwrap();
    assert_eq!(signature.len(), 64);
}

#[test]
fn webhook_filter_hides_unreadable_refs() {
    let data = tempdir().unwrap();
    let founder_dir = tempdir().unwrap();
    let outsider_dir = tempdir().unwrap();
    let (grpc, config) = start_server(data.path(), 120);
    let url = format!("atlas://127.0.0.1:{grpc}/demo");
    let founder = seed_repo(founder_dir.path(), &url);
    let outsider = Repository::init(outsider_dir.path()).unwrap();
    let hosted =
        atlas_server::repo::HostedRepo::open(&config.data_dir.join("repos").join("demo"), "demo")
            .unwrap();
    let state = hosted.access_state().unwrap();
    assert!(atlas_server::webhook::subscriber_can_receive(
        &hosted,
        &state,
        founder.principal_id()
    ));
    assert!(!atlas_server::webhook::subscriber_can_receive(
        &hosted,
        &state,
        outsider.principal_id()
    ));
}
