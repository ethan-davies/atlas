use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use atlas_platform::accounts::AccountStore;
use atlas_platform::notify::Notifications;
use atlas_platform::{Platform, attach_events, router};
use atlas_repo::Repository;
use atlas_sdk::conformance;
use atlas_sdk::{Client, Identity};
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

[defaults]
unmatched = "restricted"
"#
}

fn principal_export(identity: &Identity) -> String {
    format!(
        "{} {} {}",
        identity.keys.id,
        hex::encode(identity.verifying_key()),
        hex::encode(identity.wrapping_key())
    )
}

#[test]
fn platform_browser_delegated_commit_and_conformance() {
    let data = tempdir().unwrap();
    let founder_dir = tempdir().unwrap();
    let grpc = free_port();
    let http = free_port();
    let platform_port = free_port();
    let config = ServerConfig {
        data_dir: data.path().to_path_buf(),
        listen: format!("127.0.0.1:{grpc}"),
        http_listen: format!("127.0.0.1:{http}"),
        ..ServerConfig::default()
    };
    let identity = ServerIdentity::load_or_create(&data.path().join("server.key")).unwrap();
    let serve = config.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(atlas_server::serve(serve)).unwrap();
    });
    std::thread::sleep(Duration::from_millis(500));

    let url = format!("atlas://127.0.0.1:{grpc}/demo");
    let mut founder = Repository::init(founder_dir.path()).unwrap();
    founder.write_policy(policy()).unwrap();
    write(founder_dir.path(), "README.md", "hello\n");
    write(founder_dir.path(), "secret/token.txt", "classified\n");
    founder.commit("share").unwrap();
    founder.create_branch("secret-work").unwrap();
    founder
        .set_branch_meta("secret-work", Some("restricted"), true, true)
        .unwrap();
    founder.remote_add("origin", &url).unwrap();
    founder.push(Some("origin")).unwrap();

    let platform_identity = Identity::generate().unwrap();
    founder
        .add_principal_key(&principal_export(&platform_identity))
        .unwrap();
    founder
        .grant_scope("public", &platform_identity.keys.id.to_string())
        .unwrap();
    founder
        .grant_scope("restricted", &platform_identity.keys.id.to_string())
        .unwrap();
    founder
        .grant_scope("meta", &platform_identity.keys.id.to_string())
        .unwrap();
    founder
        .add_principal_key(&format!(
            "{} {} {}",
            identity.record.id,
            hex::encode(&identity.record.verifying_key),
            hex::encode(&identity.record.wrapping_key)
        ))
        .unwrap();
    founder
        .grant_scope("restricted", &identity.record.id.to_string())
        .unwrap();
    founder
        .grant_scope("meta", &identity.record.id.to_string())
        .unwrap();
    founder.push(Some("origin")).unwrap();

    let platform_secret = platform_identity.keys.secret.clone();
    let platform_identity = Arc::new(platform_identity);
    let accounts = Arc::new(AccountStore::new());
    let notifications = Arc::new(Notifications::new());
    let hook_secret = b"platform-hook".to_vec();
    let platform = Platform {
        atlas: format!("http://127.0.0.1:{http}"),
        repo: "demo".into(),
        platform: platform_identity,
        accounts: accounts.clone(),
        notifications: notifications.clone(),
        hook_url: format!("http://127.0.0.1:{platform_port}/hooks/atlas"),
        hook_secret: hook_secret.clone(),
    };
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{platform_port}"))
                .await
                .unwrap();
            axum::serve(listener, router(platform)).await.unwrap();
        });
    });
    std::thread::sleep(Duration::from_millis(300));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let http_client = reqwest::Client::new();
        let base = format!("http://127.0.0.1:{platform_port}");
        attach_events(&Platform {
            atlas: format!("http://127.0.0.1:{http}"),
            repo: "demo".into(),
            platform: Arc::new(atlas_sdk::Identity::from_secret(platform_secret.clone()).unwrap()),
            accounts: accounts.clone(),
            notifications: notifications.clone(),
            hook_url: format!("http://127.0.0.1:{platform_port}/hooks/atlas"),
            hook_secret: hook_secret.clone(),
        })
        .await
        .unwrap();
        for (id, kind) in [("alice", "custodial"), ("bob", "self")] {
            let response = http_client
                .post(format!("{base}/accounts"))
                .json(&serde_json::json!({ "id": id, "kind": kind }))
                .send()
                .await
                .unwrap();
            assert!(
                response.status().is_success(),
                "create {id}: {}",
                response.status()
            );
        }
    });

    let alice_principal = accounts.get_principal("alice").unwrap();
    let bob_principal = accounts.get_principal("bob").unwrap();
    let alice_export = accounts
        .with("alice", |account| principal_export(&account.identity))
        .unwrap();
    let bob_export = accounts
        .with("bob", |account| principal_export(&account.identity))
        .unwrap();
    founder.add_principal_key(&alice_export).unwrap();
    founder.add_principal_key(&bob_export).unwrap();
    founder
        .grant_scope("restricted", &hex::encode(&alice_principal))
        .unwrap();
    founder.push(Some("origin")).unwrap();

    runtime.block_on(async {
        let http_client = reqwest::Client::new();
        let base = format!("http://127.0.0.1:{platform_port}");
        for id in ["alice", "bob"] {
            let response = http_client
                .post(format!("{base}/accounts/{id}/link"))
                .send()
                .await
                .unwrap();
            let status = response.status();
            let body = response.text().await.unwrap();
            assert!(status.is_success(), "link {id}: {status} {body}");
        }

        let alice_tree: serde_json::Value = http_client
            .get(format!("{base}/repos/demo/tree?account=alice"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let bob_tree: serde_json::Value = http_client
            .get(format!("{base}/repos/demo/tree?account=bob"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let alice_paths = alice_tree["entries"]
            .as_array()
            .unwrap_or_else(|| panic!("alice tree: {alice_tree}"));
        let bob_paths = bob_tree["entries"]
            .as_array()
            .unwrap_or_else(|| panic!("bob tree: {bob_tree}"));
        assert!(
            alice_paths.iter().any(|path| path == "secret/token.txt"),
            "alice tree: {alice_tree}"
        );
        assert!(
            bob_paths.iter().any(|path| path == "README.md"),
            "bob tree: {bob_tree}"
        );
        assert!(!bob_paths.iter().any(|path| path == "secret/token.txt"));
        assert_ne!(alice_tree["etag"], bob_tree["etag"]);

        let commit = http_client
            .post(format!("{base}/repos/demo/commit"))
            .json(&serde_json::json!({
                "account": "alice",
                "path": "README.md",
                "contents": "hello from platform\n",
                "message": "platform edit"
            }))
            .send()
            .await
            .unwrap();
        let commit_status = commit.status();
        let commit_body = commit.text().await.unwrap();
        assert!(
            commit_status.is_success(),
            "commit: {commit_status} {commit_body}"
        );

        let mut notes: Vec<String> = Vec::new();
        for _ in 0..20 {
            notes = http_client
                .get(format!("{base}/accounts/alice/notifications"))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if notes.iter().any(|item| item.contains("commit.pushed")) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(
            notes.iter().any(|item| item.contains("commit.pushed")),
            "alice notifications: {notes:?}"
        );

        let atlas = format!("http://127.0.0.1:{http}");
        let mut alice = Client::new(&atlas);
        let alice_id = accounts
            .with("alice", |account| {
                atlas_sdk::Identity::from_secret(account.identity.keys.secret.clone()).unwrap()
            })
            .unwrap();
        alice.authenticate(&alice_id, "demo").await.unwrap();
        let mut bob = Client::new(&atlas);
        let bob_id = accounts
            .with("bob", |account| {
                atlas_sdk::Identity::from_secret(account.identity.keys.secret.clone()).unwrap()
            })
            .unwrap();
        bob.authenticate(&bob_id, "demo").await.unwrap();
        let platform_id = atlas_sdk::Identity::from_secret(platform_secret.clone()).unwrap();
        let results = conformance::run(&atlas, "demo", &alice, &bob, Some(&platform_id)).await;
        for result in results {
            assert!(result.passed, "{}: {}", result.name, result.detail);
        }
        let _ = bob_principal;
    });
}
