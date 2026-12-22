use std::fs;
use std::net::TcpListener;
use std::path::Path;
use std::time::Duration;

use atlas_core::PullRequestStatus;
use atlas_proto::{Client, parse_server_url};
use atlas_repo::{PullCreate, Repository};
use atlas_server::config::ServerConfig;
use tempfile::tempdir;

fn write(root: &Path, path: &str, contents: &str) {
    fs::write(root.join(path), contents).unwrap();
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn start_server(data: &Path) -> u16 {
    let grpc = free_port();
    let http = free_port();
    let config = ServerConfig {
        data_dir: data.to_path_buf(),
        listen: format!("127.0.0.1:{grpc}"),
        http_listen: format!("127.0.0.1:{http}"),
        ..ServerConfig::default()
    };
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(atlas_server::serve(config)).unwrap();
    });
    std::thread::sleep(Duration::from_millis(400));
    grpc
}

#[test]
fn private_pull_request_publishes_on_merge() {
    let data = tempdir().unwrap();
    let founder_dir = tempdir().unwrap();
    let reviewer_dir = tempdir().unwrap();
    let outsider_dir = tempdir().unwrap();
    let grpc = start_server(data.path());
    let url = format!("atlas://127.0.0.1:{grpc}/demo");

    let mut founder = Repository::init(founder_dir.path()).unwrap();
    founder
        .write_policy(
            br#"
[[rule]]
match = "README.md"
scope = "public"

[defaults]
unmatched = "restricted"
"#,
        )
        .unwrap();
    write(founder_dir.path(), "README.md", "hello\n");
    founder.commit("initial").unwrap();
    founder.create_branch("feature").unwrap();
    founder.checkout("feature").unwrap();
    write(founder_dir.path(), "README.md", "fixed\n");
    founder.commit("fix").unwrap();
    founder.checkout("main").unwrap();
    founder.create_scope("pr-private").unwrap();
    founder.remote_add("origin", &url).unwrap();
    founder.push(Some("origin")).unwrap();

    let mut reviewer = Repository::init(reviewer_dir.path()).unwrap();
    let reviewer_export = reviewer.export_principal().unwrap();
    founder.add_principal_key(&reviewer_export).unwrap();
    founder
        .grant_scope("pr-private", &reviewer.principal_id().to_string())
        .unwrap();
    founder
        .grant_scope("restricted", &reviewer.principal_id().to_string())
        .unwrap();

    let mut outsider = Repository::init(outsider_dir.path()).unwrap();
    let outsider_export = outsider.export_principal().unwrap();
    founder.add_principal_key(&outsider_export).unwrap();
    founder.push(Some("origin")).unwrap();

    let id = founder
        .pull_create(PullCreate {
            source: "feature",
            target: "main",
            title: "private fix",
            description: "embargoed",
            scope: Some("pr-private"),
            publish_on_merge: true,
        })
        .unwrap();
    founder.push(Some("origin")).unwrap();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut founder_client = Client::connect(parse_server_url(&url).unwrap())
            .await
            .unwrap();
        founder_client
            .authenticate(founder.principal_id(), founder.signing_secret())
            .await
            .unwrap();
        let listed = founder_client.list_pull_requests().await.unwrap();
        assert_eq!(listed.pulls.len(), 1);
        founder_client
            .get_pull_request(id.as_bytes().to_vec())
            .await
            .unwrap();

        let mut outsider_client = Client::connect(parse_server_url(&url).unwrap())
            .await
            .unwrap();
        outsider_client
            .authenticate(outsider.principal_id(), outsider.signing_secret())
            .await
            .unwrap();
        assert!(
            outsider_client
                .list_pull_requests()
                .await
                .unwrap()
                .pulls
                .is_empty()
        );
        assert!(
            outsider_client
                .get_pull_request(id.as_bytes().to_vec())
                .await
                .is_err()
        );
    });

    reviewer.remote_add("origin", &url).unwrap();
    reviewer.fetch(Some("origin")).unwrap();
    let listed = reviewer.pull_list().unwrap();
    assert_eq!(listed.len(), 1);
    reviewer
        .pull_comment(&id.to_string(), "secret note", Some("restricted"))
        .unwrap();
    reviewer
        .pull_review(&id.to_string(), true, "lgtm", Some("pr-private"))
        .unwrap();
    runtime.block_on(async {
        let mut reviewer_client = Client::connect(parse_server_url(&url).unwrap())
            .await
            .unwrap();
        reviewer_client
            .authenticate(reviewer.principal_id(), reviewer.signing_secret())
            .await
            .unwrap();
        for comment in reviewer.pull_comment_bytes(&id.to_string()).unwrap() {
            let decoded = atlas_core::PullRequestComment::decode(&comment).unwrap();
            if decoded.kind == atlas_core::CommentKind::Comment {
                reviewer_client.comment_pull_request(comment).await.unwrap();
            } else {
                reviewer_client.review_pull_request(comment).await.unwrap();
            }
        }
    });

    outsider.remote_add("origin", &url).unwrap();
    outsider.fetch(Some("origin")).unwrap();
    assert!(outsider.pull_list().unwrap().is_empty());
    assert!(outsider.pull_show(&id.to_string()).is_err());

    founder.fetch(Some("origin")).unwrap();
    founder.pull_merge(&id.to_string(), false).unwrap();
    runtime.block_on(async {
        let mut founder_client = Client::connect(parse_server_url(&url).unwrap())
            .await
            .unwrap();
        founder_client
            .authenticate(founder.principal_id(), founder.signing_secret())
            .await
            .unwrap();
        founder_client
            .merge_pull_request(founder.pull_bytes(&id.to_string()).unwrap(), false)
            .await
            .unwrap();
    });
    founder.push(Some("origin")).unwrap();

    outsider.fetch(Some("origin")).unwrap();
    let public = outsider.pull_show(&id.to_string()).unwrap();
    assert_eq!(public.status, PullRequestStatus::Merged);
    assert_eq!(public.title, "private fix");
    assert!(
        !public
            .comments
            .iter()
            .any(|comment| comment.body == "secret note")
    );

    reviewer.fetch(Some("origin")).unwrap();
    let review = reviewer.pull_show(&id.to_string()).unwrap();
    assert!(
        review
            .comments
            .iter()
            .any(|comment| comment.body == "secret note")
    );
}
