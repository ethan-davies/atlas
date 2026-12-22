use std::fs;
use std::path::Path;

use atlas_core::Provenance;
use atlas_repo::{OpenOptions, Repository, TokenCreate, WorkspaceAdd};
use tempfile::tempdir;

fn write(root: &Path, path: &str, contents: &str) {
    let dest = root.join(path);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(dest, contents).unwrap();
}

fn public_policy() -> &'static [u8] {
    br#"
[[rule]]
match = "README.md"
scope = "public"

[[rule]]
match = "src/**"
scope = "public"

[defaults]
unmatched = "restricted"
"#
}

#[test]
fn parallel_agents_use_least_privilege_tokens_and_undo() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    repo.write_policy(public_policy()).unwrap();
    write(root, "README.md", "hello\n");
    fs::create_dir_all(root.join("src")).unwrap();
    write(root, "src/lib.rs", "pub fn n() -> u8 { 1 }\n");
    repo.commit("initial").unwrap();
    repo.secret_set("prod/db_url", "postgres://secret", Some("restricted"))
        .unwrap();

    let token_a = repo
        .token_create(TokenCreate {
            scopes: &["public".into()],
            ref_patterns: &["agent-a".into()],
            read: true,
            write: true,
            secrets: false,
            expiry: 0,
            session: Some("agent-a"),
        })
        .unwrap();
    let token_b = repo
        .token_create(TokenCreate {
            scopes: &["public".into()],
            ref_patterns: &["agent-b".into()],
            read: true,
            write: true,
            secrets: false,
            expiry: 0,
            session: Some("agent-b"),
        })
        .unwrap();

    let ws_a = root.join("ws-a");
    let ws_b = root.join("ws-b");
    repo.workspace_add(WorkspaceAdd {
        name: "agent-a",
        path: Some(&ws_a),
        branch: Some("agent-a"),
        sparse: &["src".into()],
        checkout: true,
        token: Some(&token_a),
    })
    .unwrap();
    repo.workspace_add(WorkspaceAdd {
        name: "agent-b",
        path: Some(&ws_b),
        branch: Some("agent-b"),
        sparse: &[],
        checkout: false,
        token: Some(&token_b),
    })
    .unwrap();

    let mut agent_a = Repository::open_with(
        &ws_a,
        OpenOptions {
            token: None,
            provenance: Some(Provenance {
                agent: "writer".into(),
                model: "atlas-test".into(),
                session: "agent-a".into(),
                tool_calls_digest: Some(vec![1, 2, 3, 4]),
            }),
        },
    )
    .unwrap();
    let mut agent_b = Repository::open(&ws_b).unwrap();

    assert!(ws_a.join("src/lib.rs").exists());
    assert!(!ws_a.join("README.md").exists());
    assert!(!ws_b.join("README.md").exists());

    assert!(agent_a.secret_get("prod/db_url").is_err());
    assert!(agent_b.secret_list().is_err());
    assert!(agent_a.token_create(TokenCreate::default()).is_err());

    write(&ws_a, "src/lib.rs", "pub fn n() -> u8 { 2 }\n");
    let commit_a = agent_a.commit("agent a edit").unwrap();
    write(&ws_b, "src/notes.txt", "from b\n");
    let commit_b = agent_b.commit("agent b edit").unwrap();
    assert_ne!(commit_a, commit_b);

    let log_a = agent_a.log().unwrap();
    assert_eq!(log_a[0].message, "agent a edit");
    let provenance = log_a[0].provenance.as_ref().unwrap();
    assert_eq!(provenance.agent, "writer");
    assert_eq!(provenance.session, "agent-a");
    assert_eq!(
        provenance.tool_calls_digest.as_deref(),
        Some([1, 2, 3, 4].as_slice())
    );

    let log_b = agent_b.log().unwrap();
    assert_eq!(log_b[0].message, "agent b edit");
    assert_eq!(log_b[0].provenance.as_ref().unwrap().session, "agent-b");

    agent_a.undo().unwrap();
    let log_a = agent_a.log().unwrap();
    assert_eq!(log_a[0].message, "initial");
    assert_eq!(
        fs::read_to_string(ws_a.join("src/lib.rs")).unwrap(),
        "pub fn n() -> u8 { 1 }\n"
    );

    let log_b = agent_b.log().unwrap();
    assert_eq!(log_b[0].message, "agent b edit");

    agent_b.undo().unwrap();
    let log_b = agent_b.log().unwrap();
    assert_eq!(log_b[0].message, "initial");
    drop(agent_a);
    drop(agent_b);

    let listed = repo.workspace_list().unwrap();
    assert!(listed.iter().any(|item| item.name == "agent-a"));
    assert!(listed.iter().any(|item| item.name == "agent-b"));
    repo.workspace_remove("agent-a").unwrap();
    repo.workspace_remove("agent-b").unwrap();
    assert_eq!(repo.workspace_list().unwrap().len(), 1);
}
