use std::fs;
use std::path::Path;

use atlas_core::PullRequestStatus;
use atlas_repo::{PullCreate, Repository};
use tempfile::tempdir;

fn write(root: &Path, path: &str, contents: &str) {
    fs::write(root.join(path), contents).unwrap();
}

#[test]
fn private_pull_becomes_public_on_merge_and_hides_narrow_comments() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let mut repo = Repository::init(root).unwrap();
    let founder = repo.principal_id();
    repo.write_policy(
        br#"
[[rule]]
match = "README.md"
scope = "public"

[defaults]
unmatched = "restricted"
"#,
    )
    .unwrap();
    write(root, "README.md", "hello\n");
    repo.commit("initial").unwrap();
    repo.create_branch("feature").unwrap();
    repo.checkout("feature").unwrap();
    write(root, "README.md", "fixed\n");
    repo.commit("fix").unwrap();
    repo.checkout("main").unwrap();

    repo.create_scope("pr-private").unwrap();
    let reviewer = repo.add_principal().unwrap();
    repo.grant_scope("pr-private", &reviewer.to_string())
        .unwrap();
    repo.grant_scope("restricted", &reviewer.to_string())
        .unwrap();
    let outsider = repo.add_principal().unwrap();

    let id = repo
        .pull_create(PullCreate {
            source: "feature",
            target: "main",
            title: "private fix",
            description: "embargoed",
            scope: Some("pr-private"),
            publish_on_merge: true,
        })
        .unwrap();

    repo.use_principal(&outsider.to_string()).unwrap();
    assert!(repo.pull_list().unwrap().is_empty());
    assert!(repo.pull_show(&id.to_string()).is_err());

    repo.use_principal(&reviewer.to_string()).unwrap();
    repo.pull_comment(&id.to_string(), "public note", Some("pr-private"))
        .unwrap();
    repo.pull_comment(&id.to_string(), "secret note", Some("restricted"))
        .unwrap();
    repo.pull_review(&id.to_string(), true, "lgtm", Some("pr-private"))
        .unwrap();
    let seen = repo.pull_show(&id.to_string()).unwrap();
    assert_eq!(seen.comments.len(), 3);

    repo.use_principal(&founder.to_string()).unwrap();
    let merged = repo.pull_merge(&id.to_string(), false).unwrap();
    let shown = repo.pull_show(&id.to_string()).unwrap();
    assert_eq!(shown.status, PullRequestStatus::Merged);
    assert_eq!(shown.merge_commit, Some(merged));

    repo.use_principal(&outsider.to_string()).unwrap();
    let public = repo.pull_show(&id.to_string()).unwrap();
    assert_eq!(public.title, "private fix");
    assert!(
        public
            .comments
            .iter()
            .any(|comment| comment.body == "public note")
    );
    assert!(
        !public
            .comments
            .iter()
            .any(|comment| comment.body == "secret note")
    );

    repo.use_principal(&reviewer.to_string()).unwrap();
    let review = repo.pull_show(&id.to_string()).unwrap();
    assert!(
        review
            .comments
            .iter()
            .any(|comment| comment.body == "secret note")
    );
}
