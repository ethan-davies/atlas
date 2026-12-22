use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::tempdir;

fn atlas(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_atlas"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

fn write(root: &Path, path: &str, contents: &str) {
    fs::write(root.join(path), contents).unwrap();
}

fn fail_output(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn everyday_workflow() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    let init = atlas(root, &["init"]);
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );

    write(root, "README.md", "hello\n");
    let commit = atlas(root, &["commit", "-m", "initial"]);
    assert!(
        commit.status.success(),
        "{}",
        String::from_utf8_lossy(&commit.stderr)
    );

    let branch = atlas(root, &["branch", "feature"]);
    assert!(branch.status.success());

    write(root, "README.md", "changed\n");
    let diff = atlas(root, &["diff"]);
    assert!(diff.status.success());
    let diff_text = String::from_utf8_lossy(&diff.stdout);
    assert!(diff_text.contains("changed"));

    let second = atlas(root, &["commit", "-m", "change readme"]);
    assert!(second.status.success());

    let log = atlas(root, &["log"]);
    assert!(log.status.success());
    let log_text = String::from_utf8_lossy(&log.stdout);
    assert!(log_text.contains("change readme"));
    assert!(log_text.contains("initial"));

    let undo = atlas(root, &["undo"]);
    assert!(
        undo.status.success(),
        "{}",
        String::from_utf8_lossy(&undo.stderr)
    );
    let log = atlas(root, &["log"]);
    let log_text = String::from_utf8_lossy(&log.stdout);
    assert!(log_text.contains("initial"));
    assert!(!log_text.contains("change readme"));

    let verify = atlas(root, &["verify", "--deep"]);
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn history_commands() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    assert!(atlas(root, &["init"]).status.success());
    write(root, "README.md", "hello\n");
    assert!(atlas(root, &["commit", "-m", "initial"]).status.success());

    let moved = atlas(root, &["mv", "README.md", "docs/README.md"]);
    assert!(
        moved.status.success(),
        "{}",
        String::from_utf8_lossy(&moved.stderr)
    );
    assert!(atlas(root, &["commit", "-m", "rename"]).status.success());
    assert!(root.join("docs/README.md").exists());

    assert!(atlas(root, &["branch", "feature"]).status.success());
    write(root, "docs/README.md", "main\n");
    assert!(atlas(root, &["commit", "-m", "main edit"]).status.success());
    assert!(atlas(root, &["checkout", "feature"]).status.success());
    write(root, "docs/README.md", "feature\n");
    assert!(
        atlas(root, &["commit", "-m", "feature edit"])
            .status
            .success()
    );
    assert!(atlas(root, &["checkout", "main"]).status.success());
    let merged = atlas(root, &["merge", "feature"]);
    assert!(
        merged.status.success(),
        "{}",
        String::from_utf8_lossy(&merged.stderr)
    );
    let status = atlas(root, &["status"]);
    let status_text = String::from_utf8_lossy(&status.stdout);
    assert!(status_text.contains("conflicts"));

    write(root, "docs/README.md", "resolved\n");
    assert!(atlas(root, &["commit", "-m", "resolve"]).status.success());
    let blame = atlas(root, &["blame", "docs/README.md"]);
    assert!(
        blame.status.success(),
        "{}",
        String::from_utf8_lossy(&blame.stderr)
    );
    assert!(atlas(root, &["verify", "--deep"]).status.success());
}

#[test]
fn remote_push_clone_and_fetch() {
    let founder = tempdir().unwrap();
    let remote = tempdir().unwrap();
    let guest = tempdir().unwrap();
    assert!(atlas(founder.path(), &["init"]).status.success());
    write(founder.path(), "README.md", "hello\n");
    assert!(
        atlas(founder.path(), &["commit", "-m", "share"])
            .status
            .success()
    );
    assert!(
        atlas(
            founder.path(),
            &["remote", "add", "origin", remote.path().to_str().unwrap()]
        )
        .status
        .success()
    );
    assert!(atlas(founder.path(), &["push"]).status.success());
    let cloned = atlas(
        guest.path(),
        &[
            "clone",
            remote.path().to_str().unwrap(),
            guest.path().to_str().unwrap(),
        ],
    );
    assert!(
        cloned.status.success(),
        "{}",
        String::from_utf8_lossy(&cloned.stderr)
    );
    assert!(atlas(guest.path(), &["fetch"]).status.success());
}

#[test]
fn git_import_and_export() {
    let git_dir = tempdir().unwrap();
    let atlas_dir = tempdir().unwrap();
    let export_dir = tempdir().unwrap();
    let git = |args: &[&str]| {
        let output = Command::new("git")
            .current_dir(git_dir.path())
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Ada"]);
    git(&["config", "user.email", "ada@example.com"]);
    git(&["config", "commit.gpgsign", "false"]);
    write(git_dir.path(), "README.md", "from git\n");
    git(&["add", "README.md"]);
    git(&["commit", "-m", "git initial"]);

    let imported = atlas(
        atlas_dir.path(),
        &["git", "import", git_dir.path().to_str().unwrap()],
    );
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    let exported = atlas(
        atlas_dir.path(),
        &[
            "git",
            "export",
            "--view",
            "public",
            export_dir.path().to_str().unwrap(),
        ],
    );
    assert!(
        exported.status.success(),
        "{}",
        String::from_utf8_lossy(&exported.stderr)
    );
    let listed = Command::new("git")
        .current_dir(export_dir.path())
        .args(["show", "HEAD:README.md"])
        .output()
        .unwrap();
    assert!(listed.status.success());
    assert_eq!(String::from_utf8_lossy(&listed.stdout), "from git\n");
}

#[test]
fn pull_request_create_review_and_merge() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    assert!(atlas(root, &["init"]).status.success());
    write(root, "README.md", "hello\n");
    assert!(atlas(root, &["commit", "-m", "initial"]).status.success());
    assert!(atlas(root, &["branch", "feature"]).status.success());
    assert!(atlas(root, &["checkout", "feature"]).status.success());
    write(root, "README.md", "fixed\n");
    assert!(atlas(root, &["commit", "-m", "fix"]).status.success());
    assert!(atlas(root, &["checkout", "main"]).status.success());
    assert!(
        atlas(root, &["scope", "create", "pr-private"])
            .status
            .success()
    );
    let created = atlas(
        root,
        &[
            "pr",
            "create",
            "--source",
            "feature",
            "--target",
            "main",
            "--title",
            "private fix",
            "--scope",
            "pr-private",
            "--publish-on-merge",
        ],
    );
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let id = String::from_utf8_lossy(&created.stdout)
        .split_whitespace()
        .last()
        .unwrap()
        .to_string();
    assert!(
        atlas(root, &["pr", "review", &id, "--approve", "-m", "lgtm"])
            .status
            .success()
    );
    let merged = atlas(root, &["pr", "merge", &id]);
    assert!(
        merged.status.success(),
        "{}",
        String::from_utf8_lossy(&merged.stderr)
    );
    let shown = atlas(root, &["pr", "show", &id]);
    assert!(shown.status.success());
    assert!(String::from_utf8_lossy(&shown.stdout).contains("merged"));
}

#[test]
fn json_status_and_agent_workspace() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    assert!(atlas(root, &["init"]).status.success());
    write(
        root,
        ".atlas/policy.toml",
        r#"
[[rule]]
match = "README.md"
scope = "public"

[defaults]
unmatched = "restricted"
"#,
    );
    write(root, "README.md", "hello\n");
    assert!(atlas(root, &["commit", "-m", "initial"]).status.success());

    let status = atlas(root, &["--json", "status"]);
    assert!(status.status.success(), "{}", fail_output(&status));
    let value: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(value["ok"], true);
    assert_eq!(value["command"], "status");
    assert_eq!(value["branch"], "main");

    let token = atlas(
        root,
        &[
            "--json",
            "token",
            "create",
            "--scopes",
            "public",
            "--write",
            "--session",
            "cli-agent",
            "--refs",
            "agent",
        ],
    );
    assert!(token.status.success(), "{}", fail_output(&token));
    let token_json: serde_json::Value = serde_json::from_slice(&token.stdout).unwrap();
    let token_hex = token_json["token"].as_str().unwrap();

    let workspace = atlas(
        root,
        &[
            "workspace",
            "add",
            "agent",
            "--sparse",
            "README.md",
            "--bind-token",
            token_hex,
        ],
    );
    assert!(workspace.status.success(), "{}", fail_output(&workspace));
    let ws = root.join(".atlas").join("workspaces").join("agent");
    write(&ws, "README.md", "from agent\n");
    let commit = Command::new(env!("CARGO_BIN_EXE_atlas"))
        .current_dir(&ws)
        .args([
            "--json",
            "--agent",
            "cli-agent",
            "--model",
            "test",
            "commit",
            "-m",
            "agent commit",
        ])
        .output()
        .unwrap();
    assert!(commit.status.success(), "{}", fail_output(&commit));
    let log = Command::new(env!("CARGO_BIN_EXE_atlas"))
        .current_dir(&ws)
        .args(["--json", "log"])
        .output()
        .unwrap();
    assert!(log.status.success());
    let log_json: serde_json::Value = serde_json::from_slice(&log.stdout).unwrap();
    assert_eq!(log_json["commits"][0]["message"], "agent commit");
    assert_eq!(log_json["commits"][0]["provenance"]["agent"], "cli-agent");
    assert_eq!(log_json["commits"][0]["provenance"]["session"], "cli-agent");

    let undo = Command::new(env!("CARGO_BIN_EXE_atlas"))
        .current_dir(&ws)
        .args(["undo"])
        .output()
        .unwrap();
    assert!(undo.status.success(), "{}", fail_output(&undo));
}
