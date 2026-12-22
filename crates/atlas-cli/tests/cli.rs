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
