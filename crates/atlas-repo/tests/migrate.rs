use std::fs;

use atlas_repo::{Repository, migrate_repository};
use tempfile::tempdir;

#[test]
fn migrate_writes_format_for_legacy_layout() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    Repository::init(root).unwrap();
    let format = root.join(".atlas").join("FORMAT");
    assert!(format.exists());
    fs::remove_file(&format).unwrap();
    Repository::open(root).unwrap();
    assert_eq!(fs::read_to_string(&format).unwrap().trim(), "1");
}

#[test]
fn migrate_reports_current_versions() {
    let dir = tempdir().unwrap();
    Repository::init(dir.path()).unwrap();
    let report = migrate_repository(&dir.path().join(".atlas")).unwrap();
    assert_eq!(report.disk_format, 1);
    assert_eq!(report.index_schema, 1);
    assert!(!report.wrote_format);
}

#[test]
fn unsupported_format_is_rejected() {
    let dir = tempdir().unwrap();
    Repository::init(dir.path()).unwrap();
    fs::write(dir.path().join(".atlas").join("FORMAT"), "99\n").unwrap();
    assert!(Repository::open(dir.path()).is_err());
}
