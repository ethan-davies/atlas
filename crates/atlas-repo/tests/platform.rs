use atlas_core::TreeEntry;
use atlas_repo::Repository;
use atlas_repo::platform::{preserved_mode, reject_tree_case_collisions};
use tempfile::tempdir;

#[test]
fn windows_keeps_recorded_executable_mode() {
    assert_eq!(preserved_mode(Some(0o100755), 0o100644), {
        #[cfg(unix)]
        {
            0o100644
        }
        #[cfg(not(unix))]
        {
            0o100755
        }
    });
}

#[test]
fn case_colliding_trees_fail_on_insensitive_filesystems() {
    let dir = tempdir().unwrap();
    Repository::init(dir.path()).unwrap();
    let entries = vec![
        TreeEntry {
            path: "Readme.md".into(),
            file_id: atlas_core::FileId::from_bytes([1; 16]),
            blob_refs: vec![atlas_core::BlobId::from_bytes([2; 32])],
            mode: 0o100644,
        },
        TreeEntry {
            path: "README.md".into(),
            file_id: atlas_core::FileId::from_bytes([3; 16]),
            blob_refs: vec![atlas_core::BlobId::from_bytes([4; 32])],
            mode: 0o100644,
        },
    ];
    let result = reject_tree_case_collisions(dir.path(), &entries);
    if atlas_repo::platform::case_insensitive(dir.path()) {
        assert!(result.is_err());
    } else {
        assert!(result.is_ok());
    }
}

#[test]
fn reserved_paths_fail_validation() {
    assert!(atlas_core::validate_path("NUL").is_err());
    assert!(atlas_core::validate_path("com1.log").is_err());
}
