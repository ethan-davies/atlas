use atlas_core::{FileId, TreeEntry};
use atlas_core::{blob_id, empty_policy_ref, policy_ref, tree_id, validate_path};
use atlas_testkit::sample_tree_entry;

#[test]
fn blob_id_depends_on_scope_key() {
    let bytes = b"hello";
    let key = [7u8; 32];
    assert_eq!(blob_id(&key, bytes), blob_id(&key, bytes));
    assert_ne!(blob_id(&key, bytes), blob_id(&[8u8; 32], bytes));
    assert_ne!(blob_id(&key, bytes), blob_id(&key, b"other"));
}

#[test]
fn empty_policy_ref_is_stable() {
    assert_eq!(empty_policy_ref(), policy_ref(&[]));
}

#[test]
fn rejects_invalid_paths() {
    assert!(validate_path("src/lib.rs").is_ok());
    assert!(validate_path("").is_err());
    assert!(validate_path("/abs").is_err());
    assert!(validate_path("a/../b").is_err());
    assert!(validate_path(".atlas/config.toml").is_err());
    assert!(validate_path("a\\b").is_err());
    assert!(validate_path("con").is_err());
    assert!(validate_path("aux.txt").is_err());
    assert!(validate_path("file.").is_err());
    assert!(validate_path("a:b").is_err());
}

#[test]
fn tree_id_requires_sorted_unique_paths() {
    let mut first = sample_tree_entry();
    first.path = "b.rs".into();
    let mut second = sample_tree_entry();
    second.path = "a.rs".into();
    second.file_id = FileId::from_bytes([9; 16]);
    assert!(tree_id(&[first.clone(), second.clone()]).is_err());
    let id = tree_id(&[second, first]).unwrap();
    assert_eq!(id.as_bytes().len(), 32);
}

#[test]
fn tree_entry_round_trip_in_tree() {
    let entry = TreeEntry {
        path: "src/lib.rs".into(),
        file_id: FileId::from_bytes([1; 16]),
        blob_refs: sample_tree_entry().blob_refs,
        mode: 0o100644,
    };
    let encoded = atlas_core::encode_tree(std::slice::from_ref(&entry)).unwrap();
    assert_eq!(atlas_core::decode_tree(&encoded).unwrap(), vec![entry]);
}
