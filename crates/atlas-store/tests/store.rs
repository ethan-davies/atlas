use atlas_core::{Commit, LayerPlain, blob_id, layer_commitment};
use atlas_store::{Index, ObjectStore};
use atlas_testkit::{sample_commit, sample_layer};
use tempfile::tempdir;

#[test]
fn blob_round_trip_and_corruption_fails() {
    let dir = tempdir().unwrap();
    let store = ObjectStore::open(dir.path()).unwrap();
    let id = store.put_blob(b"hello").unwrap();
    assert_eq!(id, blob_id(b"hello"));
    assert_eq!(store.get_blob(id).unwrap(), b"hello");

    let path = dir
        .path()
        .join("store/blobs")
        .join(&id.to_string()[..2])
        .join(&id.to_string()[2..]);
    std::fs::write(path, b"tampered").unwrap();
    assert!(store.get_blob(id).is_err());
}

#[test]
fn layer_and_commit_round_trip() {
    let dir = tempdir().unwrap();
    let store = ObjectStore::open(dir.path()).unwrap();
    let layer = sample_layer();
    let commitment = store.put_layer(&layer).unwrap();
    assert_eq!(commitment, layer_commitment(&layer).unwrap());
    assert_eq!(store.get_layer(commitment).unwrap(), layer);

    let commit = sample_commit(commitment);
    let id = store.put_commit(&commit).unwrap();
    assert_eq!(store.get_commit(id).unwrap(), commit);
}

#[test]
fn tree_round_trip() {
    let dir = tempdir().unwrap();
    let store = ObjectStore::open(dir.path()).unwrap();
    let tree = vec![atlas_testkit::sample_tree_entry()];
    let id = store.put_tree(&tree).unwrap();
    assert_eq!(store.get_tree(id).unwrap(), tree);
}

#[test]
fn index_refs_and_oplog() {
    let dir = tempdir().unwrap();
    let index = Index::open(&dir.path().join("index.sqlite")).unwrap();
    index.set_meta("head_branch", "main").unwrap();
    index.set_ref("main", None).unwrap();
    assert_eq!(index.get_ref("main").unwrap(), Some(None));

    let state = index.snapshot_state().unwrap();
    let id = index.append_op(1, "init", &state).unwrap();
    assert_eq!(id, 1);
    assert_eq!(index.cursor().unwrap(), 1);
    assert_eq!(index.list_ops().unwrap().len(), 1);

    index.set_ref("main", None).unwrap();
    index.restore_state(&state).unwrap();
    assert_eq!(index.snapshot_state().unwrap(), state);
}

#[test]
fn missing_objects_fail_closed() {
    let dir = tempdir().unwrap();
    let store = ObjectStore::open(dir.path()).unwrap();
    assert!(store.get_blob(blob_id(b"missing")).is_err());
    let _: LayerPlain = sample_layer();
    let _: Commit = sample_commit(layer_commitment(&sample_layer()).unwrap());
}
