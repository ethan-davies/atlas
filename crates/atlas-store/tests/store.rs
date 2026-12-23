use atlas_core::{Commit, LayerPlain, LayerSealed, blob_id, layer_commitment};
use atlas_store::{Index, ObjectStore};
use atlas_testkit::{sample_commit, sample_layer, sample_sealed};
use tempfile::tempdir;

#[test]
fn blob_round_trip() {
    let dir = tempdir().unwrap();
    let store = ObjectStore::open(dir.path()).unwrap();
    let id = blob_id(&[1u8; 32], b"hello");
    store.put_blob(id, b"sealed-hello").unwrap();
    assert_eq!(store.get_blob(id).unwrap(), b"sealed-hello");
}

#[test]
fn layer_and_commit_round_trip() {
    let dir = tempdir().unwrap();
    let store = ObjectStore::open(dir.path()).unwrap();
    let layer = sample_layer();
    let commitment = layer_commitment(&layer).unwrap();
    let sealed = sample_sealed();
    store.put_layer(commitment, &sealed).unwrap();
    assert_eq!(store.get_layer(commitment).unwrap(), sealed);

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
fn index_refs_oplog_and_view_cache() {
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

    index
        .put_view_cache("aa", "bb", b"tree", "{\"a\":\"b\"}", "[]")
        .unwrap();
    let cached = index.get_view_cache("aa", "bb").unwrap().unwrap();
    assert_eq!(cached.0, b"tree");
    assert_eq!(cached.2, "[]");
}

#[test]
fn replace_overwrites_existing_blob() {
    let dir = tempdir().unwrap();
    let store = ObjectStore::open(dir.path()).unwrap();
    let id = blob_id(&[1u8; 32], b"hello");
    store.put_blob(id, b"first").unwrap();
    store.replace_blob(id, b"second").unwrap();
    assert_eq!(store.get_blob(id).unwrap(), b"second");
}

#[test]
fn disk_format_round_trip() {
    let dir = tempdir().unwrap();
    atlas_store::write_disk_format(dir.path()).unwrap();
    assert_eq!(
        atlas_store::read_disk_format(dir.path()).unwrap(),
        Some(atlas_core::DISK_FORMAT)
    );
    assert_eq!(
        atlas_store::ensure_disk_format(dir.path()).unwrap(),
        atlas_core::DISK_FORMAT
    );
}

#[test]
fn missing_objects_fail_closed() {
    let dir = tempdir().unwrap();
    let store = ObjectStore::open(dir.path()).unwrap();
    assert!(store.get_blob(blob_id(&[1u8; 32], b"missing")).is_err());
    let _: LayerPlain = sample_layer();
    let _: LayerSealed = sample_sealed();
    let _: Commit = sample_commit(layer_commitment(&sample_layer()).unwrap());
}
