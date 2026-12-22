use std::path::PathBuf;

use atlas_core::{
    Commit, LayerPlain, LayerSealed, Op, PullRequest, PullRequestComment, Ref, Scope, commit_id,
    hash, layer_commitment, pull_comment_digest, pull_request_digest,
};
use atlas_testkit::{decode_hex, load_vectors};

fn vector_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/vectors")
        .join(name)
}

#[test]
fn hash_empty_matches_vector() {
    let vector = load_vectors(vector_path("hash-empty.json"));
    let input = decode_hex(vector.input_hex.as_deref().unwrap_or(""));
    let digest = hash(vector.domain.as_deref().unwrap(), &input);
    assert_eq!(hex::encode(digest.as_bytes()), vector.hash_hex.unwrap());
}

#[test]
fn layer_plain_matches_vector() {
    let vector = load_vectors(vector_path("layer-plain.json"));
    let bytes = decode_hex(&vector.canonical_hex);
    let layer = LayerPlain::decode(&bytes).unwrap();
    assert_eq!(layer.encode().unwrap(), bytes);
    assert_eq!(
        layer_commitment(&layer).unwrap().to_string(),
        vector.commitment_hex.unwrap()
    );
}

#[test]
fn commit_matches_vector() {
    let vector = load_vectors(vector_path("commit.json"));
    let bytes = decode_hex(&vector.canonical_hex);
    let commit = Commit::decode(&bytes).unwrap();
    assert_eq!(commit.encode().unwrap(), bytes);
    assert_eq!(
        commit_id(&commit).unwrap().to_string(),
        vector.commit_id_hex.unwrap()
    );
}

#[test]
fn scope_matches_vector() {
    let vector = load_vectors(vector_path("scope.json"));
    let bytes = decode_hex(&vector.canonical_hex);
    let scope = Scope::decode(&bytes).unwrap();
    assert_eq!(scope.encode().unwrap(), bytes);
}

#[test]
fn ref_matches_vector() {
    let vector = load_vectors(vector_path("ref.json"));
    let bytes = decode_hex(&vector.canonical_hex);
    let reference = Ref::decode(&bytes).unwrap();
    assert_eq!(reference.encode().unwrap(), bytes);
}

#[test]
fn layer_sealed_matches_vector() {
    let vector = load_vectors(vector_path("layer-sealed.json"));
    let bytes = decode_hex(&vector.canonical_hex);
    let layer = LayerSealed::decode(&bytes).unwrap();
    assert_eq!(layer.encode().unwrap(), bytes);
}

#[test]
fn op_matches_vector() {
    let vector = load_vectors(vector_path("op-delete.json"));
    let bytes = decode_hex(&vector.canonical_hex);
    let op = Op::decode(&bytes).unwrap();
    assert_eq!(op.encode().unwrap(), bytes);
}

#[test]
fn pull_matches_vector() {
    let vector = load_vectors(vector_path("pull.json"));
    let bytes = decode_hex(&vector.canonical_hex);
    let pull = PullRequest::decode(&bytes).unwrap();
    assert_eq!(pull.encode().unwrap(), bytes);
    assert_eq!(
        hex::encode(pull_request_digest(&pull).unwrap()),
        vector.hash_hex.unwrap()
    );
}

#[test]
fn pull_comment_matches_vector() {
    let vector = load_vectors(vector_path("pull-comment.json"));
    let bytes = decode_hex(&vector.canonical_hex);
    let comment = PullRequestComment::decode(&bytes).unwrap();
    assert_eq!(comment.encode().unwrap(), bytes);
    assert_eq!(
        hex::encode(pull_comment_digest(&comment).unwrap()),
        vector.hash_hex.unwrap()
    );
}
