use atlas_core::layer_commitment;
use atlas_core::{
    CommentPlain, Commit, Error, FORMAT_VERSION, LayerPlain, LayerSealed, Op, PullRequest,
    PullRequestComment, PullRequestPlain, Ref, Scope, decode, encode,
};
use atlas_testkit::{
    sample_comment, sample_comment_plain, sample_commit, sample_layer, sample_pull,
    sample_pull_plain, sample_ref, sample_scope, sample_sealed,
};

#[test]
fn objects_round_trip() {
    let layer = sample_layer();
    let layer_bytes = layer.encode().unwrap();
    assert_eq!(LayerPlain::decode(&layer_bytes).unwrap(), layer);

    let commit = sample_commit(layer_commitment(&layer).unwrap());
    let commit_bytes = commit.encode().unwrap();
    assert_eq!(Commit::decode(&commit_bytes).unwrap(), commit);

    let scope = sample_scope();
    assert_eq!(Scope::decode(&scope.encode().unwrap()).unwrap(), scope);

    let reference = sample_ref();
    assert_eq!(
        Ref::decode(&reference.encode().unwrap()).unwrap(),
        reference
    );

    let sealed = sample_sealed();
    assert_eq!(
        LayerSealed::decode(&sealed.encode().unwrap()).unwrap(),
        sealed
    );

    let op = Op::Rename {
        from: "a".into(),
        to: "b".into(),
        file_id: atlas_core::FileId::from_bytes([1; 16]),
    };
    assert_eq!(Op::decode(&op.encode().unwrap()).unwrap(), op);

    let pull = sample_pull();
    assert_eq!(PullRequest::decode(&pull.encode().unwrap()).unwrap(), pull);
    let plain = sample_pull_plain();
    assert_eq!(
        PullRequestPlain::decode(&plain.encode().unwrap()).unwrap(),
        plain
    );
    let comment = sample_comment();
    assert_eq!(
        PullRequestComment::decode(&comment.encode().unwrap()).unwrap(),
        comment
    );
    let comment_plain = sample_comment_plain();
    assert_eq!(
        CommentPlain::decode(&comment_plain.encode().unwrap()).unwrap(),
        comment_plain
    );
}

#[test]
fn rejects_trailing_bytes() {
    let mut bytes = sample_scope().encode().unwrap();
    bytes.push(0x00);
    assert!(matches!(Scope::decode(&bytes), Err(Error::Malformed)));
}

#[test]
fn rejects_non_canonical_integer() {
    let canonical = sample_scope().encode().unwrap();
    assert_eq!(canonical[0], 0xa4);
    assert_eq!(canonical[1], 0x00);
    assert_eq!(canonical[2], 0x01);

    let mut noncanonical = canonical.clone();
    noncanonical[2] = 0x18;
    noncanonical.insert(3, 0x01);
    assert!(matches!(
        decode::<Scope>(&noncanonical),
        Err(Error::NonCanonical)
    ));
}

#[test]
fn rejects_unknown_version() {
    let mut scope = sample_scope();
    scope.version = FORMAT_VERSION + 1;
    let bytes = encode(&scope).unwrap();
    assert!(matches!(
        Scope::decode(&bytes),
        Err(Error::UnsupportedVersion(_))
    ));
}

#[test]
fn rejects_unknown_keys() {
    let mut bytes = sample_scope().encode().unwrap();
    // Map of 4 entries becomes a map of 5 with an extra key 9.
    assert_eq!(bytes[0], 0xa4);
    bytes[0] = 0xa5;
    bytes.extend_from_slice(&[0x09, 0x00]);
    assert!(Scope::decode(&bytes).is_err());
}

#[test]
fn rejects_unsorted_commit_layers() {
    let layer = sample_layer();
    let mut commit = sample_commit(layer_commitment(&layer).unwrap());
    commit.layers = vec![
        atlas_core::LayerRef {
            scope_id: atlas_core::ScopeId::from_bytes([2; 16]),
            commitment: atlas_core::Commitment::from_bytes([3; 32]),
        },
        atlas_core::LayerRef {
            scope_id: atlas_core::ScopeId::from_bytes([1; 16]),
            commitment: atlas_core::Commitment::from_bytes([4; 32]),
        },
    ];
    assert!(matches!(commit.encode(), Err(Error::UnsortedLayers)));
}
