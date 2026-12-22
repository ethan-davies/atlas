use atlas_core::{
    BlobId, ChangeId, CommitId, Commitment, FileId, LayerRef, PrincipalId, RefFlags, ScopeId,
    WriteAudience,
};
use atlas_core::{
    Commit, FORMAT_VERSION, LayerPlain, LayerSealed, Op, Ref, Scope, commit_id, decode, encode,
    hash, layer_commitment,
};
use proptest::prelude::*;

fn arb_scope_id() -> impl Strategy<Value = ScopeId> {
    any::<[u8; 16]>().prop_map(ScopeId::from_bytes)
}

fn arb_commit_id() -> impl Strategy<Value = CommitId> {
    any::<[u8; 32]>().prop_map(CommitId::from_bytes)
}

fn arb_commitment() -> impl Strategy<Value = Commitment> {
    any::<[u8; 32]>().prop_map(Commitment::from_bytes)
}

fn arb_op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (
            "[a-z]{1,8}",
            any::<[u8; 16]>(),
            proptest::collection::vec(any::<[u8; 32]>(), 0..3),
            any::<u32>()
        )
            .prop_map(|(path, file_id, blobs, mode)| Op::Put {
                path,
                file_id: FileId::from_bytes(file_id),
                blob_refs: blobs.into_iter().map(BlobId::from_bytes).collect(),
                mode,
            }),
        "[a-z]{1,8}".prop_map(|path| Op::Delete { path }),
        ("[a-z]{1,8}", "[a-z]{1,8}", any::<[u8; 16]>()).prop_map(|(from, to, file_id)| {
            Op::Rename {
                from,
                to,
                file_id: FileId::from_bytes(file_id),
            }
        }),
        ("[a-z]{1,8}", any::<u32>()).prop_map(|(path, mode)| Op::SetMode { path, mode }),
    ]
}

fn arb_layer() -> impl Strategy<Value = LayerPlain> {
    (
        proptest::collection::vec(arb_op(), 0..4),
        proptest::collection::vec(arb_commitment(), 0..3),
        any::<[u8; 32]>(),
        proptest::option::of("[a-z]{0,12}"),
    )
        .prop_map(|(ops, deps, salt, note)| LayerPlain {
            version: FORMAT_VERSION,
            ops,
            deps,
            salt: salt.to_vec(),
            checkpoint: None,
            note,
            conflicts: vec![],
        })
}

fn arb_commit() -> impl Strategy<Value = Commit> {
    (
        any::<[u8; 16]>(),
        proptest::collection::vec(arb_commit_id(), 0..3),
        proptest::collection::btree_map(arb_scope_id(), arb_commitment(), 0..3),
        arb_commitment(),
        any::<[u8; 32]>(),
        any::<i64>(),
        "[a-z ]{0,16}",
        proptest::option::of(any::<[u8; 64]>()),
    )
        .prop_map(
            |(change_id, parents, layers, policy_ref, author, time, message, signature)| Commit {
                version: FORMAT_VERSION,
                change_id: ChangeId::from_bytes(change_id),
                parents,
                layers: layers
                    .into_iter()
                    .map(|(scope_id, commitment)| LayerRef {
                        scope_id,
                        commitment,
                    })
                    .collect(),
                policy_ref,
                author: PrincipalId::from_bytes(author),
                time,
                message,
                provenance: None,
                signature: signature.map(|bytes| bytes.to_vec()),
            },
        )
}

proptest! {
    #[test]
    fn layer_round_trip(layer in arb_layer()) {
        let bytes = layer.encode().unwrap();
        prop_assert_eq!(LayerPlain::decode(&bytes).unwrap(), layer.clone());
        prop_assert_eq!(layer_commitment(&layer).unwrap(), layer_commitment(&LayerPlain::decode(&bytes).unwrap()).unwrap());
    }

    #[test]
    fn commit_round_trip(commit in arb_commit()) {
        let bytes = commit.encode().unwrap();
        let decoded = Commit::decode(&bytes).unwrap();
        prop_assert_eq!(decoded.clone(), commit.clone());
        prop_assert_eq!(commit_id(&commit).unwrap(), commit_id(&decoded).unwrap());
    }

    #[test]
    fn hash_is_stable(data in proptest::collection::vec(any::<u8>(), 0..128)) {
        let first = hash("atlas/hash/v1", &data);
        let second = hash("atlas/hash/v1", &data);
        prop_assert_eq!(first, second);
        prop_assert_ne!(first, hash("atlas/commit/v1", &data));
    }

    #[test]
    fn sealed_round_trip(
        scope in arb_scope_id(),
        epoch in any::<u32>(),
        nonce in any::<[u8; 24]>(),
        ciphertext in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let sealed = LayerSealed {
            version: FORMAT_VERSION,
            scope_id: scope,
            epoch,
            nonce: nonce.to_vec(),
            ciphertext,
        };
        let bytes = sealed.encode().unwrap();
        prop_assert_eq!(LayerSealed::decode(&bytes).unwrap(), sealed);
    }

    #[test]
    fn scope_and_ref_round_trip(
        id in arb_scope_id(),
        label in "[a-z]{1,8}",
        name in "[a-z/]{1,8}",
        target in arb_commit_id(),
    ) {
        let scope = Scope {
            version: FORMAT_VERSION,
            id,
            label,
            epochs: vec![],
        };
        prop_assert_eq!(Scope::decode(&scope.encode().unwrap()).unwrap(), scope);

        let reference = Ref {
            version: FORMAT_VERSION,
            name,
            target,
            visibility: id,
            write: WriteAudience { scopes: vec![id], principals: vec![] },
            flags: RefFlags {
                fast_forward_only: false,
                require_review: false,
                protected: false,
                immutable: false,
            },
        };
        prop_assert_eq!(Ref::decode(&reference.encode().unwrap()).unwrap(), reference);
    }

    #[test]
    fn decode_rejects_truncated(layer in arb_layer()) {
        let mut bytes = layer.encode().unwrap();
        bytes.pop();
        prop_assert!(decode::<LayerPlain>(&bytes).is_err());
        let _ = encode(&layer).unwrap();
    }
}
