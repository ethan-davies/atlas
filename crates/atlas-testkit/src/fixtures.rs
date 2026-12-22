use atlas_core::{
    BlobId, ChangeId, Commit, CommitId, Commitment, FORMAT_VERSION, FileId, LayerPlain, LayerRef,
    LayerSealed, Op, PrincipalId, Ref, RefFlags, Scope, ScopeId, TreeEntry, WriteAudience,
};
use proptest::prelude::*;

pub fn bytes16(seed: u8) -> [u8; 16] {
    [seed; 16]
}

pub fn bytes32(seed: u8) -> [u8; 32] {
    [seed; 32]
}

pub fn sample_layer() -> LayerPlain {
    LayerPlain {
        version: FORMAT_VERSION,
        ops: vec![Op::Put {
            path: "README.md".into(),
            file_id: FileId::from_bytes(bytes16(1)),
            blob_refs: vec![BlobId::from_bytes(bytes32(2))],
            mode: 0o100644,
        }],
        deps: vec![],
        salt: vec![3u8; 32],
        checkpoint: None,
        note: None,
        conflicts: vec![],
    }
}

pub fn sample_commit(commitment: Commitment) -> Commit {
    Commit {
        version: FORMAT_VERSION,
        change_id: ChangeId::from_bytes(bytes16(4)),
        parents: vec![],
        layers: vec![LayerRef {
            scope_id: ScopeId::from_bytes(bytes16(5)),
            commitment,
        }],
        policy_ref: Commitment::from_bytes(bytes32(6)),
        author: PrincipalId::from_bytes(bytes32(7)),
        time: 1_700_000_000,
        message: "initial".into(),
        provenance: None,
        signature: Some(vec![8u8; 64]),
    }
}

pub fn sample_scope() -> Scope {
    Scope {
        version: FORMAT_VERSION,
        id: ScopeId::from_bytes(bytes16(9)),
        label: "public".into(),
        epochs: vec![],
    }
}

pub fn sample_ref() -> Ref {
    Ref {
        version: FORMAT_VERSION,
        name: "heads/main".into(),
        target: CommitId::from_bytes(bytes32(10)),
        visibility: ScopeId::from_bytes(bytes16(5)),
        write: WriteAudience {
            scopes: vec![ScopeId::from_bytes(bytes16(5))],
            principals: vec![],
        },
        flags: RefFlags {
            fast_forward_only: true,
            require_review: false,
            protected: true,
            immutable: false,
        },
    }
}

pub fn sample_sealed() -> LayerSealed {
    LayerSealed {
        version: FORMAT_VERSION,
        scope_id: ScopeId::from_bytes(bytes16(5)),
        epoch: 1,
        nonce: vec![11u8; 24],
        ciphertext: vec![12u8; 32],
    }
}

pub fn sample_tree_entry() -> TreeEntry {
    TreeEntry {
        path: "src/lib.rs".into(),
        file_id: FileId::from_bytes(bytes16(13)),
        blob_refs: vec![BlobId::from_bytes(bytes32(14))],
        mode: 0o100644,
    }
}

prop_compose! {
    pub fn arb_bytes32()(bytes in any::<[u8; 32]>()) -> [u8; 32] {
        bytes
    }
}

prop_compose! {
    pub fn arb_bytes16()(bytes in any::<[u8; 16]>()) -> [u8; 16] {
        bytes
    }
}
