use cbor2::Cbor;

use crate::id::{BlobId, FileId, ScopeId};

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct ConflictSide {
    #[cbor(key = 0)]
    pub blob_refs: Vec<BlobId>,
    #[cbor(key = 1)]
    pub mode: u32,
    #[cbor(key = 2)]
    pub scope: ScopeId,
}

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct Conflict {
    #[cbor(key = 0)]
    pub path: String,
    #[cbor(key = 1)]
    pub file_id: FileId,
    #[cbor(key = 2)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<ConflictSide>,
    #[cbor(key = 3)]
    pub sides: Vec<ConflictSide>,
    #[cbor(key = 4)]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden_side: bool,
}
