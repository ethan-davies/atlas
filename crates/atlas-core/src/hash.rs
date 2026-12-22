use crate::encoding::encode;
use crate::error::Error;
use crate::id::{BlobId, CommitId, Commitment, PrincipalId};
use crate::object::{Commit, LayerPlain, TreeEntry};
use crate::path::validate_tree;
use crate::pull::{PullRequest, PullRequestComment};

pub const DOMAIN_HASH: &str = "atlas/hash/v1";
pub const DOMAIN_COMMIT: &str = "atlas/commit/v1";
pub const DOMAIN_LAYER_PLAIN: &str = "atlas/layer-plain/v1";
pub const DOMAIN_LAYER_COMMIT: &str = "atlas/layer-commit/v1";
pub const DOMAIN_PRINCIPAL: &str = "atlas/principal/v1";
pub const DOMAIN_BLOB: &str = "atlas/blob/v1";
pub const DOMAIN_TREE: &str = "atlas/tree/v1";
pub const DOMAIN_POLICY: &str = "atlas/policy/v1";
pub const DOMAIN_PULL: &str = "atlas/pr/v1";
pub const DOMAIN_PULL_COMMENT: &str = "atlas/pr-comment/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Hash(pub [u8; 32]);

impl Hash {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

pub fn hash(domain: &str, data: &[u8]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(data);
    Hash(*hasher.finalize().as_bytes())
}

pub fn principal_id(public_key: &[u8; 32]) -> PrincipalId {
    PrincipalId::from_bytes(hash(DOMAIN_PRINCIPAL, public_key).0)
}

pub fn layer_commitment(layer: &LayerPlain) -> Result<Commitment, Error> {
    layer.validate()?;
    let body = encode(&layer.body_without_salt())?;
    let inner = hash(DOMAIN_LAYER_PLAIN, &body);
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_LAYER_COMMIT.as_bytes());
    hasher.update(&layer.salt);
    hasher.update(inner.as_bytes());
    Ok(Commitment::from_bytes(*hasher.finalize().as_bytes()))
}

pub fn commit_id(commit: &Commit) -> Result<CommitId, Error> {
    commit.validate()?;
    let body = encode(&commit.body_without_signature())?;
    Ok(CommitId::from_bytes(hash(DOMAIN_COMMIT, &body).0))
}

pub fn pull_request_digest(pull: &PullRequest) -> Result<[u8; 32], Error> {
    pull.validate()?;
    let body = encode(&pull.body_without_signature())?;
    Ok(hash(DOMAIN_PULL, &body).0)
}

pub fn pull_comment_digest(comment: &PullRequestComment) -> Result<[u8; 32], Error> {
    comment.validate()?;
    let body = encode(&comment.body_without_signature())?;
    Ok(hash(DOMAIN_PULL_COMMENT, &body).0)
}

pub fn blob_id(blob_key: &[u8; 32], bytes: &[u8]) -> BlobId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DOMAIN_BLOB.as_bytes());
    hasher.update(blob_key);
    hasher.update(bytes);
    BlobId::from_bytes(*hasher.finalize().as_bytes())
}

pub fn policy_ref(bytes: &[u8]) -> Commitment {
    Commitment::from_bytes(hash(DOMAIN_POLICY, bytes).0)
}

pub fn derive_key(context: &str, material: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, material)
}

pub fn encode_tree(entries: &[TreeEntry]) -> Result<Vec<u8>, Error> {
    validate_tree(entries)?;
    encode(&entries)
}

pub fn decode_tree(bytes: &[u8]) -> Result<Vec<TreeEntry>, Error> {
    let entries: Vec<TreeEntry> = crate::encoding::decode(bytes)?;
    validate_tree(&entries)?;
    Ok(entries)
}

pub fn tree_id(entries: &[TreeEntry]) -> Result<Hash, Error> {
    Ok(hash(DOMAIN_TREE, &encode_tree(entries)?))
}

pub fn empty_policy_ref() -> Commitment {
    Commitment::from_bytes(hash(DOMAIN_POLICY, &[]).0)
}
