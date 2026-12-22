use std::collections::BTreeMap;

use atlas_accesslog::AccessState;
use atlas_core::{
    CommentKind, CommentPlain, FORMAT_VERSION, PullRequest, PullRequestComment, PullRequestId,
    PullRequestPlain, ScopeId, pull_comment_digest, pull_request_digest,
};
use atlas_crypto::{Signature, generate_nonce, open_aad, seal_aad, sign, verify};
use atlas_store::ObjectStore;

use crate::error::Error;
use crate::seal::ScopeKeys;

pub fn pull_aad(id: PullRequestId, scope_id: ScopeId, epoch: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(36);
    aad.extend_from_slice(id.as_bytes());
    aad.extend_from_slice(scope_id.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

pub fn comment_aad(id: atlas_core::CommentId, scope_id: ScopeId, epoch: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(36);
    aad.extend_from_slice(id.as_bytes());
    aad.extend_from_slice(scope_id.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

pub fn seal_pull(
    keys: &ScopeKeys,
    mut pull: PullRequest,
    plain: &PullRequestPlain,
    secret: &atlas_crypto::SigningSecret,
) -> Result<PullRequest, Error> {
    let nonce = generate_nonce()?;
    let ciphertext = seal_aad(
        &keys.layer_key,
        &nonce,
        &pull_aad(pull.id, pull.scope_id, keys.epoch),
        &plain.encode()?,
    )?;
    pull.epoch = keys.epoch;
    pull.nonce = nonce.to_vec();
    pull.ciphertext = ciphertext;
    pull.signature = None;
    let digest = pull_request_digest(&pull)?;
    pull.signature = Some(sign(secret, &digest).as_bytes().to_vec());
    Ok(pull)
}

pub fn open_pull(
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    pull: &PullRequest,
) -> Result<PullRequestPlain, Error> {
    let scope_keys = keys
        .get(&pull.scope_id)
        .ok_or_else(|| Error::ScopeUnreadable(pull.scope_id.to_string()))?;
    for epoch in scope_keys.epochs() {
        let Some(material_key) = epoch_layer_key(scope_keys, epoch) else {
            continue;
        };
        if let Ok(plaintext) = open_aad(
            &material_key,
            &pull.nonce,
            &pull_aad(pull.id, pull.scope_id, epoch),
            &pull.ciphertext,
        ) {
            return PullRequestPlain::decode(&plaintext).map_err(Error::from);
        }
    }
    Err(Error::ScopeUnreadable(pull.scope_id.to_string()))
}

pub fn seal_comment(
    keys: &ScopeKeys,
    mut comment: PullRequestComment,
    plain: &CommentPlain,
    secret: &atlas_crypto::SigningSecret,
) -> Result<PullRequestComment, Error> {
    let nonce = generate_nonce()?;
    let ciphertext = seal_aad(
        &keys.layer_key,
        &nonce,
        &comment_aad(comment.id, comment.scope_id, keys.epoch),
        &plain.encode()?,
    )?;
    comment.epoch = keys.epoch;
    comment.nonce = nonce.to_vec();
    comment.ciphertext = ciphertext;
    comment.signature = None;
    let digest = pull_comment_digest(&comment)?;
    comment.signature = Some(sign(secret, &digest).as_bytes().to_vec());
    Ok(comment)
}

pub fn open_comment(
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    comment: &PullRequestComment,
) -> Result<CommentPlain, Error> {
    let scope_keys = keys
        .get(&comment.scope_id)
        .ok_or_else(|| Error::ScopeUnreadable(comment.scope_id.to_string()))?;
    for epoch in scope_keys.epochs() {
        let Some(material_key) = epoch_layer_key(scope_keys, epoch) else {
            continue;
        };
        if let Ok(plaintext) = open_aad(
            &material_key,
            &comment.nonce,
            &comment_aad(comment.id, comment.scope_id, epoch),
            &comment.ciphertext,
        ) {
            return CommentPlain::decode(&plaintext).map_err(Error::from);
        }
    }
    Err(Error::ScopeUnreadable(comment.scope_id.to_string()))
}

pub fn verify_pull(state: &AccessState, pull: &PullRequest) -> Result<(), Error> {
    let signature = pull.signature.as_ref().ok_or(Error::BadSignature)?;
    let signature = Signature::try_from_slice(signature)?;
    let digest = pull_request_digest(pull)?;
    verify(&state.verifying_key(pull.signer)?, &digest, &signature).map_err(|_| Error::BadSignature)
}

pub fn verify_comment(state: &AccessState, comment: &PullRequestComment) -> Result<(), Error> {
    let signature = comment.signature.as_ref().ok_or(Error::BadSignature)?;
    let signature = Signature::try_from_slice(signature)?;
    let digest = pull_comment_digest(comment)?;
    verify(&state.verifying_key(comment.author)?, &digest, &signature)
        .map_err(|_| Error::BadSignature)
}

pub fn comments_for(
    store: &ObjectStore,
    pull: PullRequestId,
) -> Result<Vec<PullRequestComment>, Error> {
    let mut comments = Vec::new();
    for id in store.list_comments()? {
        let comment = store.get_comment(id)?;
        if comment.pull_request == pull {
            comments.push(comment);
        }
    }
    comments.sort_by_key(|comment| comment.time);
    Ok(comments)
}

pub fn approved(comments: &[PullRequestComment], author: atlas_core::PrincipalId) -> bool {
    comments
        .iter()
        .any(|comment| comment.kind == CommentKind::Approve && comment.author != author)
}

pub fn new_comment(
    id: atlas_core::CommentId,
    pull: PullRequestId,
    scope_id: ScopeId,
    author: atlas_core::PrincipalId,
    time: i64,
    kind: CommentKind,
) -> PullRequestComment {
    PullRequestComment {
        version: FORMAT_VERSION,
        id,
        pull_request: pull,
        scope_id,
        epoch: 1,
        author,
        time,
        kind,
        nonce: vec![0u8; 24],
        ciphertext: Vec::new(),
        signature: None,
    }
}

fn epoch_layer_key(keys: &ScopeKeys, epoch: u32) -> Option<atlas_crypto::AeadKey> {
    if epoch == keys.epoch {
        return Some(keys.layer_key.clone());
    }
    keys.epoch_key_for(epoch)
        .map(|epoch_key| atlas_crypto::layer_aead(&epoch_key))
}
