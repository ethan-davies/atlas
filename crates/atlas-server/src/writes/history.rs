use atlas_accesslog::AccessState;
use atlas_api::{
    CherryPickRequest, FileEdit, PrepareCommitRequest, PrepareCommitResponse, RevertRequest,
};
use atlas_core::CommitId;
use atlas_repo::seal::get_blob;
use atlas_repo::view::{ViewTree, load_commit, replay_view};

use crate::error::Error;
use crate::keys::view_keys;
use crate::repo::HostedRepo;
use crate::session::Session;

use super::prepare::prepare;

pub fn revert(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &crate::identity::ServerIdentity,
    request: &RevertRequest,
) -> Result<PrepareCommitResponse, Error> {
    let commit = CommitId::try_from_slice(&request.commit).map_err(|_| Error::NotFound)?;
    let keys = view_keys(state, session, identity)?;
    let current = replay_view(&repo.store, state, &keys, session.principal, commit)?;
    let parent = load_commit(&repo.store, state, commit)?
        .parents
        .first()
        .copied();
    let previous = match parent {
        Some(id) => replay_view(&repo.store, state, &keys, session.principal, id)?,
        None => ViewTree::default(),
    };
    let edits = invert_views(repo, &keys, &current, &previous)?;
    prepare(
        repo,
        state,
        session,
        identity,
        &PrepareCommitRequest {
            repo: request.repo.clone(),
            session: request.session.clone(),
            reference: request.reference.clone(),
            message: format!("revert {commit}"),
            edits,
            on_behalf_of: Vec::new(),
            scope: String::new(),
            idempotency_key: request.idempotency_key.clone(),
            agent: request.agent.clone(),
            model: String::new(),
            platform_session: request.platform_session.clone(),
        },
    )
}

pub fn cherry_pick(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &crate::identity::ServerIdentity,
    request: &CherryPickRequest,
) -> Result<PrepareCommitResponse, Error> {
    let commit = CommitId::try_from_slice(&request.commit).map_err(|_| Error::NotFound)?;
    let keys = view_keys(state, session, identity)?;
    let picked = replay_view(&repo.store, state, &keys, session.principal, commit)?;
    let parent = load_commit(&repo.store, state, commit)?
        .parents
        .first()
        .copied();
    let previous = match parent {
        Some(id) => replay_view(&repo.store, state, &keys, session.principal, id)?,
        None => ViewTree::default(),
    };
    let edits = invert_views(repo, &keys, &previous, &picked)?;
    prepare(
        repo,
        state,
        session,
        identity,
        &PrepareCommitRequest {
            repo: request.repo.clone(),
            session: request.session.clone(),
            reference: request.reference.clone(),
            message: format!("cherry-pick {commit}"),
            edits,
            on_behalf_of: Vec::new(),
            scope: String::new(),
            idempotency_key: request.idempotency_key.clone(),
            agent: request.agent.clone(),
            model: String::new(),
            platform_session: request.platform_session.clone(),
        },
    )
}

fn invert_views(
    repo: &HostedRepo,
    keys: &std::collections::BTreeMap<atlas_core::ScopeId, atlas_repo::seal::ScopeKeys>,
    from: &ViewTree,
    to: &ViewTree,
) -> Result<Vec<FileEdit>, Error> {
    let mut edits = Vec::new();
    for change in atlas_diff::tree_changes(&from.entries, &to.entries) {
        match change.kind {
            atlas_diff::ChangeKind::Deleted => {
                edits.push(FileEdit {
                    path: change.path,
                    contents: Vec::new(),
                    delete: true,
                    mode: 0,
                });
            }
            _ => {
                let entry = to
                    .entries
                    .iter()
                    .find(|entry| entry.path == change.path)
                    .ok_or(Error::NotFound)?;
                let scope = to.scopes.get(&entry.path).copied().ok_or(Error::NotFound)?;
                let scope_keys = keys.get(&scope).ok_or(Error::NotFound)?;
                let blob = *entry.blob_refs.first().ok_or(Error::NotFound)?;
                edits.push(FileEdit {
                    path: change.path,
                    contents: get_blob(&repo.store, scope, scope_keys, blob)?,
                    delete: false,
                    mode: entry.mode,
                });
            }
        }
    }
    Ok(edits)
}
