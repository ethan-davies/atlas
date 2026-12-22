use atlas_accesslog::AccessState;
use atlas_api::{FileEdit, PrepareCommitRequest, PrepareCommitResponse};
use atlas_core::validate_path;
use atlas_policy::Policy;
use atlas_repo::access::resolve_scope;
use atlas_repo::commit::{
    CommitInput, apply_scope_override, build_unsigned_commit, view_from_scan,
};
use atlas_repo::rand::random_change_id;
use atlas_repo::scan::ScannedFile;
use atlas_repo::seal::get_blob;
use atlas_repo::view::{ViewTree, replay_view};

use crate::error::Error;
use crate::keys::view_keys;
use crate::repo::HostedRepo;
use crate::session::Session;

use super::pending::store_pending;
use super::refs::pending_ref_entry;

pub fn prepare(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &crate::identity::ServerIdentity,
    request: &PrepareCommitRequest,
) -> Result<PrepareCommitResponse, Error> {
    if !session.can_write() {
        return Err(Error::NotFound);
    }
    let reference = if request.reference.is_empty() {
        "main"
    } else {
        request.reference.as_str()
    };
    if !session.allows_ref(reference) {
        return Err(Error::NotFound);
    }
    let keys = view_keys(state, session, identity)?;
    let parent = repo.read_ref(reference).ok().map(|item| item.target);
    let parent_view = match parent {
        Some(id) => replay_view(&repo.store, state, &keys, session.principal, id)?,
        None => ViewTree::default(),
    };
    let policy = Policy::parse(&repo.policy_bytes(state)?)?;
    let files = apply_edits(repo, &keys, &parent_view, &request.edits)?;
    let mut next = view_from_scan(
        &repo.store,
        state,
        &keys,
        &policy,
        &files,
        true,
        Some(&parent_view),
    )?;
    if !request.scope.is_empty() {
        let scope_id = resolve_scope(state, &request.scope)?;
        apply_scope_override(
            &repo.store,
            &keys,
            &parent_view,
            &mut next,
            &files,
            scope_id,
        )?;
    }
    let change_id = random_change_id()?;
    let provenance = if request.agent.is_empty() && request.platform_session.is_empty() {
        None
    } else {
        Some(atlas_core::Provenance {
            agent: request.agent.clone(),
            model: request.model.clone(),
            session: request.platform_session.clone(),
            tool_calls_digest: None,
        })
    };
    let dummy = atlas_crypto::SigningSecret::from_bytes([1u8; 32]);
    let unsigned = build_unsigned_commit(CommitInput {
        store: &repo.store,
        access: state,
        keys: &keys,
        policy: &policy,
        author: session.principal,
        secret: &dummy,
        change_id,
        parents: parent.into_iter().collect(),
        parent_view: &parent_view,
        next_view: &next,
        message: request.message.clone(),
        reuse: None,
        time: None,
        allow_empty: false,
        provenance,
    })?;
    let id = atlas_core::commit_id(&unsigned)?;
    let pending_ref = pending_ref_entry(repo, reference, parent, id, session.principal)?;
    store_pending(repo, id, &unsigned, &pending_ref)?;
    Ok(PrepareCommitResponse {
        commit_id: id.as_bytes().to_vec(),
        change_id: change_id.as_bytes().to_vec(),
        unsigned_commit: unsigned.encode()?,
        ref_hash: pending_ref.hash()?.to_vec(),
    })
}

fn apply_edits(
    repo: &HostedRepo,
    keys: &std::collections::BTreeMap<atlas_core::ScopeId, atlas_repo::seal::ScopeKeys>,
    parent: &ViewTree,
    edits: &[FileEdit],
) -> Result<Vec<ScannedFile>, Error> {
    let mut files = Vec::new();
    let mut deleted = Vec::new();
    for edit in edits {
        validate_path(&edit.path)?;
        if edit.delete {
            deleted.push(edit.path.clone());
            continue;
        }
        let file_id = parent
            .entries
            .iter()
            .find(|entry| entry.path == edit.path)
            .map(|entry| entry.file_id)
            .unwrap_or(atlas_repo::rand::random_file_id()?);
        files.push(ScannedFile {
            path: edit.path.clone(),
            file_id,
            bytes: edit.contents.clone(),
            mode: if edit.mode == 0 { 0o100644 } else { edit.mode },
        });
    }
    for entry in &parent.entries {
        if deleted.iter().any(|path| path == &entry.path) {
            continue;
        }
        if files.iter().any(|file| file.path == entry.path) {
            continue;
        }
        let scope = parent
            .scopes
            .get(&entry.path)
            .copied()
            .ok_or(Error::NotFound)?;
        let scope_keys = keys.get(&scope).ok_or(Error::NotFound)?;
        let blob = *entry.blob_refs.first().ok_or(Error::NotFound)?;
        files.push(ScannedFile {
            path: entry.path.clone(),
            file_id: entry.file_id,
            bytes: get_blob(&repo.store, scope, scope_keys, blob)?,
            mode: entry.mode,
        });
    }
    Ok(files)
}
