use atlas_accesslog::AccessState;
use atlas_api::*;
use atlas_core::{CommitId, validate_path};
use atlas_diff::{tree_changes, unified_file_diff};
use atlas_repo::history::{first_parent_chain, log_walk};
use atlas_repo::seal::get_blob;
use atlas_repo::view::{load_commit, replay_view};

use crate::error::Error;
use crate::etag::etag;
use crate::keys::view_keys;
use crate::refs::require_visible_ref;
use crate::repo::HostedRepo;
use crate::session::Session;

pub fn resolve_commit(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    reference: &str,
    commit: &[u8],
) -> Result<CommitId, Error> {
    if !commit.is_empty() {
        return CommitId::try_from_slice(commit).map_err(|_| Error::NotFound);
    }
    let name = if reference.is_empty() {
        "main"
    } else {
        reference
    };
    Ok(require_visible_ref(repo, state, session, name)?.target)
}

pub fn tree(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &crate::identity::ServerIdentity,
    etag_key: &[u8; 32],
    request: &ViewTreeRequest,
) -> Result<ViewTreeResponse, Error> {
    if !session.can_read() {
        return Err(Error::NotFound);
    }
    let commit = resolve_commit(repo, state, session, &request.reference, &request.commit)?;
    let keys = view_keys(state, session, identity)?;
    let view = replay_view(&repo.store, state, &keys, session.principal, commit)?;
    let entries = view
        .entries
        .iter()
        .map(|entry| TreePath {
            path: entry.path.clone(),
            file_id: entry.file_id.as_bytes().to_vec(),
            mode: entry.mode,
            scope_id: view
                .scopes
                .get(&entry.path)
                .map(|scope| scope.as_bytes().to_vec())
                .unwrap_or_default(),
        })
        .collect::<Vec<_>>();
    let body = serde_json::to_vec(&entries.iter().map(|item| &item.path).collect::<Vec<_>>())?;
    Ok(ViewTreeResponse {
        commit: commit.as_bytes().to_vec(),
        entries,
        etag: etag(etag_key, session.principal, "tree", &body),
        principal_id: session.principal.as_bytes().to_vec(),
    })
}

pub fn file(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &crate::identity::ServerIdentity,
    etag_key: &[u8; 32],
    request: &ViewFileRequest,
) -> Result<ViewFileResponse, Error> {
    if !session.can_read() {
        return Err(Error::NotFound);
    }
    validate_path(&request.path).map_err(|_| Error::NotFound)?;
    let commit = resolve_commit(repo, state, session, &request.reference, &request.commit)?;
    let keys = view_keys(state, session, identity)?;
    let view = replay_view(&repo.store, state, &keys, session.principal, commit)?;
    let entry = view
        .entries
        .iter()
        .find(|entry| entry.path == request.path)
        .ok_or(Error::NotFound)?;
    let scope = view
        .scopes
        .get(&entry.path)
        .copied()
        .ok_or(Error::NotFound)?;
    let scope_keys = keys.get(&scope).ok_or(Error::NotFound)?;
    let blob = *entry.blob_refs.first().ok_or(Error::NotFound)?;
    let contents = get_blob(&repo.store, scope, scope_keys, blob).map_err(|_| Error::NotFound)?;
    Ok(ViewFileResponse {
        path: request.path.clone(),
        etag: etag(etag_key, session.principal, &request.path, &contents),
        contents,
        mode: entry.mode,
    })
}

pub fn log(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &crate::identity::ServerIdentity,
    etag_key: &[u8; 32],
    request: &ViewLogRequest,
) -> Result<ViewLogResponse, Error> {
    if !session.can_read() {
        return Err(Error::NotFound);
    }
    let commit = resolve_commit(repo, state, session, &request.reference, &[])?;
    let keys = view_keys(state, session, identity)?;
    let mut entries = Vec::new();
    for id in log_walk(&repo.store, state, commit)? {
        let item = load_commit(&repo.store, state, id)?;
        if !request.path.is_empty() {
            let view = replay_view(&repo.store, state, &keys, session.principal, id)?;
            if !view.entries.iter().any(|entry| entry.path == request.path) {
                continue;
            }
        } else if !atlas_repo::view::commit_visible(&repo.store, &keys, id, state)? {
            continue;
        }
        entries.push(LogRecord {
            commit: id.as_bytes().to_vec(),
            change_id: item.change_id.as_bytes().to_vec(),
            author: item.author.as_bytes().to_vec(),
            time: item.time,
            message: item.message,
        });
    }
    let cursor = request.cursor.parse().unwrap_or(0usize);
    let limit = if request.limit == 0 {
        50
    } else {
        request.limit as usize
    };
    let end = (cursor + limit).min(entries.len());
    let page = entries[cursor.min(entries.len())..end].to_vec();
    let next = if end < entries.len() {
        end.to_string()
    } else {
        String::new()
    };
    let body = serde_json::to_vec(
        &page
            .iter()
            .map(|item| hex::encode(&item.commit))
            .collect::<Vec<_>>(),
    )?;
    Ok(ViewLogResponse {
        entries: page,
        next_cursor: next,
        etag: etag(etag_key, session.principal, "log", &body),
    })
}

pub fn diff(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &crate::identity::ServerIdentity,
    etag_key: &[u8; 32],
    request: &ViewDiffRequest,
) -> Result<ViewDiffResponse, Error> {
    let to = if request.to.is_empty() {
        resolve_commit(repo, state, session, &request.reference, &[])?
    } else {
        CommitId::try_from_slice(&request.to).map_err(|_| Error::NotFound)?
    };
    let from = if request.from.is_empty() {
        load_commit(&repo.store, state, to)?
            .parents
            .first()
            .copied()
    } else {
        Some(CommitId::try_from_slice(&request.from).map_err(|_| Error::NotFound)?)
    };
    let text = diff_commits(repo, state, session, identity, from, to)?;
    Ok(ViewDiffResponse {
        etag: etag(etag_key, session.principal, "diff", text.as_bytes()),
        diff: text,
    })
}

pub fn compare(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &crate::identity::ServerIdentity,
    etag_key: &[u8; 32],
    request: &ViewCompareRequest,
) -> Result<ViewCompareResponse, Error> {
    let left = resolve_commit(repo, state, session, &request.left, &[])?;
    let right = resolve_commit(repo, state, session, &request.right, &[])?;
    let text = diff_commits(repo, state, session, identity, Some(left), right)?;
    Ok(ViewCompareResponse {
        etag: etag(etag_key, session.principal, "compare", text.as_bytes()),
        diff: text,
    })
}

pub fn blame(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &crate::identity::ServerIdentity,
    etag_key: &[u8; 32],
    request: &ViewBlameRequest,
) -> Result<ViewBlameResponse, Error> {
    validate_path(&request.path).map_err(|_| Error::NotFound)?;
    let commit = resolve_commit(repo, state, session, &request.reference, &request.commit)?;
    let keys = view_keys(state, session, identity)?;
    let view = replay_view(&repo.store, state, &keys, session.principal, commit)?;
    let entry = view
        .entries
        .iter()
        .find(|entry| entry.path == request.path)
        .ok_or(Error::NotFound)?;
    let file_id = entry.file_id;
    let mut history = first_parent_chain(&repo.store, state, Some(commit))?;
    history.reverse();
    let mut previous = Vec::new();
    let mut lines_out = Vec::new();
    for id in history {
        let current = load_commit(&repo.store, state, id)?;
        let current_view = replay_view(&repo.store, state, &keys, session.principal, id)?;
        let Some(current_entry) = current_view
            .entries
            .iter()
            .find(|item| item.file_id == file_id)
        else {
            previous.clear();
            continue;
        };
        let scope = current_view
            .scopes
            .get(&current_entry.path)
            .copied()
            .ok_or(Error::NotFound)?;
        let Some(scope_keys) = keys.get(&scope) else {
            continue;
        };
        let blob = *current_entry.blob_refs.first().ok_or(Error::NotFound)?;
        let bytes = get_blob(&repo.store, scope, scope_keys, blob).unwrap_or_default();
        let text = String::from_utf8_lossy(&bytes);
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        if lines != previous {
            lines_out = lines
                .iter()
                .enumerate()
                .map(|(index, line)| BlameRecord {
                    commit: id.as_bytes().to_vec(),
                    change_id: current.change_id.as_bytes().to_vec(),
                    line: (index + 1) as u32,
                    text: line.clone(),
                })
                .collect();
            previous = lines;
        }
    }
    let body = serde_json::to_vec(&lines_out.iter().map(|line| &line.text).collect::<Vec<_>>())?;
    Ok(ViewBlameResponse {
        lines: lines_out,
        etag: etag(etag_key, session.principal, "blame", &body),
    })
}

fn diff_commits(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &crate::identity::ServerIdentity,
    from: Option<CommitId>,
    to: CommitId,
) -> Result<String, Error> {
    let keys = view_keys(state, session, identity)?;
    let after = replay_view(&repo.store, state, &keys, session.principal, to)?;
    let before = match from {
        Some(id) => replay_view(&repo.store, state, &keys, session.principal, id)?,
        None => atlas_repo::view::ViewTree::default(),
    };
    let mut out = String::new();
    for change in tree_changes(&before.entries, &after.entries) {
        let old = file_bytes(repo, &keys, &before, &change.path);
        let new = file_bytes(repo, &keys, &after, &change.path);
        out.push_str(&unified_file_diff(
            &change.path,
            old.as_deref(),
            new.as_deref(),
        ));
    }
    Ok(out)
}

fn file_bytes(
    repo: &HostedRepo,
    keys: &std::collections::BTreeMap<atlas_core::ScopeId, atlas_repo::seal::ScopeKeys>,
    view: &atlas_repo::view::ViewTree,
    path: &str,
) -> Option<Vec<u8>> {
    let entry = view.entries.iter().find(|entry| entry.path == path)?;
    let scope = view.scopes.get(path)?;
    let scope_keys = keys.get(scope)?;
    let blob = *entry.blob_refs.first()?;
    get_blob(&repo.store, *scope, scope_keys, blob).ok()
}
