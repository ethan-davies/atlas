use std::collections::BTreeSet;

use atlas_accesslog::AccessState;
use atlas_api::{BlobRecord, FetchResponse, LayerRecord};
use atlas_core::{BlobId, CommitId};
use atlas_crypto::wrapping_keys;
use atlas_repo::history::ancestors;
use atlas_repo::lifecycle::layer_blobs;
use atlas_repo::seal::open_layer;

use crate::access::can_read_scope;
use crate::error::Error;
use crate::identity::ServerIdentity;
use crate::refs::visible_refs;
use crate::repo::HostedRepo;
use crate::session::Session;

pub fn fetch(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &ServerIdentity,
    wants: &[Vec<u8>],
    haves: &[Vec<u8>],
    blobs: &[Vec<u8>],
) -> Result<FetchResponse, Error> {
    if !session.can_read() {
        return Err(Error::Unauthorized);
    }
    let visible = visible_refs(repo, state, session)?;
    let mut visible_roots = Vec::new();
    for item in &visible {
        let reference = atlas_core::Ref::decode(&item.reference)?;
        visible_roots.push(reference.target);
    }
    let reachable = reachable_commits(repo, state, &visible_roots)?;

    let mut roots = Vec::new();
    if wants.is_empty() {
        roots.extend(visible_roots);
    } else {
        for want in wants {
            let id = CommitId::try_from_slice(want).map_err(|_| Error::NotFound)?;
            if !reachable.contains(&id) {
                return Err(Error::NotFound);
            }
            roots.push(id);
        }
    }
    let have_set: BTreeSet<_> = haves
        .iter()
        .filter_map(|id| CommitId::try_from_slice(id).ok())
        .collect();

    let mut commits = Vec::new();
    let mut layers = Vec::new();
    let mut seen_layers = BTreeSet::new();
    for root in roots {
        if !repo.store.has_commit(root)? {
            return Err(Error::NotFound);
        }
        for id in ancestors(&repo.store, state, root)? {
            if have_set.contains(&id) {
                continue;
            }
            let commit = atlas_repo::view::load_commit(&repo.store, state, id)?;
            commits.push(commit.encode()?);
            for layer_ref in &commit.layers {
                if !seen_layers.insert(layer_ref.commitment) {
                    continue;
                }
                if !repo.store.has_layer(layer_ref.commitment)? {
                    continue;
                }
                let scope = state.effective_scope(layer_ref.commitment, layer_ref.scope_id);
                if !can_read_scope(state, session, scope)
                    && !can_read_scope(state, session, layer_ref.scope_id)
                {
                    continue;
                }
                let sealed = repo.store.get_layer(layer_ref.commitment)?;
                layers.push(LayerRecord {
                    commitment: layer_ref.commitment.as_bytes().to_vec(),
                    data: sealed.encode()?,
                });
            }
        }
    }

    let hidden_blobs = hidden_blob_ids(repo, state, session, identity, &reachable)?;
    let mut blob_records = Vec::new();
    for blob in blobs {
        let id = BlobId::try_from_slice(blob).map_err(|_| Error::NotFound)?;
        if hidden_blobs.contains(&id) || !repo.store.has_blob(id)? {
            return Err(Error::NotFound);
        }
        blob_records.push(BlobRecord {
            id: id.as_bytes().to_vec(),
            data: repo.store.get_blob(id)?,
        });
    }

    let secrets = if can_read_scope(
        state,
        session,
        state
            .scope_by_label("meta")
            .map(|scope| scope.id)
            .unwrap_or(atlas_core::ScopeId::from_bytes([0u8; 16])),
    ) {
        repo.secrets()?.unwrap_or_default()
    } else {
        Vec::new()
    };

    let fetched = crate::pull::fetch_pulls(repo, state, session)?;
    Ok(FetchResponse {
        commits,
        layers,
        blobs: blob_records,
        access_log: repo.access_bytes()?,
        policy: repo.policy_bytes(state).unwrap_or_default(),
        secrets,
        pulls: fetched.pulls,
        comments: fetched.comments,
    })
}

fn reachable_commits(
    repo: &HostedRepo,
    state: &AccessState,
    roots: &[CommitId],
) -> Result<BTreeSet<CommitId>, Error> {
    let mut reachable = BTreeSet::new();
    for root in roots {
        if !repo.store.has_commit(*root)? {
            continue;
        }
        reachable.extend(ancestors(&repo.store, state, *root)?);
    }
    Ok(reachable)
}

fn hidden_blob_ids(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &ServerIdentity,
    reachable: &BTreeSet<CommitId>,
) -> Result<BTreeSet<BlobId>, Error> {
    let keys = server_keys(state, identity)?;
    let mut blobs = BTreeSet::new();
    for id in reachable {
        let commit = atlas_repo::view::load_commit(&repo.store, state, *id)?;
        for layer_ref in &commit.layers {
            if !repo.store.has_layer(layer_ref.commitment)? {
                continue;
            }
            let scope = state.effective_scope(layer_ref.commitment, layer_ref.scope_id);
            if can_read_scope(state, session, scope)
                || can_read_scope(state, session, layer_ref.scope_id)
            {
                continue;
            }
            let sealed = repo.store.get_layer(layer_ref.commitment)?;
            let Some(scope_keys) = keys.get(&scope).or_else(|| keys.get(&sealed.scope_id)) else {
                continue;
            };
            if scope_keys.epoch_key_for(sealed.epoch).is_none() {
                continue;
            }
            let plain = open_layer(&repo.store, scope_keys, layer_ref.commitment)?;
            blobs.extend(layer_blobs(&plain));
        }
    }
    Ok(blobs)
}

fn server_keys(
    state: &AccessState,
    identity: &ServerIdentity,
) -> Result<std::collections::BTreeMap<atlas_core::ScopeId, atlas_repo::seal::ScopeKeys>, Error> {
    let (wrapping, _) = wrapping_keys(&identity.secret)?;
    Ok(atlas_repo::access::unwrap_scope_keys(
        state,
        identity.record.id,
        &wrapping,
    )?)
}
