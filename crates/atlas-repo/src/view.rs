use std::collections::BTreeMap;

use atlas_accesslog::{AccessState, CUT_FROM_HERE, CUT_SQUASH};
use atlas_core::{CommitId, Conflict, PrincipalId, ScopeId, TreeEntry, decode_tree, encode_tree};
use atlas_store::{Index, ObjectStore};
use serde::{Deserialize, Serialize};

use crate::conflict::{apply_layer_conflicts, decode_conflicts, encode_conflicts};
use crate::error::Error;
use crate::history::is_ancestor;
use crate::seal::{ScopeKeys, open_layer};
use crate::tree::apply_ops;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ViewTree {
    pub entries: Vec<TreeEntry>,
    pub scopes: BTreeMap<String, ScopeId>,
    pub conflicts: BTreeMap<String, Conflict>,
    pub conflict_seals: BTreeMap<String, ScopeId>,
}

#[derive(Serialize, Deserialize)]
struct ScopeMap(BTreeMap<String, String>);

pub fn load_commit(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    id: CommitId,
) -> Result<atlas_core::Commit, Error> {
    let commit = store.get_commit(id)?;
    if atlas_core::commit_id(&commit)? != id {
        return Err(Error::BadSignature);
    }
    let signature = commit
        .signature
        .as_deref()
        .ok_or(Error::BadSignature)
        .and_then(|bytes| {
            atlas_crypto::Signature::try_from_slice(bytes).map_err(|_| Error::BadSignature)
        })?;
    let key = access.verifying_key(commit.author)?;
    atlas_crypto::verify(&key, id.as_bytes(), &signature).map_err(|_| Error::BadSignature)?;
    Ok(commit)
}

pub fn replay_view(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    principal: PrincipalId,
    id: CommitId,
) -> Result<ViewTree, Error> {
    let mut chain = Vec::new();
    let mut current = Some(id);
    while let Some(commit_id) = current {
        chain.push(commit_id);
        current = load_commit(store, access, commit_id)?
            .parents
            .first()
            .copied();
    }
    let mut view = ViewTree::default();
    for commit_id in chain.into_iter().rev() {
        let commit = load_commit(store, access, commit_id)?;
        let opened = open_commit_layers(store, access, keys, &commit)?;
        apply_opened_layers(&mut view, &opened)?;
        apply_history_cuts(store, access, keys, principal, commit_id, &mut view)?;
    }
    Ok(view)
}

pub fn view_at(
    store: &ObjectStore,
    index: &Index,
    access: &atlas_accesslog::AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    principal: PrincipalId,
    id: CommitId,
) -> Result<ViewTree, Error> {
    if let Some(view) = cached_view(index, principal, id)? {
        return Ok(view);
    }
    let mut missing = Vec::new();
    let mut current = Some(id);
    let mut view = ViewTree::default();
    while let Some(commit_id) = current {
        if let Some(cached) = cached_view(index, principal, commit_id)? {
            view = cached;
            break;
        }
        missing.push(commit_id);
        current = load_commit(store, access, commit_id)?
            .parents
            .first()
            .copied();
    }
    for commit_id in missing.into_iter().rev() {
        let commit = load_commit(store, access, commit_id)?;
        let opened = open_commit_layers(store, access, keys, &commit)?;
        apply_opened_layers(&mut view, &opened)?;
        apply_history_cuts(store, access, keys, principal, commit_id, &mut view)?;
        cache_view(index, principal, commit_id, &view)?;
    }
    Ok(view)
}

fn cached_view(
    index: &Index,
    principal: PrincipalId,
    id: CommitId,
) -> Result<Option<ViewTree>, Error> {
    let Some((tree, scopes, conflicts)) =
        index.get_view_cache(&principal.to_string(), &id.to_string())?
    else {
        return Ok(None);
    };
    let (conflicts, conflict_seals) = decode_conflicts(&conflicts)?;
    Ok(Some(ViewTree {
        entries: decode_tree(&tree)?,
        scopes: decode_scopes(&scopes)?,
        conflicts,
        conflict_seals,
    }))
}

pub fn commit_visible(
    store: &ObjectStore,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    id: CommitId,
    access: &atlas_accesslog::AccessState,
) -> Result<bool, Error> {
    let commit = load_commit(store, access, id)?;
    if commit.layers.is_empty() {
        return Ok(true);
    }
    for layer_ref in &commit.layers {
        let scope_id = access.effective_scope(layer_ref.commitment, layer_ref.scope_id);
        if keys.contains_key(&scope_id) || keys.contains_key(&layer_ref.scope_id) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn open_commit_layers(
    store: &ObjectStore,
    access: &AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    commit: &atlas_core::Commit,
) -> Result<Vec<(ScopeId, atlas_core::Commitment, atlas_core::LayerPlain)>, Error> {
    let mut opened = Vec::new();
    for layer_ref in &commit.layers {
        if access
            .scopes
            .get(&layer_ref.scope_id)
            .is_some_and(|scope| scope.deleted)
        {
            continue;
        }
        let scope_id = access.effective_scope(layer_ref.commitment, layer_ref.scope_id);
        if access
            .scopes
            .get(&scope_id)
            .is_some_and(|scope| scope.deleted)
        {
            continue;
        }
        let Some(scope_keys) = keys
            .get(&scope_id)
            .or_else(|| keys.get(&layer_ref.scope_id))
        else {
            continue;
        };
        if !store.has_layer(layer_ref.commitment)? {
            return Err(Error::Verify(format!(
                "missing layer {}",
                layer_ref.commitment
            )));
        }
        let sealed = store.get_layer(layer_ref.commitment)?;
        if scope_keys.epoch_key_for(sealed.epoch).is_none() {
            continue;
        }
        let layer = open_layer(store, scope_keys, layer_ref.commitment)?;
        opened.push((scope_id, layer_ref.commitment, layer));
    }
    Ok(opened)
}

fn apply_history_cuts(
    store: &ObjectStore,
    access: &AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    principal: PrincipalId,
    id: CommitId,
    view: &mut ViewTree,
) -> Result<(), Error> {
    for cut in &access.history_cuts {
        if cut.mode != CUT_FROM_HERE && cut.mode != CUT_SQUASH {
            continue;
        }
        if access.has_grant(cut.scope_id, principal) {
            continue;
        }
        if !keys.contains_key(&cut.scope_id) {
            continue;
        }
        if id != cut.commit_id && !is_ancestor(store, access, cut.commit_id, id)? {
            strip_scope(view, cut.scope_id);
            continue;
        }
        if id == cut.commit_id {
            let snapshot = scope_snapshot(store, access, keys, cut.commit_id, cut.scope_id)?;
            strip_scope(view, cut.scope_id);
            for entry in snapshot {
                view.scopes.insert(entry.path.clone(), cut.scope_id);
                view.entries.retain(|existing| existing.path != entry.path);
                view.entries.push(entry);
            }
            view.entries.sort_by(|a, b| a.path.cmp(&b.path));
        }
    }
    Ok(())
}

fn strip_scope(view: &mut ViewTree, scope_id: ScopeId) {
    let paths: Vec<_> = view
        .scopes
        .iter()
        .filter(|(_, scope)| **scope == scope_id)
        .map(|(path, _)| path.clone())
        .collect();
    for path in paths {
        view.scopes.remove(&path);
        view.entries.retain(|entry| entry.path != path);
        view.conflicts.remove(&path);
        view.conflict_seals.remove(&path);
    }
}

fn scope_snapshot(
    store: &ObjectStore,
    access: &AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    commit_id: CommitId,
    scope_id: ScopeId,
) -> Result<Vec<TreeEntry>, Error> {
    let mut view = ViewTree::default();
    let mut chain = crate::history::first_parent_chain(store, access, Some(commit_id))?;
    chain.reverse();
    for id in chain {
        let commit = load_commit(store, access, id)?;
        let opened = open_commit_layers(store, access, keys, &commit)?;
        let scoped: Vec<_> = opened
            .into_iter()
            .filter(|(scope, _, _)| *scope == scope_id)
            .collect();
        apply_opened_layers(&mut view, &scoped)?;
    }
    Ok(view
        .entries
        .into_iter()
        .filter(|entry| view.scopes.get(&entry.path) == Some(&scope_id))
        .collect())
}

pub fn apply_opened_layers(
    view: &mut ViewTree,
    opened: &[(ScopeId, atlas_core::Commitment, atlas_core::LayerPlain)],
) -> Result<(), Error> {
    for rank in 0..4 {
        for (scope_id, _, layer) in opened {
            let ops: Vec<_> = layer
                .ops
                .iter()
                .filter(|op| op_rank(op) == rank)
                .cloned()
                .collect();
            if ops.is_empty() {
                continue;
            }
            view.entries = apply_ops(&view.entries, &ops)?;
            apply_scope_map(&mut view.scopes, *scope_id, &ops);
            apply_layer_conflicts(view, *scope_id, &ops, &[]);
        }
    }
    for (scope_id, _, layer) in opened {
        apply_layer_conflicts(view, *scope_id, &[], &layer.conflicts);
    }
    Ok(())
}

fn op_rank(op: &atlas_core::Op) -> u8 {
    match op {
        atlas_core::Op::Delete { .. } => 0,
        atlas_core::Op::Rename { .. } => 1,
        atlas_core::Op::Put { .. } => 2,
        atlas_core::Op::SetMode { .. } => 3,
    }
}

fn apply_scope_map(
    scopes: &mut BTreeMap<String, ScopeId>,
    scope_id: ScopeId,
    ops: &[atlas_core::Op],
) {
    for op in ops {
        match op {
            atlas_core::Op::Put { path, .. } | atlas_core::Op::SetMode { path, .. } => {
                scopes.insert(path.clone(), scope_id);
            }
            atlas_core::Op::Delete { path } => {
                scopes.remove(path);
            }
            atlas_core::Op::Rename { from, to, .. } => {
                scopes.remove(from);
                scopes.insert(to.clone(), scope_id);
            }
        }
    }
}

fn cache_view(
    index: &Index,
    principal: PrincipalId,
    id: CommitId,
    view: &ViewTree,
) -> Result<(), Error> {
    let tree = encode_tree(&view.entries)?;
    let scopes = encode_scopes(&view.scopes)?;
    let conflicts = encode_conflicts(&view.conflicts, &view.conflict_seals)?;
    index.put_view_cache(
        &principal.to_string(),
        &id.to_string(),
        &tree,
        &scopes,
        &conflicts,
    )?;
    Ok(())
}

fn encode_scopes(scopes: &BTreeMap<String, ScopeId>) -> Result<String, Error> {
    let mapped = scopes
        .iter()
        .map(|(path, scope)| (path.clone(), scope.to_string()))
        .collect();
    Ok(serde_json::to_string(&ScopeMap(mapped))?)
}

fn decode_scopes(text: &str) -> Result<BTreeMap<String, ScopeId>, Error> {
    let ScopeMap(mapped) = serde_json::from_str(text)?;
    let mut scopes = BTreeMap::new();
    for (path, hex) in mapped {
        let bytes = hex::decode(&hex).map_err(|_| Error::Message("invalid scope id".into()))?;
        scopes.insert(path, ScopeId::try_from_slice(&bytes)?);
    }
    Ok(scopes)
}
