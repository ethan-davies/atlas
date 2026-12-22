use std::collections::BTreeMap;

use atlas_core::{CommitId, Conflict, PrincipalId, ScopeId, TreeEntry, decode_tree, encode_tree};
use atlas_store::{Index, ObjectStore};
use serde::{Deserialize, Serialize};

use crate::conflict::{apply_layer_conflicts, decode_conflicts, encode_conflicts};
use crate::error::Error;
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

pub fn view_at(
    store: &ObjectStore,
    index: &Index,
    access: &atlas_accesslog::AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    principal: PrincipalId,
    id: CommitId,
) -> Result<ViewTree, Error> {
    if let Some((tree, scopes, conflicts)) =
        index.get_view_cache(&principal.to_string(), &id.to_string())?
    {
        let (conflicts, conflict_seals) = decode_conflicts(&conflicts)?;
        return Ok(ViewTree {
            entries: decode_tree(&tree)?,
            scopes: decode_scopes(&scopes)?,
            conflicts,
            conflict_seals,
        });
    }
    let commit = load_commit(store, access, id)?;
    let mut view = match commit.parents.first().copied() {
        Some(parent) => view_at(store, index, access, keys, principal, parent)?,
        None => ViewTree::default(),
    };
    let opened = open_commit_layers(store, keys, &commit)?;
    apply_opened_layers(&mut view, &opened)?;
    cache_view(index, principal, id, &view)?;
    Ok(view)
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
        if keys.contains_key(&layer_ref.scope_id) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn open_commit_layers(
    store: &ObjectStore,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    commit: &atlas_core::Commit,
) -> Result<Vec<(ScopeId, atlas_core::Commitment, atlas_core::LayerPlain)>, Error> {
    let mut opened = Vec::new();
    for layer_ref in &commit.layers {
        if !store.has_layer(layer_ref.commitment)? {
            return Err(Error::Verify(format!(
                "missing layer {}",
                layer_ref.commitment
            )));
        }
        let Some(scope_keys) = keys.get(&layer_ref.scope_id) else {
            continue;
        };
        let layer = open_layer(store, scope_keys, layer_ref.commitment)?;
        opened.push((layer_ref.scope_id, layer_ref.commitment, layer));
    }
    Ok(opened)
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
