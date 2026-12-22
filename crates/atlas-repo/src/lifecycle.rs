use std::collections::{BTreeMap, BTreeSet};

use atlas_core::{BlobId, CommitId, Commitment, LayerPlain, Op, ScopeId};
use atlas_store::ObjectStore;

use crate::error::Error;
use crate::history::ancestors_from_roots;
use crate::seal::{
    ScopeKeys, get_blob, get_blob_rekeyed, open_layer, put_blob, put_blob_as, reseal_layer,
};
use crate::view::load_commit;

pub fn parse_cut(mode: &str) -> Result<u8, Error> {
    match mode {
        "full" => Ok(atlas_accesslog::CUT_FULL),
        "from-here" | "from_here" => Ok(atlas_accesslog::CUT_FROM_HERE),
        "squash" => Ok(atlas_accesslog::CUT_SQUASH),
        other => Err(Error::Message(format!("unknown history cut {other}"))),
    }
}

pub fn collect_commits(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    roots: &[CommitId],
) -> Result<Vec<CommitId>, Error> {
    ancestors_from_roots(store, access, roots)
}

pub fn layers_for_scope(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    commits: &[CommitId],
    scope_id: ScopeId,
) -> Result<Vec<(CommitId, Commitment)>, Error> {
    let mut layers = Vec::new();
    for id in commits {
        let commit = load_commit(store, access, *id)?;
        for layer in commit.layers {
            if layer.scope_id == scope_id {
                layers.push((*id, layer.commitment));
            }
        }
    }
    Ok(layers)
}

pub fn layer_blobs(layer: &LayerPlain) -> Vec<BlobId> {
    let mut blobs = BTreeSet::new();
    for op in &layer.ops {
        if let Op::Put { blob_refs, .. } = op {
            blobs.extend(blob_refs.iter().copied());
        }
    }
    for conflict in &layer.conflicts {
        if let Some(base) = &conflict.base {
            blobs.extend(base.blob_refs.iter().copied());
        }
        for side in &conflict.sides {
            blobs.extend(side.blob_refs.iter().copied());
        }
    }
    blobs.into_iter().collect()
}

pub fn read_scope_blob(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    scope_id: ScopeId,
    keys: &ScopeKeys,
    blob: BlobId,
) -> Result<Vec<u8>, Error> {
    if access.rekeyed_blobs.contains_key(&blob) {
        get_blob_rekeyed(store, scope_id, keys, blob)
    } else {
        get_blob(store, scope_id, keys, blob)
    }
}

pub fn reseal_scope_layer(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    from_scope: ScopeId,
    from_keys: &ScopeKeys,
    to_scope: ScopeId,
    to_keys: &ScopeKeys,
    commitment: Commitment,
) -> Result<Vec<BlobId>, Error> {
    let layer = open_layer(store, from_keys, commitment)?;
    let blobs = layer_blobs(&layer);
    for blob in &blobs {
        let plaintext = if access.blob_scope(*blob, from_scope) == to_scope {
            get_blob_rekeyed(store, to_scope, to_keys, *blob)?
        } else {
            read_scope_blob(store, access, from_scope, from_keys, *blob)?
        };
        put_blob_as(store, to_scope, to_keys, *blob, &plaintext)?;
    }
    reseal_layer(store, to_scope, to_keys, commitment, &layer)?;
    Ok(blobs)
}

pub struct LayerMove<'a> {
    pub store: &'a ObjectStore,
    pub access: &'a atlas_accesslog::AccessState,
    pub from_scope: ScopeId,
    pub from_keys: &'a ScopeKeys,
    pub to_scope: ScopeId,
    pub to_keys: &'a ScopeKeys,
}

pub fn rewrite_layer_for_scope(
    mv: &LayerMove<'_>,
    layer: &LayerPlain,
    keep: impl Fn(&str) -> bool,
) -> Result<Option<LayerPlain>, Error> {
    let mut ops = Vec::new();
    for op in &layer.ops {
        let path = op_path(op);
        if path.is_some_and(&keep) {
            ops.push(rewrite_op(mv, op)?);
        }
    }
    let mut conflicts = Vec::new();
    for conflict in &layer.conflicts {
        if keep(&conflict.path) {
            conflicts.push(conflict.clone());
        }
    }
    if ops.is_empty() && conflicts.is_empty() {
        return Ok(None);
    }
    Ok(Some(LayerPlain {
        version: layer.version,
        ops,
        deps: Vec::new(),
        salt: crate::rand::random_salt()?,
        checkpoint: None,
        note: layer.note.clone(),
        conflicts,
    }))
}

fn rewrite_op(mv: &LayerMove<'_>, op: &Op) -> Result<Op, Error> {
    match op {
        Op::Put {
            path,
            file_id,
            blob_refs,
            mode,
        } => {
            let mut rewritten = Vec::new();
            for blob in blob_refs {
                let plaintext =
                    read_scope_blob(mv.store, mv.access, mv.from_scope, mv.from_keys, *blob)?;
                rewritten.push(put_blob(mv.store, mv.to_scope, mv.to_keys, &plaintext)?);
            }
            Ok(Op::Put {
                path: path.clone(),
                file_id: *file_id,
                blob_refs: rewritten,
                mode: *mode,
            })
        }
        other => Ok(other.clone()),
    }
}

fn op_path(op: &Op) -> Option<&str> {
    match op {
        Op::Put { path, .. } | Op::Delete { path } | Op::SetMode { path, .. } => Some(path),
        Op::Rename { to, .. } => Some(to),
    }
}

pub fn current_grants(
    scope: &atlas_accesslog::ScopeState,
) -> BTreeMap<(u8, Vec<u8>), atlas_accesslog::GrantState> {
    let mut grants = BTreeMap::new();
    for grant in &scope.grants {
        if grant.epoch == scope.epoch {
            grants.insert(
                (grant.recipient_kind, grant.recipient_id.clone()),
                grant.clone(),
            );
        }
    }
    grants
}

pub fn tip_uses_scope(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    principal: atlas_core::PrincipalId,
    index: &atlas_store::Index,
    scope_id: ScopeId,
) -> Result<bool, Error> {
    for (_, target) in index.list_refs()? {
        let Some(id) = target else {
            continue;
        };
        let view = crate::view::view_at(store, index, access, keys, principal, id)?;
        if view.scopes.values().any(|scope| *scope == scope_id) {
            return Ok(true);
        }
        let commit = load_commit(store, access, id)?;
        if commit.layers.iter().any(|layer| layer.scope_id == scope_id) {
            return Ok(true);
        }
    }
    Ok(false)
}
