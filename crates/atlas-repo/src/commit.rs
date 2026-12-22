use std::collections::{BTreeMap, BTreeSet};

use atlas_core::{
    ChangeId, Commit, CommitId, FORMAT_VERSION, LayerPlain, LayerRef, ScopeId, TreeEntry, blob_id,
    commit_id,
};
use atlas_crypto::{SigningSecret, sign};
use atlas_policy::Policy;
use atlas_store::ObjectStore;

use crate::access::resolve_scope;
use crate::error::Error;
use crate::rand::{random_salt, unix_time};
use crate::scan::ScannedFile;
use crate::seal::{ScopeKeys, put_blob, put_layer};
use crate::tree::ops_between;
use crate::view::{ViewTree, load_commit};

pub fn view_from_scan(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    policy: &Policy,
    files: &[ScannedFile],
    persist_blobs: bool,
) -> Result<ViewTree, Error> {
    let mut entries = Vec::new();
    let mut scopes = BTreeMap::new();
    for file in files {
        let scope_id = resolve_scope(access, &policy.classify(&file.path)?.scope)?;
        let scope_keys = keys.get(&scope_id).ok_or_else(|| {
            Error::ScopeUnreadable(
                access
                    .scope(scope_id)
                    .map(|s| s.label.clone())
                    .unwrap_or_else(|_| scope_id.to_string()),
            )
        })?;
        let blob = if persist_blobs {
            put_blob(store, scope_id, scope_keys, &file.bytes)?
        } else {
            blob_id(&scope_keys.blob_id_key, &file.bytes)
        };
        entries.push(TreeEntry {
            path: file.path.clone(),
            file_id: file.file_id,
            blob_refs: vec![blob],
            mode: file.mode,
        });
        scopes.insert(file.path.clone(), scope_id);
    }
    Ok(ViewTree { entries, scopes })
}

pub fn apply_scope_override(
    store: &ObjectStore,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    parent: &ViewTree,
    next: &mut ViewTree,
    files: &[ScannedFile],
    scope_id: ScopeId,
) -> Result<(), Error> {
    let scope_keys = keys
        .get(&scope_id)
        .ok_or_else(|| Error::ScopeUnreadable(scope_id.to_string()))?;
    for file in files {
        let before = parent.entries.iter().find(|entry| entry.path == file.path);
        let after = next.entries.iter().find(|entry| entry.path == file.path);
        if before == after && parent.scopes.get(&file.path) == next.scopes.get(&file.path) {
            continue;
        }
        let blob = put_blob(store, scope_id, scope_keys, &file.bytes)?;
        if let Some(entry) = next
            .entries
            .iter_mut()
            .find(|entry| entry.path == file.path)
        {
            entry.blob_refs = vec![blob];
        }
        next.scopes.insert(file.path.clone(), scope_id);
    }
    Ok(())
}

pub struct CommitInput<'a> {
    pub store: &'a ObjectStore,
    pub access: &'a atlas_accesslog::AccessState,
    pub keys: &'a BTreeMap<ScopeId, ScopeKeys>,
    pub policy: &'a Policy,
    pub author: atlas_core::PrincipalId,
    pub secret: &'a SigningSecret,
    pub change_id: ChangeId,
    pub parent: Option<CommitId>,
    pub parent_view: &'a ViewTree,
    pub next_view: &'a ViewTree,
    pub message: String,
}

pub fn build_commit(input: CommitInput<'_>) -> Result<CommitId, Error> {
    let CommitInput {
        store,
        access,
        keys,
        policy,
        author,
        secret,
        change_id,
        parent,
        parent_view,
        next_view,
        message,
    } = input;
    let paths: BTreeSet<_> = parent_view
        .scopes
        .keys()
        .chain(next_view.scopes.keys())
        .cloned()
        .collect();

    let mut touched = BTreeSet::new();
    for path in &paths {
        let before = parent_view.entries.iter().find(|entry| &entry.path == path);
        let after = next_view.entries.iter().find(|entry| &entry.path == path);
        if before == after && parent_view.scopes.get(path) == next_view.scopes.get(path) {
            continue;
        }
        if let Some(scope) = parent_view.scopes.get(path) {
            touched.insert(*scope);
        }
        if let Some(scope) = next_view.scopes.get(path) {
            touched.insert(*scope);
        }
    }

    let mut layers = Vec::new();
    for scope_id in touched {
        let scope_keys = keys
            .get(&scope_id)
            .ok_or_else(|| Error::ScopeUnreadable(scope_id.to_string()))?;
        let before = scoped_entries(parent_view, scope_id);
        let after = scoped_entries(next_view, scope_id);
        let mut ops = ops_between(&before, &after);
        for path in parent_view.scopes.keys() {
            if parent_view.scopes.get(path) == Some(&scope_id)
                && next_view.scopes.get(path) != Some(&scope_id)
                && !ops.iter().any(
                    |op| matches!(op, atlas_core::Op::Delete { path: deleted } if deleted == path),
                )
            {
                ops.push(atlas_core::Op::Delete { path: path.clone() });
            }
        }
        ops.sort_by(|a, b| op_path(a).cmp(op_path(b)));
        if ops.is_empty() {
            continue;
        }
        let layer = LayerPlain {
            version: FORMAT_VERSION,
            ops,
            deps: vec![],
            salt: random_salt()?,
            checkpoint: Some(after),
            note: None,
        };
        let commitment = put_layer(store, scope_id, scope_keys, &layer)?;
        layers.push(LayerRef {
            scope_id,
            commitment,
        });
    }
    layers.sort_by_key(|layer| layer.scope_id);
    if layers.is_empty() {
        return Err(Error::NothingToCommit);
    }

    let mut commit = Commit {
        version: FORMAT_VERSION,
        change_id,
        parents: parent.into_iter().collect(),
        layers,
        policy_ref: atlas_core::policy_ref(&policy.source),
        author,
        time: unix_time(),
        message,
        provenance: None,
        signature: None,
    };
    let id = commit_id(&commit)?;
    commit.signature = Some(sign(secret, id.as_bytes()).as_bytes().to_vec());
    let stored = store.put_commit(&commit)?;
    load_commit(store, access, stored)?;
    Ok(stored)
}

fn scoped_entries(view: &ViewTree, scope_id: ScopeId) -> Vec<TreeEntry> {
    view.entries
        .iter()
        .filter(|entry| view.scopes.get(&entry.path) == Some(&scope_id))
        .cloned()
        .collect()
}

fn op_path(op: &atlas_core::Op) -> &str {
    match op {
        atlas_core::Op::Put { path, .. }
        | atlas_core::Op::Delete { path }
        | atlas_core::Op::SetMode { path, .. } => path,
        atlas_core::Op::Rename { to, .. } => to,
    }
}
