use std::collections::{BTreeMap, BTreeSet};

use atlas_core::{
    ChangeId, Commit, CommitId, Conflict, FORMAT_VERSION, LayerPlain, LayerRef, ScopeId, TreeEntry,
    blob_id, commit_id,
};
use atlas_crypto::{SigningSecret, sign};
use atlas_policy::Policy;
use atlas_store::ObjectStore;

use crate::access::resolve_scope;
use crate::deps::{check_layer_taint, deps_for_ops, writers_at};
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
    previous: Option<&ViewTree>,
) -> Result<ViewTree, Error> {
    let mut entries = Vec::new();
    let mut scopes = BTreeMap::new();
    for file in files {
        let previous_entry = previous.and_then(|view| {
            view.entries
                .iter()
                .find(|entry| entry.file_id == file.file_id)
        });
        let previous_scope = previous_entry
            .and_then(|entry| previous.and_then(|view| view.scopes.get(&entry.path).copied()));
        let unchanged = previous_entry
            .zip(previous_scope)
            .filter(|(entry, scope_id)| {
                keys.get(scope_id).is_some_and(|scope_keys| {
                    entry.mode == file.mode
                        && entry.blob_refs == vec![blob_id(&scope_keys.blob_id_key, &file.bytes)]
                })
            });
        let scope_id = if let Some((_, scope_id)) = unchanged {
            scope_id
        } else {
            resolve_scope(access, &policy.classify(&file.path)?.scope)?
        };
        let scope_keys = keys.get(&scope_id).ok_or_else(|| {
            Error::ScopeUnreadable(
                access
                    .scope(scope_id)
                    .map(|s| s.label.clone())
                    .unwrap_or_else(|_| scope_id.to_string()),
            )
        })?;
        let blob = if let Some((entry, _)) = unchanged {
            entry.blob_refs[0]
        } else if persist_blobs {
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
    Ok(ViewTree {
        entries,
        scopes,
        conflicts: BTreeMap::new(),
        conflict_seals: BTreeMap::new(),
    })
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
        let before = parent
            .entries
            .iter()
            .find(|entry| entry.file_id == file.file_id);
        let after = next
            .entries
            .iter()
            .find(|entry| entry.file_id == file.file_id);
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
    pub parents: Vec<CommitId>,
    pub parent_view: &'a ViewTree,
    pub next_view: &'a ViewTree,
    pub message: String,
    pub reuse: Option<&'a BTreeMap<ScopeId, LayerRef>>,
    pub time: Option<i64>,
    pub allow_empty: bool,
    pub provenance: Option<atlas_core::Provenance>,
}

pub fn build_commit(input: CommitInput<'_>) -> Result<CommitId, Error> {
    let store = input.store;
    let access = input.access;
    let secret = input.secret;
    let mut commit = build_unsigned_commit(input)?;
    let id = commit_id(&commit)?;
    commit.signature = Some(sign(secret, id.as_bytes()).as_bytes().to_vec());
    let stored = store.put_commit(&commit)?;
    load_commit(store, access, stored)?;
    Ok(stored)
}

pub fn build_unsigned_commit(input: CommitInput<'_>) -> Result<Commit, Error> {
    let CommitInput {
        store,
        access,
        keys,
        policy,
        author,
        change_id,
        parents,
        parent_view,
        next_view,
        message,
        reuse,
        time,
        allow_empty,
        provenance,
        ..
    } = input;
    let writers = writers_at(store, access, keys, parents.first().copied())?;
    let paths: BTreeSet<_> = parent_view
        .scopes
        .keys()
        .chain(next_view.scopes.keys())
        .chain(parent_view.conflicts.keys())
        .chain(next_view.conflicts.keys())
        .chain(parent_view.conflict_seals.keys())
        .chain(next_view.conflict_seals.keys())
        .cloned()
        .collect();

    let mut touched = BTreeSet::new();
    for path in &paths {
        let before = parent_view.entries.iter().find(|entry| &entry.path == path);
        let after = next_view.entries.iter().find(|entry| &entry.path == path);
        if before == after
            && parent_view.scopes.get(path) == next_view.scopes.get(path)
            && parent_view.conflicts.get(path) == next_view.conflicts.get(path)
        {
            continue;
        }
        if let Some(scope) = parent_view.scopes.get(path) {
            touched.insert(*scope);
        }
        if let Some(scope) = next_view.scopes.get(path) {
            touched.insert(*scope);
        }
        if let Some(scope) = parent_view.conflict_seals.get(path) {
            touched.insert(*scope);
        }
        if let Some(scope) = next_view.conflict_seals.get(path) {
            touched.insert(*scope);
        }
    }
    for entry in &parent_view.entries {
        if next_view
            .entries
            .iter()
            .all(|next| next.file_id != entry.file_id)
            && let Some(scope) = parent_view.scopes.get(&entry.path)
        {
            touched.insert(*scope);
        }
    }

    let mut layers = Vec::new();
    for scope_id in touched {
        if let Some(existing) = reuse.and_then(|map| map.get(&scope_id)) {
            layers.push(existing.clone());
            continue;
        }
        let scope_keys = keys
            .get(&scope_id)
            .ok_or_else(|| Error::ScopeUnreadable(scope_id.to_string()))?;
        let before = scoped_entries(parent_view, scope_id);
        let after = scoped_entries(next_view, scope_id);
        let mut ops = ops_between(&before, &after);
        for path in parent_view.scopes.keys() {
            if parent_view.scopes.get(path) == Some(&scope_id)
                && next_view.scopes.get(path) != Some(&scope_id)
                && !ops.iter().any(|op| match op {
                    atlas_core::Op::Delete { path: deleted } => deleted == path,
                    atlas_core::Op::Rename { from, .. } => from == path,
                    _ => false,
                })
            {
                ops.push(atlas_core::Op::Delete { path: path.clone() });
            }
        }
        let conflicts = scoped_conflicts(next_view, scope_id);
        if ops.is_empty() && conflicts == scoped_conflicts(parent_view, scope_id) {
            continue;
        }
        check_layer_taint(access, &writers, scope_id, &ops, &before)?;
        let deps = deps_for_ops(&writers, &ops, &before);
        let layer = LayerPlain {
            version: FORMAT_VERSION,
            ops,
            deps,
            salt: random_salt()?,
            checkpoint: Some(after),
            note: None,
            conflicts,
        };
        let commitment = put_layer(store, scope_id, scope_keys, &layer)?;
        layers.push(LayerRef {
            scope_id,
            commitment,
        });
    }
    layers.sort_by_key(|layer| layer.scope_id);
    if layers.is_empty() && !allow_empty {
        return Err(Error::NothingToCommit);
    }

    Ok(Commit {
        version: FORMAT_VERSION,
        change_id,
        parents,
        layers,
        policy_ref: atlas_core::policy_ref(&policy.source),
        author,
        time: time.unwrap_or_else(unix_time),
        message,
        provenance,
        signature: None,
    })
}

pub fn scoped_entries(view: &ViewTree, scope_id: ScopeId) -> Vec<TreeEntry> {
    view.entries
        .iter()
        .filter(|entry| view.scopes.get(&entry.path) == Some(&scope_id))
        .cloned()
        .collect()
}

fn scoped_conflicts(view: &ViewTree, scope_id: ScopeId) -> Vec<Conflict> {
    let mut conflicts = Vec::new();
    for conflict in view.conflicts.values() {
        let seal = view
            .conflict_seals
            .get(&conflict.path)
            .copied()
            .or_else(|| view.scopes.get(&conflict.path).copied());
        let display = view.scopes.get(&conflict.path).copied();
        if seal == Some(scope_id) {
            let mut full = conflict.clone();
            full.hidden_side = false;
            conflicts.push(full);
        } else if display == Some(scope_id) && seal != display {
            let mut hidden = conflict.clone();
            hidden.hidden_side = true;
            hidden.sides.truncate(1);
            conflicts.push(hidden);
        }
    }
    conflicts
}
