use std::collections::{BTreeMap, BTreeSet};

use atlas_core::{Conflict, FileId, ScopeId, TreeEntry};
use atlas_diff::{MergeOutcome, merge_bytes};

use crate::conflict::{conflict_entry, side_from_entry};
use crate::deps::{audience, narrower};
use crate::error::Error;
use crate::seal::{ScopeKeys, get_blob, put_blob};
use crate::tree::{tree_map, tree_vec};
use crate::view::ViewTree;

pub struct MergeResult {
    pub view: ViewTree,
    pub conflicted: bool,
}

pub fn merge_views(
    store: &atlas_store::ObjectStore,
    access: &atlas_accesslog::AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    base: &ViewTree,
    ours: &ViewTree,
    theirs: &ViewTree,
) -> Result<MergeResult, Error> {
    let ids = file_ids(base, ours, theirs);
    let mut entries = BTreeMap::new();
    let mut scopes = BTreeMap::new();
    let mut conflicts = BTreeMap::new();
    let mut conflict_seals = BTreeMap::new();

    for file_id in ids {
        let base_entry = find_id(base, file_id);
        let ours_entry = find_id(ours, file_id);
        let theirs_entry = find_id(theirs, file_id);
        match merge_file(
            &MergeCtx {
                store,
                access,
                keys,
                base,
                ours,
                theirs,
            },
            base_entry,
            ours_entry,
            theirs_entry,
        )? {
            FileMerge::Absent => {}
            FileMerge::Present { entry, scope } => {
                scopes.insert(entry.path.clone(), scope);
                entries.insert(entry.path.clone(), entry);
            }
            FileMerge::Conflict {
                entry,
                scope,
                seal,
                conflict,
            } => {
                scopes.insert(entry.path.clone(), scope);
                conflict_seals.insert(entry.path.clone(), seal);
                conflicts.insert(entry.path.clone(), conflict);
                entries.insert(entry.path.clone(), entry);
            }
        }
    }

    reject_path_clashes(&entries)?;
    let conflicted = !conflicts.is_empty();
    Ok(MergeResult {
        view: ViewTree {
            entries: tree_vec(&entries),
            scopes,
            conflicts,
            conflict_seals,
        },
        conflicted,
    })
}

enum FileMerge {
    Absent,
    Present {
        entry: TreeEntry,
        scope: ScopeId,
    },
    Conflict {
        entry: TreeEntry,
        scope: ScopeId,
        seal: ScopeId,
        conflict: Conflict,
    },
}

struct MergeCtx<'a> {
    store: &'a atlas_store::ObjectStore,
    access: &'a atlas_accesslog::AccessState,
    keys: &'a BTreeMap<ScopeId, ScopeKeys>,
    base: &'a ViewTree,
    ours: &'a ViewTree,
    theirs: &'a ViewTree,
}

fn merge_file(
    ctx: &MergeCtx<'_>,
    base: Option<&TreeEntry>,
    ours: Option<&TreeEntry>,
    theirs: Option<&TreeEntry>,
) -> Result<FileMerge, Error> {
    if ours == theirs {
        return present(ours, ctx.ours);
    }
    if ours == base {
        return present(theirs, ctx.theirs);
    }
    if theirs == base {
        return present(ours, ctx.ours);
    }

    let ours_scope = ours.and_then(|entry| ctx.ours.scopes.get(&entry.path).copied());
    let theirs_scope = theirs.and_then(|entry| ctx.theirs.scopes.get(&entry.path).copied());
    let base_scope = base.and_then(|entry| ctx.base.scopes.get(&entry.path).copied());

    if let (Some(left), Some(right)) = (ours, theirs)
        && left.path == right.path
        && left.mode == right.mode
        && ours_scope == theirs_scope
        && let Some(scope) = ours_scope
    {
        let base_bytes = read_side(ctx.store, ctx.keys, ctx.base, base)?;
        let ours_bytes = read_side(ctx.store, ctx.keys, ctx.ours, ours)?;
        let theirs_bytes = read_side(ctx.store, ctx.keys, ctx.theirs, theirs)?;
        if let MergeOutcome::Clean(Some(bytes)) = merge_bytes(
            base_bytes.as_deref(),
            ours_bytes.as_deref(),
            theirs_bytes.as_deref(),
        ) {
            let keys_for_scope = ctx
                .keys
                .get(&scope)
                .ok_or_else(|| Error::ScopeUnreadable(scope.to_string()))?;
            let blob = put_blob(ctx.store, scope, keys_for_scope, &bytes)?;
            return Ok(FileMerge::Present {
                entry: TreeEntry {
                    path: left.path.clone(),
                    file_id: left.file_id,
                    blob_refs: vec![blob],
                    mode: left.mode,
                },
                scope,
            });
        }
    }

    conflict_merge(
        ctx,
        base,
        ours,
        theirs,
        base_scope,
        ours_scope,
        theirs_scope,
    )
}

fn conflict_merge(
    ctx: &MergeCtx<'_>,
    base: Option<&TreeEntry>,
    ours: Option<&TreeEntry>,
    theirs: Option<&TreeEntry>,
    base_scope: Option<ScopeId>,
    ours_scope: Option<ScopeId>,
    theirs_scope: Option<ScopeId>,
) -> Result<FileMerge, Error> {
    let access = ctx.access;
    let keys = ctx.keys;
    let visible = ours
        .or(theirs)
        .or(base)
        .ok_or_else(|| Error::Message("conflict is missing every side".into()))?;
    let scopes: Vec<ScopeId> = [ours_scope, theirs_scope, base_scope]
        .into_iter()
        .flatten()
        .collect();
    let seal_scope = pick_conflict_scope(access, keys, &scopes)?;
    let display_scope = ours_scope
        .or(base_scope)
        .or(theirs_scope)
        .unwrap_or(seal_scope);
    let path = ours
        .or(theirs)
        .map(|entry| entry.path.clone())
        .unwrap_or_else(|| visible.path.clone());
    let mut sides = Vec::new();
    if let Some(entry) = ours.or(base) {
        let scope = if ours.is_some() {
            ours_scope
        } else {
            base_scope
        }
        .ok_or_else(|| Error::Message(format!("missing scope for {}", entry.path)))?;
        sides.push(side_from_entry(entry, scope));
    }
    let theirs_readable = theirs_scope.is_none_or(|scope| keys.contains_key(&scope));
    if let Some(entry) = theirs
        && ours.map(|item| (&item.blob_refs, item.mode)) != Some((&entry.blob_refs, entry.mode))
        && theirs_readable
    {
        let scope = theirs_scope
            .ok_or_else(|| Error::Message(format!("missing scope for {}", entry.path)))?;
        sides.push(side_from_entry(entry, scope));
    }
    if sides.is_empty() {
        let scope = ours_scope
            .or(theirs_scope)
            .or(base_scope)
            .ok_or_else(|| Error::Message(format!("missing scope for {}", visible.path)))?;
        sides.push(side_from_entry(visible, scope));
    }
    let hidden = !theirs_readable || sides.iter().any(|side| !keys.contains_key(&side.scope));
    let base_side = match (base, base_scope) {
        (Some(entry), Some(scope)) => Some(side_from_entry(entry, scope)),
        _ => None,
    };
    let conflict = Conflict {
        path: path.clone(),
        file_id: visible.file_id,
        base: base_side,
        sides: sides.clone(),
        hidden_side: hidden,
    };
    Ok(FileMerge::Conflict {
        entry: conflict_entry(&path, visible.file_id, &sides[0]),
        scope: display_scope,
        seal: seal_scope,
        conflict,
    })
}

fn pick_conflict_scope(
    access: &atlas_accesslog::AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    scopes: &[ScopeId],
) -> Result<ScopeId, Error> {
    let mut chosen = None;
    for scope in scopes {
        if !keys.contains_key(scope) {
            continue;
        }
        chosen = Some(match chosen {
            None => *scope,
            Some(current) => {
                let current_aud = audience(access, current)?;
                let next_aud = audience(access, *scope)?;
                match narrower(&next_aud, &current_aud) {
                    Some(std::cmp::Ordering::Less) => *scope,
                    Some(_) => current,
                    None => {
                        return Err(Error::Message(
                            "cross-scope conflict requires a common narrower audience".into(),
                        ));
                    }
                }
            }
        });
    }
    chosen.ok_or_else(|| {
        Error::Message("merge requires keys for every scope that changed the same file".into())
    })
}

fn present(entry: Option<&TreeEntry>, view: &ViewTree) -> Result<FileMerge, Error> {
    match entry {
        None => Ok(FileMerge::Absent),
        Some(entry) => {
            let scope = view
                .scopes
                .get(&entry.path)
                .copied()
                .ok_or_else(|| Error::Message(format!("missing scope for {}", entry.path)))?;
            Ok(FileMerge::Present {
                entry: entry.clone(),
                scope,
            })
        }
    }
}

fn read_side(
    store: &atlas_store::ObjectStore,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    view: &ViewTree,
    entry: Option<&TreeEntry>,
) -> Result<Option<Vec<u8>>, Error> {
    let Some(entry) = entry else {
        return Ok(None);
    };
    let blob = entry
        .blob_refs
        .first()
        .copied()
        .ok_or_else(|| Error::Message(format!("missing blob for {}", entry.path)))?;
    let scope = view
        .scopes
        .get(&entry.path)
        .copied()
        .ok_or_else(|| Error::Message(format!("missing scope for {}", entry.path)))?;
    let scope_keys = keys
        .get(&scope)
        .ok_or_else(|| Error::ScopeUnreadable(scope.to_string()))?;
    Ok(Some(get_blob(store, scope, scope_keys, blob)?))
}

fn find_id(view: &ViewTree, file_id: FileId) -> Option<&TreeEntry> {
    view.entries.iter().find(|entry| entry.file_id == file_id)
}

fn file_ids(base: &ViewTree, ours: &ViewTree, theirs: &ViewTree) -> BTreeSet<FileId> {
    base.entries
        .iter()
        .chain(ours.entries.iter())
        .chain(theirs.entries.iter())
        .map(|entry| entry.file_id)
        .collect()
}

fn reject_path_clashes(entries: &BTreeMap<String, TreeEntry>) -> Result<(), Error> {
    let _ = tree_map(&tree_vec(entries));
    Ok(())
}
