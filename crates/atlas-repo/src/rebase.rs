use std::collections::BTreeMap;

use atlas_core::{CommitId, LayerRef, ScopeId};

use crate::commit::{CommitInput, build_commit, scoped_entries};
use crate::error::Error;
use crate::history::{first_parent_chain, merge_base};
use crate::merge::merge_views;
use crate::repo::Repository;
use crate::view::{ViewTree, load_commit};

pub fn rebase_onto(repo: &mut Repository, upstream: CommitId) -> Result<CommitId, Error> {
    let head = repo
        .head_commit()?
        .ok_or_else(|| Error::Message("cannot rebase an empty branch".into()))?;
    if head == upstream {
        return Ok(head);
    }
    let base = merge_base(&repo.store, &repo.access.state, head, upstream)?
        .ok_or_else(|| Error::Message("no merge base for rebase".into()))?;
    if base == head {
        return Ok(upstream);
    }

    let mut chain = first_parent_chain(&repo.store, &repo.access.state, Some(head))?;
    chain.reverse();
    let start = chain
        .iter()
        .position(|id| *id == base)
        .ok_or_else(|| Error::Message("merge base is not on the current branch".into()))?;
    let to_replay = chain[start + 1..].to_vec();

    let mut new_parent = upstream;
    let mut new_parent_view = repo.view_tree(upstream)?;
    for old_id in to_replay {
        let old = load_commit(&repo.store, &repo.access.state, old_id)?;
        let old_parent = old.parents.first().copied();
        let old_parent_view = match old_parent {
            Some(id) => repo.view_tree(id)?,
            None => ViewTree::default(),
        };
        let old_view = repo.view_tree(old_id)?;
        let merged = merge_views(
            &repo.store,
            &repo.access.state,
            &repo.scope_keys,
            &old_parent_view,
            &new_parent_view,
            &old_view,
        )?;
        let reuse = reusable_layers(
            &old,
            &old_parent_view,
            &old_view,
            &new_parent_view,
            &merged.view,
        );
        let new_id = build_commit(CommitInput {
            store: &repo.store,
            access: &repo.access.state,
            keys: &repo.scope_keys,
            policy: &repo.policy,
            author: repo.keys_principal.id,
            secret: &repo.keys_principal.secret,
            change_id: old.change_id,
            parents: vec![new_parent],
            parent_view: &new_parent_view,
            next_view: &merged.view,
            message: old.message,
            reuse: Some(&reuse),
            time: None,
            allow_empty: false,
            provenance: repo.commit_provenance(),
        })?;
        new_parent = new_id;
        new_parent_view = merged.view;
    }
    Ok(new_parent)
}

fn reusable_layers(
    old: &atlas_core::Commit,
    old_parent_view: &ViewTree,
    old_view: &ViewTree,
    new_parent_view: &ViewTree,
    next_view: &ViewTree,
) -> BTreeMap<ScopeId, LayerRef> {
    let mut reuse = BTreeMap::new();
    for layer in &old.layers {
        let scope = layer.scope_id;
        if scoped_entries(old_parent_view, scope) == scoped_entries(new_parent_view, scope)
            && scoped_entries(old_view, scope) == scoped_entries(next_view, scope)
            && scoped_conflicts(old_view, scope) == scoped_conflicts(next_view, scope)
        {
            reuse.insert(scope, layer.clone());
        }
    }
    reuse
}

fn scoped_conflicts(view: &ViewTree, scope: ScopeId) -> Vec<atlas_core::Conflict> {
    view.conflicts
        .values()
        .filter(|conflict| {
            view.conflict_seals.get(&conflict.path) == Some(&scope)
                || view.scopes.get(&conflict.path) == Some(&scope)
        })
        .cloned()
        .collect()
}
