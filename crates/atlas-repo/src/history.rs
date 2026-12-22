use std::collections::{BTreeMap, BTreeSet, VecDeque};

use atlas_core::{ChangeId, CommitId};
use atlas_store::ObjectStore;

use crate::error::Error;
use crate::view::load_commit;

pub fn parents(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    id: CommitId,
) -> Result<Vec<CommitId>, Error> {
    Ok(load_commit(store, access, id)?.parents)
}

pub fn ancestors_from_roots(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    roots: &[CommitId],
) -> Result<Vec<CommitId>, Error> {
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    for root in roots {
        for id in ancestors(store, access, *root)? {
            if seen.insert(id) {
                order.push(id);
            }
        }
    }
    Ok(order)
}

pub fn ancestors(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    id: CommitId,
) -> Result<Vec<CommitId>, Error> {
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    let mut stack = vec![id];
    while let Some(current) = stack.pop() {
        if !seen.insert(current) {
            continue;
        }
        order.push(current);
        for parent in parents(store, access, current)? {
            stack.push(parent);
        }
    }
    Ok(order)
}

pub fn is_ancestor(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    ancestor: CommitId,
    descendant: CommitId,
) -> Result<bool, Error> {
    if ancestor == descendant {
        return Ok(true);
    }
    Ok(ancestors(store, access, descendant)?.contains(&ancestor))
}

pub fn merge_base(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    left: CommitId,
    right: CommitId,
) -> Result<Option<CommitId>, Error> {
    let right_ancestors: BTreeSet<_> = ancestors(store, access, right)?.into_iter().collect();
    let mut queue = VecDeque::from([left]);
    let mut seen = BTreeSet::new();
    while let Some(current) = queue.pop_front() {
        if !seen.insert(current) {
            continue;
        }
        if right_ancestors.contains(&current) {
            return Ok(Some(current));
        }
        for parent in parents(store, access, current)? {
            queue.push_back(parent);
        }
    }
    Ok(None)
}

pub fn first_parent_chain(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    mut id: Option<CommitId>,
) -> Result<Vec<CommitId>, Error> {
    let mut chain = Vec::new();
    while let Some(current) = id {
        chain.push(current);
        id = load_commit(store, access, current)?
            .parents
            .first()
            .copied();
    }
    Ok(chain)
}

pub fn find_by_change_id(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    roots: &[CommitId],
    change_id: ChangeId,
) -> Result<Vec<CommitId>, Error> {
    let mut matches = Vec::new();
    let mut seen = BTreeSet::new();
    let mut stack = roots.to_vec();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let commit = load_commit(store, access, id)?;
        if commit.change_id == change_id {
            matches.push(id);
        }
        stack.extend(commit.parents);
    }
    Ok(matches)
}

pub fn log_walk(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    head: CommitId,
) -> Result<Vec<CommitId>, Error> {
    let mut seen = BTreeSet::new();
    let mut ordered = Vec::new();
    let mut stack = vec![head];
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        ordered.push(id);
        let commit = load_commit(store, access, id)?;
        for parent in commit.parents.into_iter().rev() {
            stack.push(parent);
        }
    }
    let mut generations = BTreeMap::new();
    for id in &ordered {
        commit_generation(store, access, *id, &mut generations)?;
    }
    ordered.sort_by(|a, b| {
        generations
            .get(b)
            .cmp(&generations.get(a))
            .then_with(|| {
                let left = store
                    .get_commit(*a)
                    .ok()
                    .map(|commit| commit.time)
                    .unwrap_or(0);
                let right = store
                    .get_commit(*b)
                    .ok()
                    .map(|commit| commit.time)
                    .unwrap_or(0);
                right.cmp(&left)
            })
            .then(b.to_string().cmp(&a.to_string()))
    });
    Ok(ordered)
}

fn commit_generation(
    store: &ObjectStore,
    access: &atlas_accesslog::AccessState,
    id: CommitId,
    memo: &mut BTreeMap<CommitId, u32>,
) -> Result<u32, Error> {
    if let Some(generation) = memo.get(&id) {
        return Ok(*generation);
    }
    let commit = load_commit(store, access, id)?;
    let mut generation = 0;
    for parent in commit.parents {
        generation = generation.max(commit_generation(store, access, parent, memo)? + 1);
    }
    memo.insert(id, generation);
    Ok(generation)
}
