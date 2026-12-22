use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use atlas_accesslog::AccessState;
use atlas_core::{Commitment, FileId, Op, PrincipalId, ScopeId};
use atlas_store::ObjectStore;

use crate::error::Error;
use crate::history::ancestors;
use crate::seal::ScopeKeys;
use crate::view::load_commit;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Audience {
    Everyone,
    Members,
    Set(BTreeSet<PrincipalId>),
}

#[derive(Clone, Debug)]
pub struct Writer {
    pub scope_id: ScopeId,
    pub commitment: Commitment,
    pub path: String,
}

pub fn audience(state: &AccessState, scope_id: ScopeId) -> Result<Audience, Error> {
    let scope = state.scope(scope_id)?;
    if scope.is_published() {
        return Ok(Audience::Everyone);
    }
    if scope.label == "meta" {
        return Ok(Audience::Members);
    }
    let mut principals = BTreeSet::new();
    for grant in &scope.grants {
        if grant.recipient_kind == 0 {
            if let Ok(id) = PrincipalId::try_from_slice(&grant.recipient_id) {
                principals.insert(id);
            }
        } else if grant.recipient_kind == 1
            && let Ok(name) = std::str::from_utf8(&grant.recipient_id)
            && let Some(members) = state.groups.get(name)
        {
            principals.extend(members.iter().copied());
        }
    }
    Ok(Audience::Set(principals))
}

pub fn is_subset(inner: &Audience, outer: &Audience) -> bool {
    match (inner, outer) {
        (_, Audience::Everyone) => true,
        (Audience::Everyone, _) => false,
        (Audience::Members, Audience::Members) => true,
        (Audience::Members, _) => false,
        (Audience::Set(_), Audience::Members) => true,
        (Audience::Set(inner), Audience::Set(outer)) => inner.is_subset(outer),
    }
}

pub fn narrower(left: &Audience, right: &Audience) -> Option<std::cmp::Ordering> {
    let left_in_right = is_subset(left, right);
    let right_in_left = is_subset(right, left);
    match (left_in_right, right_in_left) {
        (true, true) => Some(std::cmp::Ordering::Equal),
        (true, false) => Some(std::cmp::Ordering::Less),
        (false, true) => Some(std::cmp::Ordering::Greater),
        (false, false) => None,
    }
}

type WriterState = (BTreeMap<FileId, Writer>, BTreeMap<String, FileId>);

thread_local! {
    static WRITER_CACHE: RefCell<BTreeMap<(Vec<ScopeId>, atlas_core::CommitId), WriterState>> =
        const { RefCell::new(BTreeMap::new()) };
}

pub fn writers_at(
    store: &ObjectStore,
    access: &AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    commit: Option<atlas_core::CommitId>,
) -> Result<BTreeMap<FileId, Writer>, Error> {
    let Some(commit) = commit else {
        return Ok(BTreeMap::new());
    };
    Ok(writer_state(store, access, keys, commit)?.0)
}

fn writer_state(
    store: &ObjectStore,
    access: &AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    commit: atlas_core::CommitId,
) -> Result<WriterState, Error> {
    let fingerprint: Vec<_> = keys.keys().copied().collect();
    let mut missing = Vec::new();
    let mut current = Some(commit);
    let mut writers = BTreeMap::new();
    let mut paths = BTreeMap::new();
    while let Some(id) = current {
        if let Some(cached) =
            WRITER_CACHE.with(|cache| cache.borrow().get(&(fingerprint.clone(), id)).cloned())
        {
            writers = cached.0;
            paths = cached.1;
            break;
        }
        missing.push(id);
        current = load_commit(store, access, id)?.parents.first().copied();
    }
    for id in missing.into_iter().rev() {
        let object = load_commit(store, access, id)?;
        let opened = crate::view::open_commit_layers(store, access, keys, &object)?;
        for rank in 0..4 {
            for (scope_id, commitment, layer) in &opened {
                let ops: Vec<_> = layer
                    .ops
                    .iter()
                    .filter(|op| op_rank(op) == rank)
                    .cloned()
                    .collect();
                apply_writer_ops(&mut writers, &mut paths, *scope_id, *commitment, &ops);
            }
        }
        let state = (writers.clone(), paths.clone());
        WRITER_CACHE.with(|cache| {
            cache.borrow_mut().insert((fingerprint.clone(), id), state);
        });
    }
    Ok((writers, paths))
}

pub fn deps_for_ops(
    writers: &BTreeMap<FileId, Writer>,
    ops: &[Op],
    before: &[atlas_core::TreeEntry],
) -> Vec<Commitment> {
    let by_path: BTreeMap<_, _> = before
        .iter()
        .map(|entry| (entry.path.as_str(), entry.file_id))
        .collect();
    let mut deps = BTreeSet::new();
    for op in ops {
        let file_id = match op {
            Op::Put { file_id, path, .. } => before
                .iter()
                .find(|entry| entry.path == *path)
                .map(|entry| entry.file_id)
                .unwrap_or(*file_id),
            Op::Delete { path } | Op::SetMode { path, .. } => {
                if let Some(id) = by_path.get(path.as_str()) {
                    *id
                } else {
                    continue;
                }
            }
            Op::Rename { file_id, .. } => *file_id,
        };
        if let Some(writer) = writers.get(&file_id) {
            deps.insert(writer.commitment);
        }
    }
    deps.into_iter().collect()
}

pub fn check_layer_taint(
    access: &AccessState,
    writers: &BTreeMap<FileId, Writer>,
    scope_id: ScopeId,
    ops: &[Op],
    before: &[atlas_core::TreeEntry],
) -> Result<(), Error> {
    let target = audience(access, scope_id)?;
    let by_path: BTreeMap<_, _> = before
        .iter()
        .map(|entry| (entry.path.as_str(), entry.file_id))
        .collect();
    for op in ops {
        let file_id = match op {
            Op::Put { path, file_id, .. } => before
                .iter()
                .find(|entry| entry.path == *path)
                .map(|entry| entry.file_id)
                .unwrap_or(*file_id),
            Op::Delete { path } | Op::SetMode { path, .. } => match by_path.get(path.as_str()) {
                Some(id) => *id,
                None => continue,
            },
            Op::Rename { file_id, .. } => *file_id,
        };
        if let Some(writer) = writers.get(&file_id) {
            let source = audience(access, writer.scope_id)?;
            if !is_subset(&target, &source) {
                return Err(Error::Taint {
                    path: writer.path.clone(),
                    from: writer.scope_id.to_string(),
                    to: scope_id.to_string(),
                });
            }
        }
    }
    Ok(())
}

pub fn verify_deps(
    store: &ObjectStore,
    access: &AccessState,
    keys: &BTreeMap<ScopeId, ScopeKeys>,
    commit_id: atlas_core::CommitId,
    scope_id: ScopeId,
    deps: &[Commitment],
) -> Result<(), Error> {
    if deps.is_empty() {
        return Ok(());
    }
    let mut known = BTreeMap::new();
    for id in ancestors(store, access, commit_id)? {
        let commit = load_commit(store, access, id)?;
        for layer_ref in commit.layers {
            known.insert(layer_ref.commitment, layer_ref.scope_id);
        }
    }
    let target = audience(access, scope_id)?;
    for dep in deps {
        let Some(dep_scope) = known.get(dep).copied() else {
            return Err(Error::Verify(format!("missing dependency {dep}")));
        };
        let source = audience(access, dep_scope)?;
        if !is_subset(&target, &source) {
            return Err(Error::Verify(format!(
                "dependency {dep} widens audience of scope {dep_scope}"
            )));
        }
        if keys.contains_key(&scope_id) && !keys.contains_key(&dep_scope) {
            return Err(Error::Verify(format!(
                "visible layer depends on hidden commitment {dep}"
            )));
        }
    }
    Ok(())
}

fn op_rank(op: &Op) -> u8 {
    match op {
        Op::Delete { .. } => 0,
        Op::Rename { .. } => 1,
        Op::Put { .. } => 2,
        Op::SetMode { .. } => 3,
    }
}

fn apply_writer_ops(
    writers: &mut BTreeMap<FileId, Writer>,
    paths: &mut BTreeMap<String, FileId>,
    scope_id: ScopeId,
    commitment: Commitment,
    ops: &[Op],
) {
    for op in ops {
        match op {
            Op::Put { path, file_id, .. } => {
                if let Some(previous) = paths.insert(path.clone(), *file_id)
                    && previous != *file_id
                {
                    writers.remove(&previous);
                }
                writers.insert(
                    *file_id,
                    Writer {
                        scope_id,
                        commitment,
                        path: path.clone(),
                    },
                );
            }
            Op::Delete { path } => {
                if let Some(file_id) = paths.remove(path) {
                    writers.remove(&file_id);
                }
            }
            Op::Rename { from, to, file_id } => {
                paths.remove(from);
                paths.insert(to.clone(), *file_id);
                writers.insert(
                    *file_id,
                    Writer {
                        scope_id,
                        commitment,
                        path: to.clone(),
                    },
                );
            }
            Op::SetMode { path, .. } => {
                if let Some(file_id) = paths.get(path).copied() {
                    writers.insert(
                        file_id,
                        Writer {
                            scope_id,
                            commitment,
                            path: path.clone(),
                        },
                    );
                }
            }
        }
    }
}
