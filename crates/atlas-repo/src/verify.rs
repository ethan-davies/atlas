use std::collections::BTreeSet;

use atlas_core::{CommitId, ScopeId};
use atlas_store::{Index, ObjectStore};

use crate::error::Error;
use crate::seal::{ScopeKeys, open_layer, read_blob};
use crate::view::load_commit;

pub struct VerifyReport {
    pub commits: usize,
    pub layers_opened: usize,
}

pub fn verify_repository(
    store: &ObjectStore,
    index: &Index,
    pending: &Index,
    access: &atlas_accesslog::AccessState,
    keys: &std::collections::BTreeMap<ScopeId, ScopeKeys>,
    deep: bool,
) -> Result<VerifyReport, Error> {
    let mut seen = BTreeSet::new();
    let mut stack = Vec::new();
    for (_, target) in index.list_refs()? {
        if let Some(id) = target {
            stack.push(id);
        }
    }
    if let Some(pending) = pending.get_meta("pending_commit")? {
        stack.push(parse_commit_id(&pending)?);
    }

    let mut commits = 0;
    let mut layers_opened = 0;
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        let commit = load_commit(store, access, id)?;
        commits += 1;
        for parent in &commit.parents {
            stack.push(*parent);
        }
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
                    "missing sealed layer {}",
                    layer_ref.commitment
                )));
            }
            let sealed = store.get_layer(layer_ref.commitment)?;
            if scope_keys.epoch_key_for(sealed.epoch).is_none() {
                continue;
            }
            let layer = open_layer(store, scope_keys, layer_ref.commitment).map_err(|_| {
                Error::Verify(format!(
                    "forged or unreadable commitment {}",
                    layer_ref.commitment
                ))
            })?;
            crate::deps::verify_deps(store, access, keys, id, scope_id, &layer.deps)?;
            layers_opened += 1;
            if deep {
                for op in &layer.ops {
                    if let atlas_core::Op::Put {
                        blob_refs, path, ..
                    } = op
                    {
                        for blob in blob_refs {
                            crate::seal::read_blob(store, access, keys, scope_id, *blob).map_err(
                                |_| Error::Verify(format!("blob check failed for {path}")),
                            )?;
                        }
                    }
                }
                for conflict in &layer.conflicts {
                    for side in conflict.sides.iter().chain(conflict.base.iter()) {
                        if !keys.contains_key(&side.scope) {
                            continue;
                        }
                        for blob in &side.blob_refs {
                            read_blob(store, access, keys, side.scope, *blob).map_err(|_| {
                                Error::Verify(format!(
                                    "conflict blob check failed for {}",
                                    conflict.path
                                ))
                            })?;
                        }
                    }
                }
            }
        }
    }
    Ok(VerifyReport {
        commits,
        layers_opened,
    })
}

fn parse_commit_id(hex: &str) -> Result<CommitId, Error> {
    let bytes = hex::decode(hex).map_err(|_| Error::Message(format!("invalid commit id {hex}")))?;
    CommitId::try_from_slice(&bytes).map_err(Error::from)
}
