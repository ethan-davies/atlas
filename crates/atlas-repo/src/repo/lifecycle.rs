use std::collections::BTreeMap;
use std::fs;

use atlas_accesslog::EntryBody;
use atlas_core::{Commit, CommitId, FORMAT_VERSION, LayerRef, ScopeId, commit_id};
use atlas_crypto::sign;

use super::{ATLAS_DIR, Repository};
use crate::access::{resolve_scope, unwrap_scope_keys};
use crate::error::Error;
use crate::lifecycle::{
    collect_commits, current_grants, layers_for_scope, parse_cut, reseal_scope_layer,
    rewrite_layer_for_scope, tip_uses_scope,
};
use crate::rand::random_bytes;
use crate::seal::{ScopeKeys, put_layer};
use crate::view::{ViewTree, load_commit};

impl Repository {
    pub fn rename_scope(&mut self, scope: &str, label: &str) -> Result<(), Error> {
        if label.is_empty() {
            return Err(Error::Message("scope label is empty".into()));
        }
        let scope_id = resolve_scope(&self.access.state, scope)?;
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::RenameScope {
                scope_id,
                label: label.into(),
            },
        )?;
        self.record_op("scope rename")?;
        Ok(())
    }

    pub fn revoke_scope_group(&mut self, scope: &str, group: &str) -> Result<(), Error> {
        let scope_id = resolve_scope(&self.access.state, scope)?;
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::Revoke {
                scope_id,
                recipient_kind: 1,
                recipient_id: group.as_bytes().to_vec(),
            },
        )?;
        self.rotate_scope_id(scope_id)?;
        self.refresh_keys_and_view()?;
        self.record_op("scope revoke")?;
        Ok(())
    }

    pub fn revoke_scope(&mut self, scope: &str, principal: &str) -> Result<(), Error> {
        let scope_id = resolve_scope(&self.access.state, scope)?;
        let principal_id =
            atlas_core::PrincipalId::from_bytes(crate::config::parse_id::<32>(principal)?);
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::Revoke {
                scope_id,
                recipient_kind: 0,
                recipient_id: principal_id.as_bytes().to_vec(),
            },
        )?;
        self.rotate_scope_id(scope_id)?;
        self.refresh_keys_and_view()?;
        self.record_op("scope revoke")?;
        Ok(())
    }

    pub fn rotate_scope(&mut self, scope: &str) -> Result<(), Error> {
        let scope_id = resolve_scope(&self.access.state, scope)?;
        self.rotate_scope_id(scope_id)?;
        self.refresh_keys_and_view()?;
        self.record_op("scope rotate")?;
        Ok(())
    }

    pub fn publish_scope(&mut self, scope: &str, cut: &str) -> Result<(), Error> {
        let scope_id = resolve_scope(&self.access.state, scope)?;
        let keys = self
            .scope_keys
            .get(&scope_id)
            .ok_or_else(|| Error::ScopeUnreadable(scope.into()))?
            .clone();
        for epoch in keys.epochs() {
            let epoch_key = keys.epoch_key_for(epoch).ok_or_else(|| {
                Error::Message(format!("missing epoch {epoch} for scope {scope}"))
            })?;
            self.access.append(
                self.keys_principal.id,
                &self.keys_principal.secret,
                EntryBody::Publish {
                    scope_id,
                    epoch,
                    key: epoch_key.to_vec(),
                },
            )?;
        }
        let mode = parse_cut(cut)?;
        if mode != atlas_accesslog::CUT_FULL {
            let commit_id = self.head_commit()?.ok_or_else(|| {
                Error::Message("cannot cut history before the first commit".into())
            })?;
            self.access.append(
                self.keys_principal.id,
                &self.keys_principal.secret,
                EntryBody::HistoryCut {
                    scope_id,
                    commit_id,
                    mode,
                },
            )?;
        }
        self.refresh_keys_and_view()?;
        self.record_op("scope publish")?;
        Ok(())
    }

    pub fn schedule_publish(
        &mut self,
        scope: &str,
        time: i64,
        publisher: &str,
    ) -> Result<(), Error> {
        let scope_id = resolve_scope(&self.access.state, scope)?;
        let publisher =
            atlas_core::PrincipalId::from_bytes(crate::config::parse_id::<32>(publisher)?);
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::SchedulePublish {
                scope_id,
                time,
                publisher,
            },
        )?;
        self.record_op("scope schedule")?;
        Ok(())
    }

    pub fn rescope_layer(&mut self, commitment: &str, target: &str) -> Result<(), Error> {
        let bytes = hex::decode(commitment)
            .map_err(|_| Error::Message(format!("invalid commitment {commitment}")))?;
        let commitment = atlas_core::Commitment::try_from_slice(&bytes)?;
        let to_scope = resolve_scope(&self.access.state, target)?;
        let sealed = self.store.get_layer(commitment)?;
        let from_scope = self
            .access
            .state
            .effective_scope(commitment, sealed.scope_id);
        self.rescope_one(from_scope, to_scope, commitment)?;
        self.refresh_keys_and_view()?;
        self.record_op("scope rescope")?;
        Ok(())
    }

    pub fn rescope_scope(&mut self, from: &str, to: &str) -> Result<(), Error> {
        let from_scope = resolve_scope(&self.access.state, from)?;
        let to_scope = resolve_scope(&self.access.state, to)?;
        let commits = self.all_commits()?;
        for (_, commitment) in
            layers_for_scope(&self.store, &self.access.state, &commits, from_scope)?
        {
            self.rescope_one(from_scope, to_scope, commitment)?;
        }
        self.refresh_keys_and_view()?;
        self.record_op("scope rescope")?;
        Ok(())
    }

    pub fn merge_scopes(&mut self, left: &str, right: &str) -> Result<(), Error> {
        let left_id = resolve_scope(&self.access.state, left)?;
        let right_id = resolve_scope(&self.access.state, right)?;
        self.grant_scope_to_holders(left_id, right_id)?;
        self.grant_scope_to_holders(right_id, left_id)?;
        self.record_op("scope merge")?;
        Ok(())
    }

    pub fn split_scope(&mut self, scope: &str, prefix: &str, into: &str) -> Result<(), Error> {
        let from_scope = resolve_scope(&self.access.state, scope)?;
        let to_scope = if self.access.state.labels.contains_key(into) {
            resolve_scope(&self.access.state, into)?
        } else {
            self.create_scope(into)?
        };
        let from_keys = self
            .scope_keys
            .get(&from_scope)
            .ok_or_else(|| Error::ScopeUnreadable(scope.into()))?
            .clone();
        let to_keys = self
            .scope_keys
            .get(&to_scope)
            .ok_or_else(|| Error::ScopeUnreadable(into.into()))?
            .clone();
        let commits = self.all_commits()?;
        let mut mapping = BTreeMap::new();
        for old_id in &commits {
            let new_id = self.rewrite_split_commit(
                *old_id,
                &SplitRewrite {
                    from_scope,
                    from_keys: &from_keys,
                    to_scope,
                    to_keys: &to_keys,
                    prefix,
                },
                &mapping,
            )?;
            mapping.insert(old_id.to_string(), new_id.to_string());
        }
        for (name, target) in self.index.list_refs()? {
            if let Some(id) = target
                && let Some(mapped) = mapping.get(&id.to_string())
            {
                let bytes = hex::decode(mapped)
                    .map_err(|_| Error::Message("invalid split mapping".into()))?;
                self.update_ref(&name, Some(CommitId::try_from_slice(&bytes)?))?;
            }
        }
        fs::write(
            self.root.join(ATLAS_DIR).join("split.map"),
            serde_json::to_vec_pretty(&mapping)?,
        )?;
        self.refresh_keys_and_view()?;
        self.record_op("scope split")?;
        Ok(())
    }

    pub fn delete_scope(&mut self, scope: &str, force: bool) -> Result<(), Error> {
        let scope_id = resolve_scope(&self.access.state, scope)?;
        if matches!(
            self.access.state.scope(scope_id)?.label.as_str(),
            "meta" | "public"
        ) {
            return Err(Error::Message(format!("cannot delete scope {scope}")));
        }
        if !force
            && tip_uses_scope(
                &self.store,
                &self.access.state,
                &self.scope_keys,
                self.keys_principal.id,
                &self.index,
                scope_id,
            )?
        {
            return Err(Error::Message(format!(
                "scope {scope} is still referenced by a ref tip"
            )));
        }
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::DeleteScope { scope_id },
        )?;
        self.scope_keys.remove(&scope_id);
        self.refresh_keys_and_view()?;
        self.record_op("scope delete")?;
        Ok(())
    }

    pub(crate) fn rotate_scope_id(&mut self, scope_id: ScopeId) -> Result<(), Error> {
        let current = self.access.state.scope(scope_id)?.clone();
        let next_epoch = current.epoch + 1;
        let epoch_key = random_bytes::<32>()?;
        let published = current.is_published();
        let grants = current_grants(&current);
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::RotateEpoch {
                scope_id,
                epoch: next_epoch,
            },
        )?;
        for (kind, recipient_id) in grants.keys() {
            if *kind == 0 {
                let principal = atlas_core::PrincipalId::try_from_slice(recipient_id)?;
                self.grant_principal_epoch(scope_id, next_epoch, &epoch_key, principal)?;
            } else if *kind == 1
                && let Ok(name) = std::str::from_utf8(recipient_id)
            {
                self.grant_group_epoch(scope_id, next_epoch, &epoch_key, name)?;
            }
        }
        if published {
            self.access.append(
                self.keys_principal.id,
                &self.keys_principal.secret,
                EntryBody::Publish {
                    scope_id,
                    epoch: next_epoch,
                    key: epoch_key.to_vec(),
                },
            )?;
        }
        self.scope_keys
            .entry(scope_id)
            .and_modify(|keys| keys.insert_epoch(next_epoch, epoch_key))
            .or_insert_with(|| ScopeKeys::from_epoch_key(next_epoch, epoch_key));
        Ok(())
    }

    fn rescope_one(
        &mut self,
        from_scope: ScopeId,
        to_scope: ScopeId,
        commitment: atlas_core::Commitment,
    ) -> Result<(), Error> {
        if from_scope == to_scope {
            return Ok(());
        }
        let from_keys = self
            .scope_keys
            .get(&from_scope)
            .ok_or_else(|| Error::ScopeUnreadable(from_scope.to_string()))?
            .clone();
        let to_keys = self
            .scope_keys
            .get(&to_scope)
            .ok_or_else(|| Error::ScopeUnreadable(to_scope.to_string()))?
            .clone();
        let blobs = reseal_scope_layer(
            &self.store,
            &self.access.state,
            from_scope,
            &from_keys,
            to_scope,
            &to_keys,
            commitment,
        )?;
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::RescopeLayer {
                commitment,
                from_scope,
                to_scope,
                blobs,
            },
        )?;
        Ok(())
    }

    fn grant_scope_to_holders(
        &mut self,
        from_scope: ScopeId,
        to_scope: ScopeId,
    ) -> Result<(), Error> {
        let grants = current_grants(self.access.state.scope(from_scope)?);
        let keys = self
            .scope_keys
            .get(&to_scope)
            .ok_or_else(|| Error::ScopeUnreadable(to_scope.to_string()))?
            .clone();
        for (kind, recipient_id) in grants.keys() {
            if *kind == 0 {
                let principal = atlas_core::PrincipalId::try_from_slice(recipient_id)?;
                if self
                    .access
                    .state
                    .scope(to_scope)?
                    .grants
                    .iter()
                    .any(|grant| {
                        grant.epoch == keys.epoch
                            && grant.recipient_kind == 0
                            && grant.recipient_id.as_slice() == principal.as_bytes()
                    })
                {
                    continue;
                }
                self.grant_principal_epoch(to_scope, keys.epoch, &keys.epoch_key, principal)?;
            } else if *kind == 1
                && let Ok(name) = std::str::from_utf8(recipient_id)
                && !self
                    .access
                    .state
                    .scope(to_scope)?
                    .grants
                    .iter()
                    .any(|grant| {
                        grant.epoch == keys.epoch
                            && grant.recipient_kind == 1
                            && grant.recipient_id == *recipient_id
                    })
            {
                self.grant_group_epoch(to_scope, keys.epoch, &keys.epoch_key, name)?;
            }
        }
        Ok(())
    }

    fn rewrite_split_commit(
        &self,
        old_id: CommitId,
        split: &SplitRewrite<'_>,
        mapping: &BTreeMap<String, String>,
    ) -> Result<CommitId, Error> {
        let from_scope = split.from_scope;
        let from_keys = split.from_keys;
        let to_scope = split.to_scope;
        let to_keys = split.to_keys;
        let prefix = split.prefix;
        let old = load_commit(&self.store, &self.access.state, old_id)?;
        let mut layers = Vec::new();
        for layer_ref in &old.layers {
            if layer_ref.scope_id != from_scope {
                layers.push(layer_ref.clone());
                continue;
            }
            let layer = crate::seal::open_layer(&self.store, from_keys, layer_ref.commitment)?;
            if let Some(kept) = rewrite_layer_for_scope(
                &crate::lifecycle::LayerMove {
                    store: &self.store,
                    access: &self.access.state,
                    from_scope,
                    from_keys,
                    to_scope: from_scope,
                    to_keys: from_keys,
                },
                &layer,
                |path| !path_matches_prefix(path, prefix),
            )? {
                let commitment = put_layer(&self.store, from_scope, from_keys, &kept)?;
                layers.push(LayerRef {
                    scope_id: from_scope,
                    commitment,
                });
            }
            if let Some(moved) = rewrite_layer_for_scope(
                &crate::lifecycle::LayerMove {
                    store: &self.store,
                    access: &self.access.state,
                    from_scope,
                    from_keys,
                    to_scope,
                    to_keys,
                },
                &layer,
                |path| path_matches_prefix(path, prefix),
            )? {
                let commitment = put_layer(&self.store, to_scope, to_keys, &moved)?;
                layers.push(LayerRef {
                    scope_id: to_scope,
                    commitment,
                });
            }
        }
        layers.sort_by_key(|layer| layer.scope_id);
        let parents = old
            .parents
            .iter()
            .map(|parent| {
                mapping
                    .get(&parent.to_string())
                    .ok_or_else(|| Error::Message("split mapping is missing a parent".into()))
                    .and_then(|hex| {
                        let bytes = hex::decode(hex)
                            .map_err(|_| Error::Message("invalid split mapping".into()))?;
                        CommitId::try_from_slice(&bytes).map_err(Error::from)
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut commit = Commit {
            version: FORMAT_VERSION,
            change_id: old.change_id,
            parents,
            layers,
            policy_ref: old.policy_ref,
            author: self.keys_principal.id,
            time: old.time,
            message: old.message,
            provenance: old.provenance,
            signature: None,
        };
        let id = commit_id(&commit)?;
        commit.signature = Some(
            sign(&self.keys_principal.secret, id.as_bytes())
                .as_bytes()
                .to_vec(),
        );
        self.store.put_commit(&commit)?;
        Ok(id)
    }

    fn all_commits(&self) -> Result<Vec<CommitId>, Error> {
        let mut roots: Vec<_> = self.index.list_refs()?.into_values().flatten().collect();
        if let Some(pending) = self.index.get_meta("pending_commit")? {
            let bytes = hex::decode(&pending)
                .map_err(|_| Error::Message("invalid pending commit".into()))?;
            roots.push(CommitId::try_from_slice(&bytes)?);
        }
        let mut commits = collect_commits(&self.store, &self.access.state, &roots)?;
        commits.reverse();
        Ok(commits)
    }

    pub(crate) fn refresh_keys_and_view(&mut self) -> Result<(), Error> {
        self.scope_keys = unwrap_scope_keys(
            &self.access.state,
            self.keys_principal.id,
            &self.keys_principal.wrapping_secret,
        )?;
        self.index.clear_view_cache()?;
        let current = self.current_view()?;
        let target = match self.head_commit()? {
            Some(commit) => self.view_tree(commit)?,
            None => ViewTree::default(),
        };
        self.materialize_view(&current, &target)?;
        self.start_pending(&target)?;
        Ok(())
    }
}

struct SplitRewrite<'a> {
    from_scope: ScopeId,
    from_keys: &'a ScopeKeys,
    to_scope: ScopeId,
    to_keys: &'a ScopeKeys,
    prefix: &'a str,
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    path == prefix.trim_end_matches('/') || path.starts_with(prefix)
}
