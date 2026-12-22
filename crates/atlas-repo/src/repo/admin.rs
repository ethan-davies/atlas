use std::fs;

use atlas_accesslog::EntryBody;
use atlas_core::ScopeId;
use atlas_crypto::SigningSecret;
use atlas_policy::Policy;

use super::{ATLAS_DIR, POLICY_FILE, PrincipalInfo, Repository, ScopeInfo};
use crate::access::{principal_record, resolve_scope, unwrap_scope_keys, wrap_scope_key};
use crate::config::parse_id;
use crate::error::Error;
use crate::rand::{random_bytes, random_scope_id};
use crate::seal::ScopeKeys;
use crate::verify::{VerifyReport, verify_repository};
use crate::view::ViewTree;

impl Repository {
    pub fn verify(&self, deep: bool) -> Result<VerifyReport, Error> {
        verify_repository(
            &self.store,
            &self.index,
            &self.access.state,
            &self.scope_keys,
            deep,
        )
    }

    pub fn scopes(&self) -> Result<Vec<ScopeInfo>, Error> {
        Ok(self
            .access
            .state
            .scopes
            .values()
            .filter(|scope| !scope.deleted)
            .map(|scope| ScopeInfo {
                id: scope.id,
                label: scope.label.clone(),
            })
            .collect())
    }

    pub fn create_scope(&mut self, label: &str) -> Result<ScopeId, Error> {
        if label.is_empty() {
            return Err(Error::Message("scope label is empty".into()));
        }
        if self.access.state.labels.contains_key(label) {
            return Err(Error::Message(format!("scope {label} already exists")));
        }
        let scope_id = random_scope_id()?;
        let epoch_key = random_bytes::<32>()?;
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::CreateScope {
                scope_id,
                label: label.into(),
                epoch_key: None,
            },
        )?;
        let wrapped = wrap_scope_key(
            scope_id,
            1,
            self.keys_principal.id,
            &self.keys_principal.wrapping_public,
            &epoch_key,
        )?;
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::Grant {
                scope_id,
                epoch: 1,
                recipient_kind: 0,
                recipient_id: self.keys_principal.id.as_bytes().to_vec(),
                wrapped_key: wrapped,
            },
        )?;
        self.scope_keys
            .insert(scope_id, ScopeKeys::from_epoch_key(1, epoch_key));
        self.index.clear_view_cache()?;
        self.record_op("scope create")?;
        Ok(scope_id)
    }

    pub fn grant_scope(&mut self, scope: &str, principal: &str) -> Result<(), Error> {
        let scope_id = resolve_scope(&self.access.state, scope)?;
        let principal_id = atlas_core::PrincipalId::from_bytes(parse_id::<32>(principal)?);
        let wrapping =
            atlas_crypto::WrappingPublic::from_bytes(self.access.state.wrapping_key(principal_id)?);
        let keys = self
            .scope_keys
            .get(&scope_id)
            .ok_or_else(|| Error::ScopeUnreadable(scope.into()))?;
        let wrapped = wrap_scope_key(
            scope_id,
            keys.epoch,
            principal_id,
            &wrapping,
            &keys.epoch_key,
        )?;
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::Grant {
                scope_id,
                epoch: keys.epoch,
                recipient_kind: 0,
                recipient_id: principal_id.as_bytes().to_vec(),
                wrapped_key: wrapped,
            },
        )?;
        self.record_op("scope grant")?;
        Ok(())
    }

    pub fn add_principal(&mut self) -> Result<atlas_core::PrincipalId, Error> {
        let secret = SigningSecret::generate()?;
        let keys = self.keyring.store_principal(&secret)?;
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::AddPrincipal {
                principal: principal_record(&keys),
            },
        )?;
        let meta = self.access.state.scope_by_label("meta")?.id;
        let meta_keys = self
            .scope_keys
            .get(&meta)
            .ok_or_else(|| Error::ScopeUnreadable("meta".into()))?;
        let wrapped = wrap_scope_key(
            meta,
            meta_keys.epoch,
            keys.id,
            &keys.wrapping_public,
            &meta_keys.epoch_key,
        )?;
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::Grant {
                scope_id: meta,
                epoch: meta_keys.epoch,
                recipient_kind: 0,
                recipient_id: keys.id.as_bytes().to_vec(),
                wrapped_key: wrapped,
            },
        )?;
        self.record_op("principal add")?;
        Ok(keys.id)
    }

    pub fn principals(&self) -> Result<Vec<PrincipalInfo>, Error> {
        Ok(self
            .access
            .state
            .principals
            .keys()
            .copied()
            .map(|id| PrincipalInfo {
                active: id == self.keys_principal.id,
                id,
            })
            .collect())
    }

    pub fn use_principal(&mut self, principal: &str) -> Result<(), Error> {
        self.prepare_mutation()?;
        let id = atlas_core::PrincipalId::from_bytes(parse_id::<32>(principal)?);
        if !self.keyring.has_principal(id) {
            return Err(Error::MissingPrincipalKey(principal.into()));
        }
        let current = self.working_view()?;
        self.keys_principal = self.keyring.load_principal(id)?;
        self.scope_keys =
            unwrap_scope_keys(&self.access.state, id, &self.keys_principal.wrapping_secret)?;
        self.index
            .set_meta("principal_id", &self.keys_principal.id.to_string())?;
        let target = match self.head_commit()? {
            Some(commit) => self.view_tree(commit)?,
            None => ViewTree::default(),
        };
        self.materialize_view(&current, &target)?;
        self.start_pending(&target)?;
        self.record_op("view")?;
        Ok(())
    }

    pub fn policy_explain(&self, path: &str) -> Result<String, Error> {
        Ok(self.policy.explain(path)?)
    }

    pub fn policy_check(&self) -> Result<(), Error> {
        Policy::parse(&self.policy.source)?;
        Ok(())
    }

    pub fn write_policy(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let policy = Policy::parse(bytes)?;
        fs::write(self.root.join(ATLAS_DIR).join(POLICY_FILE), bytes)?;
        self.policy = policy;
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::SetPolicyRef {
                policy_ref: atlas_core::policy_ref(bytes).as_bytes().to_vec(),
            },
        )?;
        Ok(())
    }
}
