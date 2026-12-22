use std::collections::BTreeMap;

use atlas_core::{PrincipalId, ScopeId};
use atlas_crypto::VerifyingKey;

use crate::entry::{AccessEntry, EntryBody, PrincipalRecord};
use crate::error::Error;

#[derive(Clone, Debug)]
pub struct ScopeState {
    pub id: ScopeId,
    pub label: String,
    pub epoch: u32,
    pub published_key: Option<[u8; 32]>,
    pub deleted: bool,
    pub grants: Vec<GrantState>,
}

#[derive(Clone, Debug)]
pub struct GrantState {
    pub epoch: u32,
    pub recipient_kind: u8,
    pub recipient_id: Vec<u8>,
    pub wrapped_key: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct AccessState {
    pub admins: Vec<PrincipalId>,
    pub quorum: u32,
    pub principals: BTreeMap<PrincipalId, PrincipalRecord>,
    pub scopes: BTreeMap<ScopeId, ScopeState>,
    pub labels: BTreeMap<String, ScopeId>,
    pub groups: BTreeMap<String, Vec<PrincipalId>>,
    pub policy_ref: Option<[u8; 32]>,
    pub tip: [u8; 32],
    pub next_seq: u64,
}

impl AccessState {
    pub fn principal(&self, id: PrincipalId) -> Result<&PrincipalRecord, Error> {
        self.principals
            .get(&id)
            .ok_or_else(|| Error::UnknownPrincipal(id.to_string()))
    }

    pub fn verifying_key(&self, id: PrincipalId) -> Result<VerifyingKey, Error> {
        let record = self.principal(id)?;
        let bytes: [u8; 32] = record
            .verifying_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid("verifying key must be 32 bytes".into()))?;
        Ok(VerifyingKey::from_bytes(bytes))
    }

    pub fn wrapping_key(&self, id: PrincipalId) -> Result<[u8; 32], Error> {
        let record = self.principal(id)?;
        record
            .wrapping_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid("wrapping key must be 32 bytes".into()))
    }

    pub fn scope_by_label(&self, label: &str) -> Result<&ScopeState, Error> {
        let id = self
            .labels
            .get(label)
            .ok_or_else(|| Error::UnknownScope(label.into()))?;
        self.scopes
            .get(id)
            .ok_or_else(|| Error::UnknownScope(label.into()))
    }

    pub fn scope(&self, id: ScopeId) -> Result<&ScopeState, Error> {
        self.scopes
            .get(&id)
            .ok_or_else(|| Error::UnknownScope(id.to_string()))
    }

    pub fn is_admin(&self, id: PrincipalId) -> bool {
        self.admins.contains(&id)
    }

    pub fn apply(&mut self, entry: &AccessEntry) -> Result<(), Error> {
        match &entry.body {
            EntryBody::Genesis {
                admins,
                quorum,
                founder,
            } => {
                if entry.seq != 0 {
                    return Err(Error::BadSequence(entry.seq));
                }
                self.admins = admins.clone();
                self.quorum = *quorum;
                self.insert_principal(founder.clone())?;
            }
            EntryBody::AddPrincipal { principal } => {
                self.require_admin(entry.author)?;
                self.insert_principal(principal.clone())?;
            }
            EntryBody::CreateGroup { name, members } => {
                self.require_admin(entry.author)?;
                self.groups.insert(name.clone(), members.clone());
            }
            EntryBody::CreateScope {
                scope_id,
                label,
                epoch_key: _,
            } => {
                self.require_admin(entry.author)?;
                if self.labels.contains_key(label) || self.scopes.contains_key(scope_id) {
                    return Err(Error::DuplicateScope(label.clone()));
                }
                self.labels.insert(label.clone(), *scope_id);
                self.scopes.insert(
                    *scope_id,
                    ScopeState {
                        id: *scope_id,
                        label: label.clone(),
                        epoch: 1,
                        published_key: None,
                        deleted: false,
                        grants: Vec::new(),
                    },
                );
            }
            EntryBody::RenameScope { scope_id, label } => {
                self.require_admin(entry.author)?;
                if self.labels.contains_key(label) {
                    return Err(Error::DuplicateScope(label.clone()));
                }
                let scope = self
                    .scopes
                    .get_mut(scope_id)
                    .ok_or_else(|| Error::UnknownScope(scope_id.to_string()))?;
                self.labels.remove(&scope.label);
                scope.label = label.clone();
                self.labels.insert(label.clone(), *scope_id);
            }
            EntryBody::Grant {
                scope_id,
                epoch,
                recipient_kind,
                recipient_id,
                wrapped_key,
            } => {
                self.require_admin(entry.author)?;
                let scope = self
                    .scopes
                    .get_mut(scope_id)
                    .ok_or_else(|| Error::UnknownScope(scope_id.to_string()))?;
                scope.grants.retain(|grant| {
                    !(grant.recipient_kind == *recipient_kind
                        && grant.recipient_id == *recipient_id)
                });
                scope.grants.push(GrantState {
                    epoch: *epoch,
                    recipient_kind: *recipient_kind,
                    recipient_id: recipient_id.clone(),
                    wrapped_key: wrapped_key.clone(),
                });
            }
            EntryBody::Revoke {
                scope_id,
                recipient_kind,
                recipient_id,
            } => {
                self.require_admin(entry.author)?;
                let scope = self
                    .scopes
                    .get_mut(scope_id)
                    .ok_or_else(|| Error::UnknownScope(scope_id.to_string()))?;
                scope.grants.retain(|grant| {
                    !(grant.recipient_kind == *recipient_kind
                        && grant.recipient_id == *recipient_id)
                });
            }
            EntryBody::RotateEpoch { scope_id, epoch } => {
                self.require_admin(entry.author)?;
                let scope = self
                    .scopes
                    .get_mut(scope_id)
                    .ok_or_else(|| Error::UnknownScope(scope_id.to_string()))?;
                scope.epoch = *epoch;
            }
            EntryBody::Publish {
                scope_id,
                epoch,
                key,
            } => {
                self.require_admin(entry.author)?;
                let key: [u8; 32] = key
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Invalid("published key must be 32 bytes".into()))?;
                let scope = self
                    .scopes
                    .get_mut(scope_id)
                    .ok_or_else(|| Error::UnknownScope(scope_id.to_string()))?;
                scope.published_key = Some(key);
                scope.epoch = *epoch;
            }
            EntryBody::SchedulePublish { scope_id, .. } => {
                self.require_admin(entry.author)?;
                self.scope(*scope_id)?;
            }
            EntryBody::DeleteScope { scope_id } => {
                self.require_admin(entry.author)?;
                let scope = self
                    .scopes
                    .get_mut(scope_id)
                    .ok_or_else(|| Error::UnknownScope(scope_id.to_string()))?;
                scope.deleted = true;
                scope.published_key = None;
                scope.grants.clear();
            }
            EntryBody::SetPolicyRef { policy_ref } => {
                self.require_admin(entry.author)?;
                let bytes: [u8; 32] = policy_ref
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Invalid("policy ref must be 32 bytes".into()))?;
                self.policy_ref = Some(bytes);
            }
            EntryBody::SetAdmins { admins, quorum } => {
                self.require_admin(entry.author)?;
                self.admins = admins.clone();
                self.quorum = *quorum;
            }
        }
        self.tip = entry.hash()?;
        self.next_seq = entry.seq + 1;
        Ok(())
    }

    fn insert_principal(&mut self, principal: PrincipalRecord) -> Result<(), Error> {
        if principal.verifying_key.len() != 32 || principal.wrapping_key.len() != 32 {
            return Err(Error::Invalid("principal keys must be 32 bytes".into()));
        }
        if self.principals.contains_key(&principal.id) {
            return Err(Error::DuplicatePrincipal(principal.id.to_string()));
        }
        self.principals.insert(principal.id, principal);
        Ok(())
    }

    fn require_admin(&self, author: PrincipalId) -> Result<(), Error> {
        if self.is_admin(author) {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }
}
