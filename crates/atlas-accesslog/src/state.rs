use std::collections::BTreeMap;

use atlas_core::{BlobId, CommitId, Commitment, PrincipalId, ScopeId};
use atlas_crypto::VerifyingKey;

use crate::entry::{AccessEntry, EntryBody, PrincipalRecord};
use crate::error::Error;

#[derive(Clone, Debug)]
pub struct ScopeState {
    pub id: ScopeId,
    pub label: String,
    pub epoch: u32,
    pub published_keys: BTreeMap<u32, [u8; 32]>,
    pub deleted: bool,
    pub grants: Vec<GrantState>,
}

impl ScopeState {
    pub fn is_published(&self) -> bool {
        !self.published_keys.is_empty()
    }

    pub fn published_key(&self, epoch: u32) -> Option<[u8; 32]> {
        self.published_keys.get(&epoch).copied()
    }
}

#[derive(Clone, Debug)]
pub struct GrantState {
    pub epoch: u32,
    pub recipient_kind: u8,
    pub recipient_id: Vec<u8>,
    pub wrapped_key: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct RescopeState {
    pub commitment: Commitment,
    pub from_scope: ScopeId,
    pub to_scope: ScopeId,
    pub blobs: Vec<BlobId>,
}

#[derive(Clone, Debug)]
pub struct HistoryCutState {
    pub scope_id: ScopeId,
    pub commit_id: CommitId,
    pub mode: u8,
}

#[derive(Clone, Debug)]
pub struct ScheduleState {
    pub scope_id: ScopeId,
    pub time: i64,
    pub publisher: PrincipalId,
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
    pub rescopes: BTreeMap<Commitment, RescopeState>,
    pub rekeyed_blobs: BTreeMap<BlobId, ScopeId>,
    pub history_cuts: Vec<HistoryCutState>,
    pub schedules: Vec<ScheduleState>,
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

    pub fn effective_scope(&self, commitment: Commitment, original: ScopeId) -> ScopeId {
        self.rescopes
            .get(&commitment)
            .map(|rescope| rescope.to_scope)
            .unwrap_or(original)
    }

    pub fn can_read_scope(&self, scope_id: ScopeId, principal: PrincipalId) -> bool {
        let Ok(scope) = self.scope(scope_id) else {
            return false;
        };
        if scope.deleted {
            return false;
        }
        scope.is_published() || self.has_grant(scope_id, principal)
    }

    pub fn has_grant(&self, scope_id: ScopeId, principal: PrincipalId) -> bool {
        let Ok(scope) = self.scope(scope_id) else {
            return false;
        };
        scope
            .grants
            .iter()
            .any(|grant| self.grant_covers(grant, principal))
    }

    pub fn grant_covers(&self, grant: &GrantState, principal: PrincipalId) -> bool {
        if grant.recipient_kind == 0 {
            return grant.recipient_id.as_slice() == principal.as_bytes();
        }
        if grant.recipient_kind == 1
            && let Ok(name) = std::str::from_utf8(&grant.recipient_id)
            && let Some(members) = self.groups.get(name)
        {
            return members.contains(&principal);
        }
        false
    }

    pub fn group_members(&self, name: &str) -> Result<&[PrincipalId], Error> {
        self.groups
            .get(name)
            .map(Vec::as_slice)
            .ok_or_else(|| Error::UnknownGroup(name.into()))
    }

    pub fn scopes_granted_to_group(&self, name: &str) -> Vec<ScopeId> {
        self.scopes
            .values()
            .filter(|scope| {
                !scope.deleted
                    && scope.grants.iter().any(|grant| {
                        grant.epoch == scope.epoch
                            && grant.recipient_kind == 1
                            && grant.recipient_id == name.as_bytes()
                    })
            })
            .map(|scope| scope.id)
            .collect()
    }

    pub fn blob_scope(&self, blob: BlobId, fallback: ScopeId) -> ScopeId {
        self.rekeyed_blobs.get(&blob).copied().unwrap_or(fallback)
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
                if name.is_empty() {
                    return Err(Error::Invalid("group name is empty".into()));
                }
                if self.groups.contains_key(name) {
                    return Err(Error::DuplicateGroup(name.clone()));
                }
                self.require_members(members)?;
                self.groups.insert(name.clone(), unique_members(members));
            }
            EntryBody::AddGroupMember { name, member } => {
                self.require_admin(entry.author)?;
                self.principal(*member)?;
                let members = self
                    .groups
                    .get_mut(name)
                    .ok_or_else(|| Error::UnknownGroup(name.clone()))?;
                if !members.contains(member) {
                    members.push(*member);
                    members.sort();
                }
            }
            EntryBody::RemoveGroupMember { name, member } => {
                self.require_admin(entry.author)?;
                let members = self
                    .groups
                    .get_mut(name)
                    .ok_or_else(|| Error::UnknownGroup(name.clone()))?;
                members.retain(|id| id != member);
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
                        published_keys: BTreeMap::new(),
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
                        && grant.recipient_id == *recipient_id
                        && grant.epoch == *epoch)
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
                let current = scope.epoch;
                scope.grants.retain(|grant| {
                    !(grant.recipient_kind == *recipient_kind
                        && grant.recipient_id == *recipient_id
                        && grant.epoch == current)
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
                self.require_publish(entry.author, *scope_id, entry.time)?;
                let key: [u8; 32] = key
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Invalid("published key must be 32 bytes".into()))?;
                let scope = self
                    .scopes
                    .get_mut(scope_id)
                    .ok_or_else(|| Error::UnknownScope(scope_id.to_string()))?;
                let current_epoch = scope.epoch;
                scope.published_keys.insert(*epoch, key);
                if *epoch == current_epoch {
                    self.schedules
                        .retain(|schedule| schedule.scope_id != *scope_id);
                }
            }
            EntryBody::SchedulePublish {
                scope_id,
                time,
                publisher,
            } => {
                self.require_admin(entry.author)?;
                self.scope(*scope_id)?;
                self.principal(*publisher)?;
                self.schedules
                    .retain(|schedule| schedule.scope_id != *scope_id);
                self.schedules.push(ScheduleState {
                    scope_id: *scope_id,
                    time: *time,
                    publisher: *publisher,
                });
            }
            EntryBody::DeleteScope { scope_id } => {
                self.require_admin(entry.author)?;
                let scope = self
                    .scopes
                    .get_mut(scope_id)
                    .ok_or_else(|| Error::UnknownScope(scope_id.to_string()))?;
                scope.deleted = true;
                scope.published_keys.clear();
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
            EntryBody::RescopeLayer {
                commitment,
                from_scope,
                to_scope,
                blobs,
            } => {
                self.require_admin(entry.author)?;
                self.scope(*from_scope)?;
                self.scope(*to_scope)?;
                for blob in blobs {
                    self.rekeyed_blobs.insert(*blob, *to_scope);
                }
                self.rescopes.insert(
                    *commitment,
                    RescopeState {
                        commitment: *commitment,
                        from_scope: *from_scope,
                        to_scope: *to_scope,
                        blobs: blobs.clone(),
                    },
                );
            }
            EntryBody::HistoryCut {
                scope_id,
                commit_id,
                mode,
            } => {
                self.require_admin(entry.author)?;
                self.scope(*scope_id)?;
                self.history_cuts.retain(|cut| cut.scope_id != *scope_id);
                self.history_cuts.push(HistoryCutState {
                    scope_id: *scope_id,
                    commit_id: *commit_id,
                    mode: *mode,
                });
            }
        }
        self.tip = entry.hash()?;
        self.next_seq = entry.seq + 1;
        Ok(())
    }

    fn insert_principal(&mut self, principal: PrincipalRecord) -> Result<(), Error> {
        validate_principal(&principal)?;
        if self.principals.contains_key(&principal.id) {
            return Err(Error::DuplicatePrincipal(principal.id.to_string()));
        }
        self.principals.insert(principal.id, principal);
        Ok(())
    }

    fn require_members(&self, members: &[PrincipalId]) -> Result<(), Error> {
        for member in members {
            self.principal(*member)?;
        }
        Ok(())
    }

    fn require_admin(&self, author: PrincipalId) -> Result<(), Error> {
        if self.is_admin(author) {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }

    fn require_publish(
        &self,
        author: PrincipalId,
        scope_id: ScopeId,
        time: i64,
    ) -> Result<(), Error> {
        if self.is_admin(author) {
            return Ok(());
        }
        if self.schedules.iter().any(|schedule| {
            schedule.scope_id == scope_id && schedule.publisher == author && time >= schedule.time
        }) {
            return Ok(());
        }
        Err(Error::Unauthorized)
    }
}

pub fn validate_principal(principal: &PrincipalRecord) -> Result<(), Error> {
    if principal.verifying_key.len() != 32 || principal.wrapping_key.len() != 32 {
        return Err(Error::Invalid("principal keys must be 32 bytes".into()));
    }
    let verifying: [u8; 32] = principal
        .verifying_key
        .as_slice()
        .try_into()
        .map_err(|_| Error::Invalid("verifying key must be 32 bytes".into()))?;
    if principal.id != atlas_core::principal_id(&verifying) {
        return Err(Error::Invalid("principal id mismatch".into()));
    }
    let expected = atlas_crypto::wrapping_public_from_verifying(
        &atlas_crypto::VerifyingKey::from_bytes(verifying),
    )?;
    if principal.wrapping_key.as_slice() != expected.as_bytes() {
        return Err(Error::Invalid("principal wrapping key mismatch".into()));
    }
    Ok(())
}

fn unique_members(members: &[PrincipalId]) -> Vec<PrincipalId> {
    let mut unique = members.to_vec();
    unique.sort();
    unique.dedup();
    unique
}
