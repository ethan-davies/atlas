use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atlas_accesslog::{
    AccessEntry, AccessState, EntryBody, PrincipalRecord, append_entry, read_log, sign_next,
    verify_and_replay, write_log,
};
use atlas_core::{PrincipalId, ScopeId};
use atlas_crypto::{SigningSecret, WrappingPublic, wrap_aad, wrap_key};
use atlas_policy::Policy;

use crate::error::Error;
use crate::keyring::PrincipalKeys;
use crate::rand::{random_bytes, random_scope_id, unix_time};
use crate::seal::ScopeKeys;

pub struct AccessLog {
    path: PathBuf,
    pub state: AccessState,
}

impl AccessLog {
    pub fn create(path: &Path, entries_state: AccessState) -> Self {
        Self {
            path: path.to_path_buf(),
            state: entries_state,
        }
    }

    pub fn open(path: &Path) -> Result<Self, Error> {
        let entries = read_log(path)?;
        let state = verify_and_replay(&entries)?;
        Ok(Self {
            path: path.to_path_buf(),
            state,
        })
    }

    pub fn append(
        &mut self,
        author: PrincipalId,
        secret: &SigningSecret,
        body: EntryBody,
    ) -> Result<(), Error> {
        let entry = sign_next(&self.state, author, secret, unix_time(), body)?;
        let mut next = self.state.clone();
        next.apply(&entry)?;
        append_entry(&self.path, &entry)?;
        self.state = next;
        Ok(())
    }

    pub fn write_all(
        path: &Path,
        entries: &[atlas_accesslog::AccessEntry],
    ) -> Result<AccessState, Error> {
        write_log(path, entries)?;
        Ok(verify_and_replay(entries)?)
    }
}

pub fn principal_record(keys: &PrincipalKeys) -> PrincipalRecord {
    let public = atlas_crypto::verifying_key(&keys.secret);
    PrincipalRecord {
        id: keys.id,
        verifying_key: public.as_bytes().to_vec(),
        wrapping_key: keys.wrapping_public.as_bytes().to_vec(),
    }
}

pub fn principal_record_from_verifying(
    verifying: &atlas_crypto::VerifyingKey,
) -> Result<PrincipalRecord, Error> {
    let wrapping = atlas_crypto::wrapping_public_from_verifying(verifying)?;
    Ok(PrincipalRecord {
        id: atlas_core::principal_id(verifying.as_bytes()),
        verifying_key: verifying.as_bytes().to_vec(),
        wrapping_key: wrapping.as_bytes().to_vec(),
    })
}

pub fn wrap_scope_key(
    scope_id: ScopeId,
    epoch: u32,
    recipient: PrincipalId,
    wrapping: &WrappingPublic,
    epoch_key: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let aad = wrap_aad(scope_id.as_bytes(), epoch, recipient.as_bytes());
    Ok(wrap_key(wrapping, epoch_key, &aad)?)
}

pub fn published_scope_keys(state: &AccessState) -> BTreeMap<ScopeId, ScopeKeys> {
    let mut keys = BTreeMap::new();
    for scope in state.scopes.values() {
        if scope.deleted {
            continue;
        }
        let mut scope_keys: Option<ScopeKeys> = None;
        for (epoch, published) in &scope.published_keys {
            match &mut scope_keys {
                Some(existing) => existing.insert_epoch(*epoch, *published),
                None => scope_keys = Some(ScopeKeys::from_epoch_key(*epoch, *published)),
            }
        }
        if let Some(scope_keys) = scope_keys {
            keys.insert(scope.id, scope_keys);
        }
    }
    keys
}

pub fn unwrap_scope_keys(
    state: &AccessState,
    principal: PrincipalId,
    wrapping_secret: &atlas_crypto::WrappingSecret,
) -> Result<BTreeMap<ScopeId, ScopeKeys>, Error> {
    let mut keys = BTreeMap::new();
    for scope in state.scopes.values() {
        if scope.deleted {
            continue;
        }
        let mut scope_keys: Option<ScopeKeys> = None;
        for (epoch, published) in &scope.published_keys {
            match &mut scope_keys {
                Some(existing) => existing.insert_epoch(*epoch, *published),
                None => scope_keys = Some(ScopeKeys::from_epoch_key(*epoch, *published)),
            }
        }
        for grant in &scope.grants {
            let wrapped = if grant.recipient_kind == 0
                && grant.recipient_id.as_slice() == principal.as_bytes()
            {
                Some(grant.wrapped_key.as_slice())
            } else if grant.recipient_kind == 1 {
                group_envelope(&grant.wrapped_key, principal)
            } else {
                None
            };
            let Some(wrapped) = wrapped else {
                continue;
            };
            let aad = wrap_aad(scope.id.as_bytes(), grant.epoch, principal.as_bytes());
            let Ok(epoch_key) = atlas_crypto::unwrap_key(wrapping_secret, wrapped, &aad) else {
                continue;
            };
            match &mut scope_keys {
                Some(existing) => existing.insert_epoch(grant.epoch, epoch_key),
                None => scope_keys = Some(ScopeKeys::from_epoch_key(grant.epoch, epoch_key)),
            }
        }
        if let Some(scope_keys) = scope_keys {
            keys.insert(scope.id, scope_keys);
        }
    }
    Ok(keys)
}

pub fn wrap_group_key(
    state: &AccessState,
    scope_id: ScopeId,
    epoch: u32,
    group: &str,
    epoch_key: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let mut packed = Vec::new();
    for member in state.group_members(group)? {
        let wrapping = atlas_crypto::WrappingPublic::from_bytes(state.wrapping_key(*member)?);
        let wrapped = wrap_scope_key(scope_id, epoch, *member, &wrapping, epoch_key)?;
        packed.extend_from_slice(member.as_bytes());
        packed.extend_from_slice(&(wrapped.len() as u16).to_be_bytes());
        packed.extend_from_slice(&wrapped);
    }
    Ok(packed)
}

fn group_envelope(packed: &[u8], principal: PrincipalId) -> Option<&[u8]> {
    let mut offset = 0;
    while offset + 34 <= packed.len() {
        let id = &packed[offset..offset + 32];
        let len = u16::from_be_bytes(packed[offset + 32..offset + 34].try_into().ok()?) as usize;
        offset += 34;
        if offset + len > packed.len() {
            return None;
        }
        let wrapped = &packed[offset..offset + len];
        offset += len;
        if id == principal.as_bytes() {
            return Some(wrapped);
        }
    }
    None
}

pub fn resolve_scope(state: &AccessState, label_or_id: &str) -> Result<ScopeId, Error> {
    if let Ok(scope) = state.scope_by_label(label_or_id) {
        return Ok(scope.id);
    }
    if let Ok(bytes) = hex::decode(label_or_id)
        && bytes.len() == 16
    {
        let id = ScopeId::try_from_slice(&bytes)?;
        state.scope(id)?;
        return Ok(id);
    }
    Err(Error::Message(format!("unknown scope {label_or_id}")))
}

pub fn bootstrap_access(path: &Path, founder: &PrincipalKeys) -> Result<AccessLog, Error> {
    let record = principal_record(founder);
    let mut genesis = AccessEntry::unsigned(
        0,
        [0u8; 32],
        unix_time(),
        founder.id,
        EntryBody::Genesis {
            admins: vec![founder.id],
            quorum: 1,
            founder: record,
        },
    );
    genesis.sign(&founder.secret)?;
    let mut entries = vec![genesis];
    let mut state = verify_and_replay(&entries)?;

    let mut created = Vec::new();
    for label in ["meta", "public", "restricted"] {
        let scope_id = random_scope_id()?;
        let epoch_key = random_bytes::<32>()?;
        let mut create = AccessEntry::unsigned(
            state.next_seq,
            state.tip,
            unix_time(),
            founder.id,
            EntryBody::CreateScope {
                scope_id,
                label: label.into(),
                epoch_key: None,
            },
        );
        create.sign(&founder.secret)?;
        state.apply(&create)?;
        entries.push(create);

        let wrapped = wrap_scope_key(
            scope_id,
            1,
            founder.id,
            &founder.wrapping_public,
            &epoch_key,
        )?;
        let mut grant = AccessEntry::unsigned(
            state.next_seq,
            state.tip,
            unix_time(),
            founder.id,
            EntryBody::Grant {
                scope_id,
                epoch: 1,
                recipient_kind: 0,
                recipient_id: founder.id.as_bytes().to_vec(),
                wrapped_key: wrapped,
            },
        );
        grant.sign(&founder.secret)?;
        state.apply(&grant)?;
        entries.push(grant);
        created.push((label, scope_id, epoch_key));
    }

    if let Some((_, scope_id, epoch_key)) = created.iter().find(|(label, _, _)| *label == "public")
    {
        let mut publish = AccessEntry::unsigned(
            state.next_seq,
            state.tip,
            unix_time(),
            founder.id,
            EntryBody::Publish {
                scope_id: *scope_id,
                epoch: 1,
                key: epoch_key.to_vec(),
            },
        );
        publish.sign(&founder.secret)?;
        state.apply(&publish)?;
        entries.push(publish);
    }

    let policy_ref = atlas_core::policy_ref(Policy::default_source());
    let mut set_policy = AccessEntry::unsigned(
        state.next_seq,
        state.tip,
        unix_time(),
        founder.id,
        EntryBody::SetPolicyRef {
            policy_ref: policy_ref.as_bytes().to_vec(),
        },
    );
    set_policy.sign(&founder.secret)?;
    state.apply(&set_policy)?;
    entries.push(set_policy);

    let state = AccessLog::write_all(path, &entries)?;
    Ok(AccessLog::create(path, state))
}
