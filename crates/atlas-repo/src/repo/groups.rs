use atlas_accesslog::EntryBody;

use super::{GroupInfo, Repository};
use crate::error::Error;

impl Repository {
    pub fn create_group(&mut self, name: &str, members: &[String]) -> Result<(), Error> {
        if name.is_empty() {
            return Err(Error::Message("group name is empty".into()));
        }
        let mut ids = Vec::new();
        for member in members {
            ids.push(atlas_core::PrincipalId::from_bytes(
                crate::config::parse_id::<32>(member)?,
            ));
        }
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::CreateGroup {
                name: name.into(),
                members: ids,
            },
        )?;
        self.record_op("group create")?;
        Ok(())
    }

    pub fn add_group_member(&mut self, name: &str, principal: &str) -> Result<(), Error> {
        let member = atlas_core::PrincipalId::from_bytes(crate::config::parse_id::<32>(principal)?);
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::AddGroupMember {
                name: name.into(),
                member,
            },
        )?;
        let scopes = self.access.state.scopes_granted_to_group(name);
        for scope_id in scopes {
            let keys = self
                .scope_keys
                .get(&scope_id)
                .ok_or_else(|| Error::ScopeUnreadable(scope_id.to_string()))?
                .clone();
            self.grant_group_epoch(scope_id, keys.epoch, &keys.epoch_key, name)?;
        }
        self.record_op("group add")?;
        Ok(())
    }

    pub fn remove_group_member(&mut self, name: &str, principal: &str) -> Result<(), Error> {
        let member = atlas_core::PrincipalId::from_bytes(crate::config::parse_id::<32>(principal)?);
        let scopes = self.access.state.scopes_granted_to_group(name);
        self.access.append(
            self.keys_principal.id,
            &self.keys_principal.secret,
            EntryBody::RemoveGroupMember {
                name: name.into(),
                member,
            },
        )?;
        for scope_id in scopes {
            self.rotate_scope_id(scope_id)?;
        }
        self.refresh_keys_and_view()?;
        self.record_op("group remove")?;
        Ok(())
    }

    pub fn groups(&self) -> Result<Vec<GroupInfo>, Error> {
        Ok(self
            .access
            .state
            .groups
            .iter()
            .map(|(name, members)| GroupInfo {
                name: name.clone(),
                members: members.clone(),
            })
            .collect())
    }
}
