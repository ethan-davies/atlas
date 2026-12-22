use atlas_core::{CommitId, RefFlags, ScopeId, WriteAudience};

use super::Repository;
use crate::error::Error;
use crate::reflog::append_local_ref_update;

impl Repository {
    pub(crate) fn update_ref(&mut self, name: &str, target: Option<CommitId>) -> Result<(), Error> {
        self.require_ref(name)?;
        let old = self.refs().get_ref(name)?.flatten();
        self.refs().set_ref(name, target)?;
        self.ensure_ref_meta(name)?;
        self.remember_owned_ref(name)?;
        if old != target && (old.is_some() || target.is_some()) {
            append_local_ref_update(
                &self.atlas_dir(),
                name,
                old,
                target,
                self.keys_principal.id,
                &self.keys_principal.secret,
            )?;
        }
        Ok(())
    }

    pub fn has_branch(&self, name: &str) -> Result<bool, Error> {
        Ok(self.refs().get_ref(name)?.is_some())
    }

    pub fn set_branch_meta(
        &mut self,
        name: &str,
        visibility: Option<&str>,
        protect: bool,
        fast_forward_only: bool,
    ) -> Result<(), Error> {
        self.ensure_ref_meta(name)?;
        let (current_visibility, write_scopes, write_principals, flags) = self
            .refs()
            .get_ref_meta(name)?
            .ok_or_else(|| Error::Message(format!("missing ref metadata for {name}")))?;
        let visibility = if let Some(scope) = visibility {
            crate::access::resolve_scope(&self.access.state, scope)?.to_string()
        } else {
            current_visibility
        };
        let mut flags = RefFlags::from_bits(flags)?;
        if protect {
            flags.protected = true;
        }
        if fast_forward_only {
            flags.fast_forward_only = true;
        }
        self.refs().set_ref_meta(
            name,
            &visibility,
            &write_scopes,
            &write_principals,
            flags.bits(),
        )?;
        self.record_op("branch")?;
        Ok(())
    }

    pub(crate) fn ensure_ref_meta(&self, name: &str) -> Result<(), Error> {
        if self.refs().get_ref_meta(name)?.is_some() {
            return Ok(());
        }
        let meta = self.access.state.scope_by_label("meta")?.id;
        self.refs().set_ref_meta(
            name,
            &meta.to_string(),
            &meta.to_string(),
            "",
            RefFlags {
                fast_forward_only: false,
                require_review: false,
                protected: false,
                immutable: false,
            }
            .bits(),
        )?;
        Ok(())
    }

    pub(crate) fn ref_write_audience(&self, name: &str) -> Result<WriteAudience, Error> {
        self.ensure_ref_meta(name)?;
        let (_, scopes, principals, _) = self
            .refs()
            .get_ref_meta(name)?
            .ok_or_else(|| Error::Message(format!("missing ref metadata for {name}")))?;
        Ok(WriteAudience {
            scopes: parse_scope_list(&scopes)?,
            principals: parse_principal_list(&principals)?,
        })
    }

    pub(crate) fn ref_flags(&self, name: &str) -> Result<RefFlags, Error> {
        self.ensure_ref_meta(name)?;
        let (_, _, _, flags) = self
            .refs()
            .get_ref_meta(name)?
            .ok_or_else(|| Error::Message(format!("missing ref metadata for {name}")))?;
        RefFlags::from_bits(flags).map_err(Error::from)
    }

    pub(crate) fn ref_visibility(&self, name: &str) -> Result<ScopeId, Error> {
        self.ensure_ref_meta(name)?;
        let (visibility, _, _, _) = self
            .refs()
            .get_ref_meta(name)?
            .ok_or_else(|| Error::Message(format!("missing ref metadata for {name}")))?;
        let bytes = hex::decode(&visibility)
            .map_err(|_| Error::Message(format!("invalid visibility for {name}")))?;
        ScopeId::try_from_slice(&bytes).map_err(Error::from)
    }

    pub(crate) fn reconcile_ref_logs(&mut self) -> Result<(), Error> {
        let refs = self.refs().list_refs()?;
        for (name, target) in refs {
            let path = crate::reflog::reflog_path(&self.atlas_dir(), &name);
            let entries = crate::reflog::read_reflog(&path)?;
            let logged = entries.last().and_then(|entry| entry.new);
            if logged != target && (logged.is_some() || target.is_some()) {
                append_local_ref_update(
                    &self.atlas_dir(),
                    &name,
                    logged,
                    target,
                    self.keys_principal.id,
                    &self.keys_principal.secret,
                )?;
            }
        }
        Ok(())
    }
}

fn parse_scope_list(text: &str) -> Result<Vec<ScopeId>, Error> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    text.split(',')
        .map(|item| {
            let bytes = hex::decode(item).map_err(|_| Error::Message("invalid scope id".into()))?;
            ScopeId::try_from_slice(&bytes).map_err(Error::from)
        })
        .collect()
}

fn parse_principal_list(text: &str) -> Result<Vec<atlas_core::PrincipalId>, Error> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    text.split(',')
        .map(|item| {
            let bytes =
                hex::decode(item).map_err(|_| Error::Message("invalid principal id".into()))?;
            atlas_core::PrincipalId::try_from_slice(&bytes).map_err(Error::from)
        })
        .collect()
}
