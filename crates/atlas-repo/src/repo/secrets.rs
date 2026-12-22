use std::collections::BTreeMap;
use std::fs;
use std::process::Command;

use super::Repository;
use crate::access::resolve_scope;
use crate::error::Error;
use crate::seal::{get_blob, put_blob};
use crate::secrets::{
    SecretRecord, catalog_path, ensure_ignored, env_name, load_catalog, matching_secrets,
    parse_blob, parse_scope, render_template, save_catalog, validate_secret_name,
};

impl Repository {
    pub fn secret_set(
        &mut self,
        name: &str,
        value: &str,
        scope: Option<&str>,
    ) -> Result<(), Error> {
        self.require_write()?;
        self.require_secrets()?;
        validate_secret_name(name)?;
        let scope_id = resolve_scope(&self.access.state, scope.unwrap_or("restricted"))?;
        self.require_scope(scope_id)?;
        let keys = self
            .scope_keys
            .get(&scope_id)
            .ok_or_else(|| Error::ScopeUnreadable(scope.unwrap_or("restricted").into()))?;
        let blob = put_blob(&self.store, scope_id, keys, value.as_bytes())?;
        let meta = self.meta_keys()?;
        let path = catalog_path(&self.atlas_dir());
        let mut catalog = load_catalog(&path, meta)?;
        catalog.upsert(SecretRecord {
            name: name.into(),
            scope: scope_id.to_string(),
            blob: blob.to_string(),
        });
        save_catalog(&path, meta, &catalog)?;
        self.record_op("secrets set")?;
        Ok(())
    }

    pub fn secret_get(&self, name: &str) -> Result<String, Error> {
        self.require_read()?;
        self.require_secrets()?;
        let bytes = self.secret_bytes(name)?;
        String::from_utf8(bytes).map_err(|_| Error::Message("secret is not valid UTF-8".into()))
    }

    pub fn secret_list(&self) -> Result<Vec<String>, Error> {
        self.require_read()?;
        self.require_secrets()?;
        let catalog = load_catalog(&catalog_path(&self.atlas_dir()), self.meta_keys()?)?;
        Ok(catalog
            .secrets
            .into_iter()
            .filter(|secret| {
                parse_scope(&secret.scope)
                    .ok()
                    .is_some_and(|scope| self.scope_keys.contains_key(&scope))
            })
            .map(|secret| secret.name)
            .collect())
    }

    pub fn secret_render(
        &self,
        template_path: &str,
        output: Option<&str>,
    ) -> Result<String, Error> {
        self.require_read()?;
        self.require_secrets()?;
        let template = fs::read_to_string(self.root.join(template_path))?;
        let catalog = load_catalog(&catalog_path(&self.atlas_dir()), self.meta_keys()?)?;
        let mut values = BTreeMap::new();
        for secret in &catalog.secrets {
            if let Ok(value) = self.secret_bytes(&secret.name) {
                values.insert(
                    secret.name.clone(),
                    String::from_utf8(value)
                        .map_err(|_| Error::Message("secret is not valid UTF-8".into()))?,
                );
            }
        }
        let rendered = render_template(&template, &values)?;
        if let Some(output) = output {
            let path = self.root.join(output);
            fs::write(&path, &rendered)?;
            crate::config::restrict_permissions(&path)?;
            ensure_ignored(&self.root, output)?;
        }
        Ok(rendered)
    }

    pub fn run_with_secrets(&self, prefix: &str, command: &[String]) -> Result<i32, Error> {
        if command.is_empty() {
            return Err(Error::Message("missing command".into()));
        }
        self.require_read()?;
        self.require_secrets()?;
        let catalog = load_catalog(&catalog_path(&self.atlas_dir()), self.meta_keys()?)?;
        let mut cmd = Command::new(&command[0]);
        cmd.args(&command[1..]).current_dir(&self.root);
        for secret in matching_secrets(&catalog, prefix) {
            let value = self.secret_bytes(&secret.name)?;
            let value = String::from_utf8(value)
                .map_err(|_| Error::Message("secret is not valid UTF-8".into()))?;
            cmd.env(env_name(&secret.name), value);
        }
        let status = cmd.status()?;
        Ok(status.code().unwrap_or(1))
    }

    fn secret_bytes(&self, name: &str) -> Result<Vec<u8>, Error> {
        validate_secret_name(name)?;
        let catalog = load_catalog(&catalog_path(&self.atlas_dir()), self.meta_keys()?)?;
        let record = catalog
            .get(name)
            .ok_or_else(|| Error::Message(format!("unknown secret {name}")))?;
        let scope_id = parse_scope(&record.scope)?;
        let keys = self
            .scope_keys
            .get(&scope_id)
            .ok_or_else(|| Error::ScopeUnreadable(scope_id.to_string()))?;
        get_blob(&self.store, scope_id, keys, parse_blob(&record.blob)?)
    }

    fn meta_keys(&self) -> Result<&crate::seal::ScopeKeys, Error> {
        let meta = self.access.state.scope_by_label("meta")?.id;
        self.scope_keys
            .get(&meta)
            .ok_or_else(|| Error::ScopeUnreadable("meta".into()))
    }
}
