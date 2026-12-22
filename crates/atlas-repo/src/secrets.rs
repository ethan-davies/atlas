use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use atlas_core::{BlobId, ScopeId};
use atlas_crypto::{generate_nonce, open, seal};
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::seal::ScopeKeys;

const NONCE_LEN: usize = 24;

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SecretCatalog {
    pub secrets: Vec<SecretRecord>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecretRecord {
    pub name: String,
    pub scope: String,
    pub blob: String,
}

impl SecretCatalog {
    pub fn get(&self, name: &str) -> Option<&SecretRecord> {
        self.secrets.iter().find(|secret| secret.name == name)
    }

    pub fn upsert(&mut self, record: SecretRecord) {
        if let Some(existing) = self
            .secrets
            .iter_mut()
            .find(|secret| secret.name == record.name)
        {
            *existing = record;
        } else {
            self.secrets.push(record);
            self.secrets.sort_by(|a, b| a.name.cmp(&b.name));
        }
    }
}

pub fn catalog_path(atlas_dir: &Path) -> PathBuf {
    atlas_dir.join("secrets.sealed")
}

pub fn load_catalog(path: &Path, keys: &ScopeKeys) -> Result<SecretCatalog, Error> {
    if !path.exists() {
        return Ok(SecretCatalog::default());
    }
    let sealed = fs::read(path)?;
    if sealed.len() < NONCE_LEN {
        return Err(Error::Message("secret catalog is truncated".into()));
    }
    let plaintext = open(&keys.layer_key, &sealed[..NONCE_LEN], &sealed[NONCE_LEN..])?;
    serde_json::from_slice(&plaintext).map_err(Error::from)
}

pub fn save_catalog(path: &Path, keys: &ScopeKeys, catalog: &SecretCatalog) -> Result<(), Error> {
    let plaintext = serde_json::to_vec(catalog)?;
    let nonce = generate_nonce()?;
    let ciphertext = seal(&keys.layer_key, &nonce, &plaintext)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    fs::write(path, out)?;
    crate::config::restrict_permissions(path)?;
    Ok(())
}

pub fn parse_blob(hex: &str) -> Result<BlobId, Error> {
    let bytes = hex::decode(hex).map_err(|_| Error::Message("invalid secret blob id".into()))?;
    BlobId::try_from_slice(&bytes).map_err(Error::from)
}

pub fn parse_scope(hex: &str) -> Result<ScopeId, Error> {
    let bytes = hex::decode(hex).map_err(|_| Error::Message("invalid secret scope id".into()))?;
    ScopeId::try_from_slice(&bytes).map_err(Error::from)
}

pub fn validate_secret_name(name: &str) -> Result<(), Error> {
    if name.is_empty()
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains("..")
        || name.contains('\\')
    {
        return Err(Error::Message(format!("invalid secret name {name}")));
    }
    Ok(())
}

pub fn matching_secrets<'a>(catalog: &'a SecretCatalog, prefix: &str) -> Vec<&'a SecretRecord> {
    catalog
        .secrets
        .iter()
        .filter(|secret| {
            secret.name == prefix
                || secret
                    .name
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
        .collect()
}

pub fn env_name(secret: &str) -> String {
    secret
        .rsplit('/')
        .next()
        .unwrap_or(secret)
        .replace('-', "_")
        .to_ascii_uppercase()
}

pub fn render_template(template: &str, values: &BTreeMap<String, String>) -> Result<String, Error> {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err(Error::Message("unterminated secret placeholder".into()));
        };
        let name = after[..end].trim();
        let value = values
            .get(name)
            .ok_or_else(|| Error::Message(format!("unknown secret {name}")))?;
        out.push_str(value);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn ensure_ignored(root: &Path, name: &str) -> Result<(), Error> {
    let path = root.join(".atlasignore");
    let mut text = if path.exists() {
        fs::read_to_string(&path)?
    } else {
        String::new()
    };
    if !text.lines().any(|line| line.trim() == name) {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(name);
        text.push('\n');
        fs::write(path, text)?;
    }
    Ok(())
}
