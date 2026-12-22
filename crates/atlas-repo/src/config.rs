use std::fs;
use std::path::Path;

use atlas_core::{PrincipalId, ScopeId};
use atlas_crypto::{SigningSecret, VerifyingKey, verifying_key};
use serde::{Deserialize, Serialize};

use crate::error::Error;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    pub scope_id: String,
    pub principal_id: String,
    pub public_key: String,
    pub auto_snapshot: bool,
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = fs::read_to_string(path)?;
        toml::from_str(&text).map_err(|err| Error::Config(err.to_string()))
    }

    pub fn save(&self, path: &Path) -> Result<(), Error> {
        let text = toml::to_string_pretty(self).map_err(|err| Error::Config(err.to_string()))?;
        fs::write(path, text)?;
        Ok(())
    }

    pub fn scope_id(&self) -> Result<ScopeId, Error> {
        parse_id::<16>(&self.scope_id).map(ScopeId::from_bytes)
    }

    pub fn principal_id(&self) -> Result<PrincipalId, Error> {
        parse_id::<32>(&self.principal_id).map(PrincipalId::from_bytes)
    }

    pub fn verifying_key(&self) -> Result<VerifyingKey, Error> {
        parse_id::<32>(&self.public_key).map(VerifyingKey::from_bytes)
    }
}

pub fn write_secret(path: &Path, secret: &SigningSecret) -> Result<(), Error> {
    fs::write(path, secret.as_bytes())?;
    restrict_permissions(path)?;
    Ok(())
}

pub fn read_secret(path: &Path) -> Result<SigningSecret, Error> {
    let bytes = fs::read(path)?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| Error::Config("signing key must be 32 bytes".into()))?;
    Ok(SigningSecret::from_bytes(array))
}

pub fn new_config(scope_id: ScopeId, secret: &SigningSecret) -> Config {
    let public = verifying_key(secret);
    let principal = atlas_core::principal_id(public.as_bytes());
    Config {
        scope_id: scope_id.to_string(),
        principal_id: principal.to_string(),
        public_key: hex::encode(public.as_bytes()),
        auto_snapshot: true,
    }
}

fn parse_id<const N: usize>(hex: &str) -> Result<[u8; N], Error> {
    let bytes = hex::decode(hex).map_err(|_| Error::Config(format!("invalid hex id {hex}")))?;
    bytes
        .try_into()
        .map_err(|_| Error::Config(format!("invalid id length for {hex}")))
}

fn restrict_permissions(path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}
