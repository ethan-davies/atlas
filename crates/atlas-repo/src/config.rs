use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use atlas_core::PrincipalId;
use serde::{Deserialize, Serialize};

use crate::error::Error;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteConfig {
    pub url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    pub principal_id: String,
    pub auto_snapshot: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub remotes: BTreeMap<String, RemoteConfig>,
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

    pub fn principal_id(&self) -> Result<PrincipalId, Error> {
        parse_id::<32>(&self.principal_id).map(PrincipalId::from_bytes)
    }
}

pub fn new_config(principal: PrincipalId) -> Config {
    Config {
        principal_id: principal.to_string(),
        auto_snapshot: true,
        remotes: BTreeMap::new(),
    }
}

pub fn parse_id<const N: usize>(hex: &str) -> Result<[u8; N], Error> {
    let bytes = hex::decode(hex).map_err(|_| Error::Config(format!("invalid hex id {hex}")))?;
    bytes
        .try_into()
        .map_err(|_| Error::Config(format!("invalid id length for {hex}")))
}

pub fn restrict_permissions(path: &Path) -> Result<(), Error> {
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
