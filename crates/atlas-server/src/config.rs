use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Error;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerConfig {
    pub listen: String,
    pub http_listen: String,
    pub data_dir: PathBuf,
    pub session_ttl: i64,
    pub rate_limit: u32,
    pub rate_window: i64,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: "127.0.0.1:7420".into(),
            http_listen: "127.0.0.1:7421".into(),
            data_dir: PathBuf::from("atlasd-data"),
            session_ttl: 3600,
            rate_limit: 120,
            rate_window: 60,
            tls_cert: None,
            tls_key: None,
        }
    }
}

impl ServerConfig {
    pub fn load(path: &Path) -> Result<Self, Error> {
        if !path.exists() {
            return Ok(Self::default());
        }
        Ok(toml::from_str(&fs::read_to_string(path)?)?)
    }

    pub fn save(&self, path: &Path) -> Result<(), Error> {
        fs::write(
            path,
            toml::to_string_pretty(self).map_err(|err| Error::Message(err.to_string()))?,
        )?;
        Ok(())
    }

    pub fn listen_addr(&self) -> Result<SocketAddr, Error> {
        self.listen
            .parse()
            .map_err(|_| Error::Message(format!("invalid listen address {}", self.listen)))
    }

    pub fn http_addr(&self) -> Result<SocketAddr, Error> {
        self.http_listen
            .parse()
            .map_err(|_| Error::Message(format!("invalid http address {}", self.http_listen)))
    }
}

pub fn unix_time() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|_| Error::Message("rng failed".into()))?;
    Ok(bytes)
}
