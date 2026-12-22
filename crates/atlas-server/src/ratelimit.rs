use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use atlas_core::PrincipalId;
use serde::{Deserialize, Serialize};

use crate::config::unix_time;
use crate::error::Error;

#[derive(Serialize, Deserialize)]
struct RateFile {
    hits: HashMap<String, (i64, u32)>,
}

pub struct RateLimiter {
    limit: u32,
    window: i64,
    path: PathBuf,
    hits: Mutex<HashMap<PrincipalId, (i64, u32)>>,
}

impl RateLimiter {
    pub fn open(dir: &Path, limit: u32, window: i64) -> Result<Self, Error> {
        fs::create_dir_all(dir)?;
        let path = dir.join("ratelimit.json");
        let mut hits = HashMap::new();
        if path.exists() {
            let file: RateFile = serde_json::from_slice(&fs::read(&path)?)?;
            for (key, value) in file.hits {
                if let Ok(bytes) = hex::decode(&key)
                    && let Ok(principal) = PrincipalId::try_from_slice(&bytes)
                {
                    hits.insert(principal, value);
                }
            }
        }
        Ok(Self {
            limit,
            window,
            path,
            hits: Mutex::new(hits),
        })
    }

    pub fn new(limit: u32, window: i64) -> Self {
        Self {
            limit,
            window,
            path: PathBuf::new(),
            hits: Mutex::new(HashMap::new()),
        }
    }

    pub fn check(&self, principal: PrincipalId) -> Result<(), Error> {
        let now = unix_time();
        let mut hits = self.hits.lock().expect("rate limiter");
        let entry = hits.entry(principal).or_insert((now, 0));
        if now - entry.0 >= self.window {
            *entry = (now, 0);
        }
        if entry.1 >= self.limit {
            return Err(Error::RateLimited);
        }
        entry.1 += 1;
        if !self.path.as_os_str().is_empty() {
            let file = RateFile {
                hits: hits
                    .iter()
                    .map(|(id, value)| (hex::encode(id.as_bytes()), *value))
                    .collect(),
            };
            if let Ok(bytes) = serde_json::to_vec_pretty(&file) {
                let _ = fs::write(&self.path, bytes);
            }
        }
        Ok(())
    }
}
