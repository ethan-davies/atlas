use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::{random_bytes, unix_time};
use crate::error::Error;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Status {
    pub id: String,
    pub repo: String,
    pub change_id: String,
    pub commit: String,
    pub context: String,
    pub state: String,
    pub description: String,
    pub principal: String,
    pub time: i64,
}

pub struct StatusStore {
    path: PathBuf,
}

impl StatusStore {
    pub fn open(dir: &Path) -> Result<Self, Error> {
        fs::create_dir_all(dir)?;
        Ok(Self {
            path: dir.join("statuses.json"),
        })
    }

    pub fn post(&self, mut status: Status) -> Result<Status, Error> {
        let mut items = self.load()?;
        status.id = hex::encode(random_bytes::<8>()?);
        status.time = unix_time();
        items.push(status.clone());
        self.save(&items)?;
        Ok(status)
    }

    pub fn list(&self, repo: &str, change_id: &str, commit: &str) -> Result<Vec<Status>, Error> {
        Ok(self
            .load()?
            .into_iter()
            .filter(|item| {
                item.repo == repo
                    && (change_id.is_empty() || item.change_id == change_id)
                    && (commit.is_empty() || item.commit == commit)
            })
            .collect())
    }

    fn load(&self) -> Result<Vec<Status>, Error> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        Ok(serde_json::from_slice(&fs::read(&self.path)?)?)
    }

    fn save(&self, items: &[Status]) -> Result<(), Error> {
        fs::write(&self.path, serde_json::to_vec_pretty(items)?)?;
        Ok(())
    }
}
