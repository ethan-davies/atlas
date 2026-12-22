use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use atlas_core::PrincipalId;
use serde::{Deserialize, Serialize};

use crate::config::unix_time;
use crate::error::Error;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditRecord {
    pub time: i64,
    pub principal: Option<String>,
    pub action: String,
    pub detail: String,
}

pub struct AuditLog {
    path: PathBuf,
}

impl AuditLog {
    pub fn open(dir: &Path) -> Result<Self, Error> {
        fs::create_dir_all(dir)?;
        Ok(Self {
            path: dir.join("audit.log"),
        })
    }

    pub fn append(
        &self,
        principal: Option<PrincipalId>,
        action: &str,
        detail: &str,
    ) -> Result<(), Error> {
        let record = AuditRecord {
            time: unix_time(),
            principal: principal.map(|id| id.to_string()),
            action: action.into(),
            detail: detail.into(),
        };
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{}", serde_json::to_string(&record)?)?;
        Ok(())
    }

    pub fn read(
        &self,
        cursor: usize,
        limit: usize,
    ) -> Result<(Vec<AuditRecord>, Option<usize>), Error> {
        if !self.path.exists() {
            return Ok((Vec::new(), None));
        }
        let text = fs::read_to_string(&self.path)?;
        let records: Vec<AuditRecord> = text
            .lines()
            .filter(|line| !line.is_empty())
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        let end = (cursor + limit).min(records.len());
        let next = if end < records.len() { Some(end) } else { None };
        Ok((records[cursor.min(records.len())..end].to_vec(), next))
    }
}
