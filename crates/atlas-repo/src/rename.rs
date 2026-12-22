use atlas_core::FileId;
use serde::{Deserialize, Serialize};

use crate::error::Error;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingRename {
    pub from: String,
    pub to: String,
    pub file_id: FileId,
}

#[derive(Serialize, Deserialize)]
struct PendingRenameWire {
    from: String,
    to: String,
    file_id: String,
}

pub fn encode_renames(renames: &[PendingRename]) -> Result<String, Error> {
    let wire: Vec<_> = renames
        .iter()
        .map(|rename| PendingRenameWire {
            from: rename.from.clone(),
            to: rename.to.clone(),
            file_id: rename.file_id.to_string(),
        })
        .collect();
    Ok(serde_json::to_string(&wire)?)
}

pub fn decode_renames(text: &str) -> Result<Vec<PendingRename>, Error> {
    let wire: Vec<PendingRenameWire> = serde_json::from_str(text)?;
    let mut renames = Vec::new();
    for item in wire {
        let bytes =
            hex::decode(&item.file_id).map_err(|_| Error::Message("invalid file id".into()))?;
        renames.push(PendingRename {
            from: item.from,
            to: item.to,
            file_id: FileId::try_from_slice(&bytes)?,
        });
    }
    Ok(renames)
}

pub fn destination_id(renames: &[PendingRename], path: &str) -> Option<FileId> {
    renames
        .iter()
        .rev()
        .find(|rename| rename.to == path)
        .map(|rename| rename.file_id)
}

pub fn record_rename(renames: &mut Vec<PendingRename>, from: String, to: String, file_id: FileId) {
    if let Some(existing) = renames.iter_mut().find(|rename| rename.file_id == file_id) {
        existing.to = to;
        if existing.from == existing.to {
            let from = existing.from.clone();
            renames.retain(|rename| rename.file_id != file_id || rename.from != from);
        }
        return;
    }
    renames.push(PendingRename { from, to, file_id });
}
