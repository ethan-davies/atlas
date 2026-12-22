use std::collections::BTreeMap;

use atlas_core::{Conflict, ConflictSide, FileId, ScopeId, TreeEntry};
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::view::ViewTree;

pub const HIDDEN_MARKER: &[u8] = b"[hidden]\n";

pub fn render_conflict(
    conflict: &Conflict,
    mut side_bytes: impl FnMut(&ConflictSide) -> Result<Option<Vec<u8>>, Error>,
) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for (index, side) in conflict.sides.iter().enumerate() {
        if index == 0 {
            out.extend_from_slice(b"<<<<<<<\n");
        } else {
            out.extend_from_slice(b"=======\n");
        }
        if conflict.hidden_side && index > 0 {
            out.extend_from_slice(HIDDEN_MARKER);
            continue;
        }
        match side_bytes(side)? {
            Some(bytes) => {
                out.extend_from_slice(&bytes);
                if !out.ends_with(b"\n") {
                    out.push(b'\n');
                }
            }
            None => out.extend_from_slice(HIDDEN_MARKER),
        }
    }
    if conflict.hidden_side && conflict.sides.len() < 2 {
        out.extend_from_slice(b"=======\n");
        out.extend_from_slice(HIDDEN_MARKER);
    }
    out.extend_from_slice(b">>>>>>>\n");
    Ok(out)
}

pub fn side_from_entry(entry: &TreeEntry, scope: ScopeId) -> ConflictSide {
    ConflictSide {
        blob_refs: entry.blob_refs.clone(),
        mode: entry.mode,
        scope,
    }
}

pub fn apply_layer_conflicts(
    view: &mut ViewTree,
    scope_id: ScopeId,
    ops: &[atlas_core::Op],
    conflicts: &[Conflict],
) {
    for op in ops {
        match op {
            atlas_core::Op::Put { path, .. }
            | atlas_core::Op::Delete { path }
            | atlas_core::Op::SetMode { path, .. } => {
                view.conflicts.remove(path);
                view.conflict_seals.remove(path);
            }
            atlas_core::Op::Rename { from, to, .. } => {
                if let Some(mut conflict) = view.conflicts.remove(from) {
                    conflict.path = to.clone();
                    view.conflicts.insert(to.clone(), conflict);
                }
                if let Some(seal) = view.conflict_seals.remove(from) {
                    view.conflict_seals.insert(to.clone(), seal);
                }
            }
        }
    }
    for conflict in conflicts {
        let replace = match view.conflicts.get(&conflict.path) {
            Some(existing) => existing.hidden_side && !conflict.hidden_side,
            None => true,
        };
        if replace {
            view.conflicts
                .insert(conflict.path.clone(), conflict.clone());
            view.conflict_seals.insert(conflict.path.clone(), scope_id);
        }
    }
}

pub fn retain_unresolved(
    previous: &BTreeMap<String, Conflict>,
    files: &BTreeMap<String, Vec<u8>>,
    rendered: &BTreeMap<String, Vec<u8>>,
) -> BTreeMap<String, Conflict> {
    previous
        .iter()
        .filter(|(path, _)| match (files.get(*path), rendered.get(*path)) {
            (Some(bytes), Some(markers)) => bytes == markers,
            _ => false,
        })
        .map(|(path, conflict)| (path.clone(), conflict.clone()))
        .collect()
}

pub fn conflict_entry(path: &str, file_id: FileId, side: &ConflictSide) -> TreeEntry {
    TreeEntry {
        path: path.to_string(),
        file_id,
        blob_refs: side.blob_refs.clone(),
        mode: side.mode,
    }
}

#[derive(Serialize, Deserialize, Default)]
struct ConflictCache {
    conflicts: BTreeMap<String, ConflictWire>,
    seals: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct ConflictWire {
    path: String,
    file_id: String,
    base: Option<ConflictSideWire>,
    sides: Vec<ConflictSideWire>,
    hidden_side: bool,
}

#[derive(Serialize, Deserialize)]
struct ConflictSideWire {
    blob_refs: Vec<String>,
    mode: u32,
    scope: String,
}

pub fn encode_conflicts(
    conflicts: &BTreeMap<String, Conflict>,
    seals: &BTreeMap<String, ScopeId>,
) -> Result<String, Error> {
    let cache = ConflictCache {
        conflicts: conflicts
            .iter()
            .map(|(path, conflict)| (path.clone(), conflict_to_wire(conflict)))
            .collect(),
        seals: seals
            .iter()
            .map(|(path, scope)| (path.clone(), scope.to_string()))
            .collect(),
    };
    Ok(serde_json::to_string(&cache)?)
}

pub type DecodedConflicts = (BTreeMap<String, Conflict>, BTreeMap<String, ScopeId>);

pub fn decode_conflicts(text: &str) -> Result<DecodedConflicts, Error> {
    if text.is_empty() || text == "[]" {
        return Ok((BTreeMap::new(), BTreeMap::new()));
    }
    let cache: ConflictCache = serde_json::from_str(text)?;
    let mut conflicts = BTreeMap::new();
    for (path, wire) in cache.conflicts {
        conflicts.insert(path, conflict_from_wire(wire)?);
    }
    let mut seals = BTreeMap::new();
    for (path, hex) in cache.seals {
        let bytes = hex::decode(&hex).map_err(|_| Error::Message("invalid scope id".into()))?;
        seals.insert(path, ScopeId::try_from_slice(&bytes)?);
    }
    Ok((conflicts, seals))
}

fn conflict_to_wire(conflict: &Conflict) -> ConflictWire {
    ConflictWire {
        path: conflict.path.clone(),
        file_id: conflict.file_id.to_string(),
        base: conflict.base.as_ref().map(side_to_wire),
        sides: conflict.sides.iter().map(side_to_wire).collect(),
        hidden_side: conflict.hidden_side,
    }
}

fn side_to_wire(side: &ConflictSide) -> ConflictSideWire {
    ConflictSideWire {
        blob_refs: side.blob_refs.iter().map(ToString::to_string).collect(),
        mode: side.mode,
        scope: side.scope.to_string(),
    }
}

fn conflict_from_wire(wire: ConflictWire) -> Result<Conflict, Error> {
    let file_bytes =
        hex::decode(&wire.file_id).map_err(|_| Error::Message("invalid file id".into()))?;
    let mut sides = Vec::new();
    for side in wire.sides {
        sides.push(side_from_wire(side)?);
    }
    Ok(Conflict {
        path: wire.path,
        file_id: FileId::try_from_slice(&file_bytes)?,
        base: wire.base.map(side_from_wire).transpose()?,
        sides,
        hidden_side: wire.hidden_side,
    })
}

fn side_from_wire(side: ConflictSideWire) -> Result<ConflictSide, Error> {
    let mut blob_refs = Vec::new();
    for hex in side.blob_refs {
        let bytes = hex::decode(&hex).map_err(|_| Error::Message("invalid blob id".into()))?;
        blob_refs.push(atlas_core::BlobId::try_from_slice(&bytes)?);
    }
    let scope_bytes =
        hex::decode(&side.scope).map_err(|_| Error::Message("invalid scope id".into()))?;
    Ok(ConflictSide {
        blob_refs,
        mode: side.mode,
        scope: ScopeId::try_from_slice(&scope_bytes)?,
    })
}
