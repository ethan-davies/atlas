use std::collections::BTreeMap;
use std::fs;

use atlas_core::{ChangeId, CommitId, ScopeId, TreeEntry};
use atlas_diff::{tree_changes, unified_file_diff};

use super::Repository;
use crate::commit::{CommitInput, build_commit, view_from_scan};
use crate::error::Error;
use crate::rand::random_change_id;
use crate::scan::scan_working_copy;
use crate::seal::read_blob;
use crate::tree::materialize;
use crate::view::{ViewTree, view_at};

impl Repository {
    pub(crate) fn write_pending(&mut self, view: &ViewTree) -> Result<(), Error> {
        let parent = self.head_commit()?;
        let change_id = match self.index.get_meta("pending_change_id")? {
            Some(hex) => parse_change_id(&hex)?,
            None => random_change_id()?,
        };
        self.index
            .set_meta("pending_change_id", &change_id.to_string())?;
        let parent_view = match parent {
            Some(id) => self.view_tree(id)?,
            None => ViewTree::default(),
        };
        if view.entries != parent_view.entries
            || view.scopes != parent_view.scopes
            || view.conflicts != parent_view.conflicts
        {
            let id = build_commit(CommitInput {
                store: &self.store,
                access: &self.access.state,
                keys: &self.scope_keys,
                policy: &self.policy,
                author: self.keys_principal.id,
                secret: &self.keys_principal.secret,
                change_id,
                parents: parent.into_iter().collect(),
                parent_view: &parent_view,
                next_view: view,
                message: String::new(),
                reuse: None,
                time: None,
                allow_empty: false,
                provenance: self.commit_provenance(),
            })?;
            self.index.set_meta("pending_commit", &id.to_string())?;
        }
        self.write_wc(view)?;
        Ok(())
    }

    pub(crate) fn start_pending(&mut self, view: &ViewTree) -> Result<(), Error> {
        let change_id = random_change_id()?;
        self.index
            .set_meta("pending_change_id", &change_id.to_string())?;
        self.write_wc(view)?;
        self.set_pending_renames(&[])?;
        Ok(())
    }

    pub(crate) fn write_wc(&self, view: &ViewTree) -> Result<(), Error> {
        let tree_id = self.store.put_tree(&view.entries)?;
        self.index.set_meta("wc_tree", &hex::encode(tree_id))?;
        self.index
            .set_meta("wc_scopes", &encode_scope_map(&view.scopes)?)?;
        self.index.set_meta(
            "wc_conflicts",
            &crate::conflict::encode_conflicts(&view.conflicts, &view.conflict_seals)?,
        )?;
        Ok(())
    }

    pub(crate) fn pending_renames(&self) -> Result<Vec<crate::rename::PendingRename>, Error> {
        match self.index.get_meta("pending_renames")? {
            Some(text) => crate::rename::decode_renames(&text),
            None => Ok(Vec::new()),
        }
    }

    pub(crate) fn set_pending_renames(
        &self,
        renames: &[crate::rename::PendingRename],
    ) -> Result<(), Error> {
        if renames.is_empty() {
            self.index.delete_meta("pending_renames")?;
        } else {
            self.index
                .set_meta("pending_renames", &crate::rename::encode_renames(renames)?)?;
        }
        Ok(())
    }

    pub(crate) fn entry_bytes(&self, view: &ViewTree, entry: &TreeEntry) -> Result<Vec<u8>, Error> {
        self.blob_bytes(view, entry)
    }

    pub(crate) fn partial_view_warning(&self) -> Result<Option<String>, Error> {
        let hidden = self
            .access
            .state
            .scopes
            .values()
            .filter(|scope| !scope.deleted && !self.scope_keys.contains_key(&scope.id))
            .count();
        if hidden == 0 {
            Ok(None)
        } else {
            Ok(Some(
                "current view is partial; bisect may miss the introducing change".into(),
            ))
        }
    }

    pub(crate) fn view_tree(&self, id: CommitId) -> Result<ViewTree, Error> {
        view_at(
            &self.store,
            &self.index,
            &self.access.state,
            &self.scope_keys,
            self.keys_principal.id,
            id,
        )
    }

    pub(crate) fn current_view(&self) -> Result<ViewTree, Error> {
        if let Some(hex) = self.index.get_meta("wc_tree")? {
            let entries = self.store.get_tree(parse_tree_id(&hex)?)?;
            let scopes = match self.index.get_meta("wc_scopes")? {
                Some(text) => decode_scope_map(&text)?,
                None => BTreeMap::new(),
            };
            let conflicts = match self.index.get_meta("wc_conflicts")? {
                Some(text) => crate::conflict::decode_conflicts(&text)?,
                None => (BTreeMap::new(), BTreeMap::new()),
            };
            return Ok(ViewTree {
                entries,
                scopes,
                conflicts: conflicts.0,
                conflict_seals: conflicts.1,
            });
        }
        match self.head_commit()? {
            Some(id) => self.view_tree(id),
            None => Ok(ViewTree::default()),
        }
    }

    pub(crate) fn working_view(&self) -> Result<ViewTree, Error> {
        let previous = self.current_view()?;
        let scanned = scan_working_copy(&self.root, &previous.entries, &self.pending_renames()?)?;
        let scanned = self.filter_scanned(scanned);
        let mut view = view_from_scan(
            &self.store,
            &self.access.state,
            &self.scope_keys,
            &self.policy,
            &scanned,
            false,
            Some(&previous),
        )?;
        self.carry_unchecked(&previous, &mut view);
        self.carry_conflicts(&previous, &mut view, &scanned)?;
        Ok(view)
    }

    pub(crate) fn filter_scanned(
        &self,
        files: Vec<crate::scan::ScannedFile>,
    ) -> Vec<crate::scan::ScannedFile> {
        files
            .into_iter()
            .filter(|file| self.path_scanned(&file.path))
            .collect()
    }

    pub(crate) fn carry_unchecked(&self, previous: &ViewTree, next: &mut ViewTree) {
        for entry in &previous.entries {
            let present = next.entries.iter().any(|item| item.path == entry.path);
            if !self.checkout.carries_missing(&entry.path, present) {
                continue;
            }
            if next
                .entries
                .iter()
                .any(|item| item.path == entry.path || item.file_id == entry.file_id)
            {
                continue;
            }
            next.entries.push(entry.clone());
            if let Some(scope) = previous.scopes.get(&entry.path) {
                next.scopes.insert(entry.path.clone(), *scope);
            }
        }
        next.entries.sort_by(|a, b| a.path.cmp(&b.path));
    }

    pub(crate) fn carry_conflicts(
        &self,
        previous: &ViewTree,
        next: &mut ViewTree,
        scanned: &[crate::scan::ScannedFile],
    ) -> Result<(), Error> {
        if previous.conflicts.is_empty() {
            return Ok(());
        }
        let files: BTreeMap<_, _> = scanned
            .iter()
            .map(|file| (file.path.clone(), file.bytes.clone()))
            .collect();
        let mut rendered = BTreeMap::new();
        for (path, conflict) in &previous.conflicts {
            let bytes =
                crate::conflict::render_conflict(conflict, |side| self.conflict_side_bytes(side))?;
            rendered.insert(path.clone(), bytes);
        }
        next.conflicts = crate::conflict::retain_unresolved(&previous.conflicts, &files, &rendered);
        next.conflict_seals = previous
            .conflict_seals
            .iter()
            .filter(|(path, _)| next.conflicts.contains_key(*path))
            .map(|(path, scope)| (path.clone(), *scope))
            .collect();
        Ok(())
    }

    pub(crate) fn commit_touches_file(
        &self,
        id: CommitId,
        file_id: atlas_core::FileId,
    ) -> Result<bool, Error> {
        let commit = crate::view::load_commit(&self.store, &self.access.state, id)?;
        let current = self.view_tree(id)?;
        let parent = match commit.parents.first().copied() {
            Some(parent) => self.view_tree(parent)?,
            None => ViewTree::default(),
        };
        let before = parent.entries.iter().find(|entry| entry.file_id == file_id);
        let after = current
            .entries
            .iter()
            .find(|entry| entry.file_id == file_id);
        Ok(before != after)
    }

    pub(crate) fn is_dirty(&self) -> Result<bool, Error> {
        let working = self.working_view()?;
        let current = self.current_view()?;
        Ok(working.entries != current.entries
            || working.scopes != current.scopes
            || working.conflicts != current.conflicts)
    }

    pub(crate) fn pending_change_id(&self) -> Result<ChangeId, Error> {
        match self.index.get_meta("pending_change_id")? {
            Some(hex) => parse_change_id(&hex),
            None => random_change_id(),
        }
    }

    pub(crate) fn materialize_view(
        &self,
        current: &ViewTree,
        target: &ViewTree,
    ) -> Result<(), Error> {
        let current_entries: Vec<_> = current
            .entries
            .iter()
            .filter(|entry| self.path_materialized(&entry.path))
            .cloned()
            .collect();
        let target_entries: Vec<_> = target
            .entries
            .iter()
            .filter(|entry| self.path_materialized(&entry.path))
            .cloned()
            .collect();
        materialize(&self.root, &current_entries, &target_entries, |entry| {
            if let Some(conflict) = target.conflicts.get(&entry.path) {
                return crate::conflict::render_conflict(conflict, |side| {
                    self.conflict_side_bytes(side)
                });
            }
            self.blob_bytes(target, entry)
        })
    }

    fn conflict_side_bytes(
        &self,
        side: &atlas_core::ConflictSide,
    ) -> Result<Option<Vec<u8>>, Error> {
        if !self.scope_keys.contains_key(&side.scope) {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        for blob in &side.blob_refs {
            bytes.extend(read_blob(
                &self.store,
                &self.access.state,
                &self.scope_keys,
                side.scope,
                *blob,
            )?);
        }
        Ok(Some(bytes))
    }

    fn blob_bytes(&self, view: &ViewTree, entry: &TreeEntry) -> Result<Vec<u8>, Error> {
        let blob = entry
            .blob_refs
            .first()
            .copied()
            .ok_or_else(|| Error::Message(format!("missing blob for {}", entry.path)))?;
        let scope_id = view
            .scopes
            .get(&entry.path)
            .copied()
            .ok_or_else(|| Error::Message(format!("missing scope for {}", entry.path)))?;
        read_blob(
            &self.store,
            &self.access.state,
            &self.scope_keys,
            scope_id,
            blob,
        )
    }

    pub(crate) fn render_diff(
        &self,
        before: &ViewTree,
        after: &ViewTree,
        working_copy: bool,
    ) -> Result<String, Error> {
        let mut out = String::new();
        for change in tree_changes(&before.entries, &after.entries) {
            let old = before
                .entries
                .iter()
                .find(|entry| entry.path == change.path);
            let new = after.entries.iter().find(|entry| entry.path == change.path);
            let old_bytes = match old {
                Some(entry) => Some(self.blob_bytes(before, entry)?),
                None => None,
            };
            let new_bytes = match new {
                Some(entry) if working_copy => Some(self.working_bytes(&entry.path)?),
                Some(entry) => Some(self.blob_bytes(after, entry)?),
                None => None,
            };
            out.push_str(&unified_file_diff(
                &change.path,
                old_bytes.as_deref(),
                new_bytes.as_deref(),
            ));
        }
        Ok(out)
    }

    fn working_bytes(&self, path: &str) -> Result<Vec<u8>, Error> {
        let mut fs_path = self.root.clone();
        for part in path.split('/') {
            fs_path.push(part);
        }
        Ok(fs::read(fs_path)?)
    }
}

fn encode_scope_map(scopes: &BTreeMap<String, ScopeId>) -> Result<String, Error> {
    let mapped: BTreeMap<_, _> = scopes
        .iter()
        .map(|(path, scope)| (path.clone(), scope.to_string()))
        .collect();
    Ok(serde_json::to_string(&mapped)?)
}

fn decode_scope_map(text: &str) -> Result<BTreeMap<String, ScopeId>, Error> {
    let mapped: BTreeMap<String, String> = serde_json::from_str(text)?;
    let mut scopes = BTreeMap::new();
    for (path, hex) in mapped {
        let bytes = hex::decode(hex).map_err(|_| Error::Message("invalid scope id".into()))?;
        scopes.insert(path, ScopeId::try_from_slice(&bytes)?);
    }
    Ok(scopes)
}

fn parse_tree_id(hex: &str) -> Result<[u8; 32], Error> {
    let bytes = hex::decode(hex).map_err(|_| Error::Message(format!("invalid tree id {hex}")))?;
    bytes
        .try_into()
        .map_err(|_| Error::Message(format!("invalid tree id {hex}")))
}

fn parse_change_id(hex: &str) -> Result<ChangeId, Error> {
    let bytes = hex::decode(hex).map_err(|_| Error::Message(format!("invalid change id {hex}")))?;
    ChangeId::try_from_slice(&bytes).map_err(Error::from)
}
