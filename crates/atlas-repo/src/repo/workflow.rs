use atlas_core::CommitId;
use atlas_diff::tree_changes;

use super::{BranchInfo, LogEntry, OpInfo, Repository, Status, validate_branch_name};
use crate::access::resolve_scope;
use crate::commit::{CommitInput, apply_scope_override, build_commit, view_from_scan};
use crate::error::Error;
use crate::scan::scan_working_copy;
use crate::view::{ViewTree, commit_visible, load_commit};

impl Repository {
    pub fn auto_snapshot(&mut self) -> Result<bool, Error> {
        if !self.config.auto_snapshot {
            return Ok(false);
        }
        self.snapshot()
    }

    pub fn snapshot(&mut self) -> Result<bool, Error> {
        let previous = self.current_view()?;
        let scanned = scan_working_copy(&self.root, &previous.entries, &self.pending_renames()?)?;
        let scanned = self.filter_scanned(scanned);
        let mut next = view_from_scan(
            &self.store,
            &self.access.state,
            &self.scope_keys,
            &self.policy,
            &scanned,
            true,
            Some(&previous),
        )?;
        self.carry_unchecked(&previous, &mut next);
        self.carry_conflicts(&previous, &mut next, &scanned)?;
        if next.entries == previous.entries && next.conflicts == previous.conflicts {
            self.write_wc(&next)?;
            return Ok(false);
        }
        self.write_pending(&next)?;
        Ok(true)
    }

    pub fn commit(&mut self, message: &str) -> Result<CommitId, Error> {
        self.commit_with_scope(message, None)
    }

    pub fn commit_with_scope(
        &mut self,
        message: &str,
        scope: Option<&str>,
    ) -> Result<CommitId, Error> {
        if message.trim().is_empty() {
            return Err(Error::Message("commit message is empty".into()));
        }
        self.prepare_mutation()?;
        let head = self.head_commit()?;
        let parent_view = match head {
            Some(id) => self.view_tree(id)?,
            None => ViewTree::default(),
        };
        let scanned =
            scan_working_copy(&self.root, &parent_view.entries, &self.pending_renames()?)?;
        let scanned = self.filter_scanned(scanned);
        let mut next = view_from_scan(
            &self.store,
            &self.access.state,
            &self.scope_keys,
            &self.policy,
            &scanned,
            true,
            Some(&parent_view),
        )?;
        self.carry_unchecked(&parent_view, &mut next);
        if let Some(label) = scope {
            let scope_id = resolve_scope(&self.access.state, label)?;
            self.require_scope(scope_id)?;
            apply_scope_override(
                &self.store,
                &self.scope_keys,
                &parent_view,
                &mut next,
                &scanned,
                scope_id,
            )?;
        }
        let current = self.current_view()?;
        self.carry_conflicts(&current, &mut next, &scanned)?;
        if next.entries == parent_view.entries
            && next.scopes == parent_view.scopes
            && next.conflicts == parent_view.conflicts
        {
            return Err(Error::NothingToCommit);
        }
        let change_id = self.pending_change_id()?;
        let id = build_commit(CommitInput {
            store: &self.store,
            access: &self.access.state,
            keys: &self.scope_keys,
            policy: &self.policy,
            author: self.keys_principal.id,
            secret: &self.keys_principal.secret,
            change_id,
            parents: head.into_iter().collect(),
            parent_view: &parent_view,
            next_view: &next,
            message: message.to_string(),
            reuse: None,
            time: None,
            allow_empty: false,
            provenance: self.commit_provenance(),
        })?;
        self.index.delete_meta("detached_head")?;
        let branch = self.head_branch()?;
        self.update_ref(&branch, Some(id))?;
        self.start_pending(&next)?;
        self.set_pending_renames(&[])?;
        self.record_op("commit")?;
        Ok(id)
    }

    pub fn status(&mut self) -> Result<Status, Error> {
        self.maybe_snapshot_for_read()?;
        let head = self.head_commit()?;
        let head_tree = match head {
            Some(id) => self.view_tree(id)?.entries,
            None => Vec::new(),
        };
        let current_view = self.working_view()?;
        Ok(Status {
            branch: self.head_branch()?,
            head,
            changes: tree_changes(&head_tree, &current_view.entries),
            conflicts: current_view.conflicts.keys().cloned().collect(),
        })
    }

    pub fn log(&mut self) -> Result<Vec<LogEntry>, Error> {
        self.log_path(None)
    }

    pub fn log_path(&mut self, path: Option<&str>) -> Result<Vec<LogEntry>, Error> {
        self.maybe_snapshot_for_read()?;
        let Some(head) = self.head_commit()? else {
            return Ok(Vec::new());
        };
        let file_id = match path {
            Some(path) => self
                .view_tree(head)?
                .entries
                .iter()
                .find(|entry| entry.path == path)
                .map(|entry| entry.file_id)
                .or_else(|| {
                    self.current_view().ok().and_then(|view| {
                        view.entries
                            .iter()
                            .find(|entry| entry.path == path)
                            .map(|entry| entry.file_id)
                    })
                }),
            None => None,
        };
        if path.is_some() && file_id.is_none() {
            return Err(Error::Message(format!(
                "path {} is not in this view",
                path.unwrap_or_default()
            )));
        }
        let mut entries = Vec::new();
        for id in crate::history::log_walk(&self.store, &self.access.state, head)? {
            let commit = load_commit(&self.store, &self.access.state, id)?;
            if !commit_visible(&self.store, &self.scope_keys, id, &self.access.state)? {
                continue;
            }
            if let Some(file_id) = file_id
                && !self.commit_touches_file(id, file_id)?
            {
                continue;
            }
            entries.push(LogEntry {
                id,
                change_id: commit.change_id,
                time: commit.time,
                message: commit.message,
                provenance: commit.provenance,
            });
        }
        Ok(entries)
    }

    pub fn diff(&mut self, commit: Option<&str>) -> Result<String, Error> {
        self.maybe_snapshot_for_read()?;
        match commit {
            None => {
                let head_view = match self.head_commit()? {
                    Some(id) => self.view_tree(id)?,
                    None => ViewTree::default(),
                };
                let current = self.working_view()?;
                self.render_diff(&head_view, &current, true)
            }
            Some(spec) => {
                let id = self.resolve_commit(spec)?;
                let commit = load_commit(&self.store, &self.access.state, id)?;
                let parent_view = match commit.parents.first().copied() {
                    Some(parent) => self.view_tree(parent)?,
                    None => ViewTree::default(),
                };
                let tree = self.view_tree(id)?;
                self.render_diff(&parent_view, &tree, false)
            }
        }
    }

    pub fn branches(&self) -> Result<Vec<BranchInfo>, Error> {
        let current = self.head_branch()?;
        Ok(self
            .refs()
            .list_refs()?
            .into_iter()
            .map(|(name, target)| BranchInfo {
                current: name == current,
                name,
                target,
            })
            .collect())
    }

    pub fn create_branch(&mut self, name: &str) -> Result<(), Error> {
        self.prepare_mutation()?;
        validate_branch_name(name)?;
        self.require_ref(name)?;
        if self.refs().get_ref(name)?.is_some() {
            return Err(Error::BranchExists(name.into()));
        }
        let head = self.head_commit()?.ok_or_else(|| {
            Error::Message("cannot create a branch before the first commit".into())
        })?;
        self.update_ref(name, Some(head))?;
        self.remember_owned_ref(name)?;
        self.record_op("branch")?;
        Ok(())
    }

    pub fn checkout(&mut self, name: &str) -> Result<(), Error> {
        self.prepare_mutation()?;
        self.require_ref(name)?;
        let target = self
            .refs()
            .get_ref(name)?
            .ok_or_else(|| Error::BranchNotFound(name.into()))?
            .ok_or_else(|| Error::Message(format!("branch {name} has no commits")))?;
        let current = self.working_view()?;
        let target_view = self.view_tree(target)?;
        self.materialize_view(&current, &target_view)?;
        self.index.set_meta("head_branch", name)?;
        self.index.delete_meta("detached_head")?;
        self.remember_owned_ref(name)?;
        self.start_pending(&target_view)?;
        self.record_op("checkout")?;
        Ok(())
    }

    pub fn undo(&mut self) -> Result<i64, Error> {
        let start = self.index.cursor()?;
        if self.is_dirty()? {
            if self.config.auto_snapshot {
                if self.snapshot()? {
                    self.record_op("snapshot")?;
                }
            } else {
                return Err(Error::DirtyWorkingCopy);
            }
        }
        if start <= 1 {
            return Err(Error::NothingToUndo);
        }
        self.restore_op(start - 1)
    }

    pub fn op_log(&self) -> Result<Vec<OpInfo>, Error> {
        let cursor = self.index.cursor()?;
        Ok(self
            .index
            .list_ops()?
            .into_iter()
            .map(|op| OpInfo {
                current: op.id == cursor,
                id: op.id,
                command: op.command,
            })
            .collect())
    }

    pub fn op_restore(&mut self, id: i64) -> Result<i64, Error> {
        self.restore_op(id)
    }
}
