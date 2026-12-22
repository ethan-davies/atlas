use std::fs;

use atlas_core::{CommitId, normalize_path};

use super::Repository;
use crate::blame::{BlameLine, blame_path};
use crate::commit::{CommitInput, build_commit};
use crate::error::Error;
use crate::history::{is_ancestor, merge_base};
use crate::merge::merge_views;
use crate::rebase::rebase_onto;
use crate::rename::record_rename;
use crate::view::{ViewTree, load_commit};

impl Repository {
    pub fn mv(&mut self, from: &str, to: &str) -> Result<(), Error> {
        self.prepare_mutation()?;
        let from = normalize_path(from)?;
        let to = normalize_path(to)?;
        if from == to {
            return Err(Error::Message("source and destination are the same".into()));
        }
        let current = self.working_view()?;
        let matches: Vec<_> = current
            .entries
            .iter()
            .filter(|entry| entry.path == from || entry.path.starts_with(&format!("{from}/")))
            .cloned()
            .collect();
        if matches.is_empty() {
            return Err(Error::Message(format!("path {from} is not tracked")));
        }
        let mut renames = self.pending_renames()?;
        let mut next = current.clone();
        for entry in matches {
            let dest = if entry.path == from {
                to.clone()
            } else {
                format!("{to}{}", &entry.path[from.len()..])
            };
            if next.entries.iter().any(|other| other.path == dest) {
                return Err(Error::Message(format!("destination {dest} already exists")));
            }
            let mut src = self.root.clone();
            for part in entry.path.split('/') {
                src.push(part);
            }
            let mut dst = self.root.clone();
            for part in dest.split('/') {
                dst.push(part);
            }
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::rename(&src, &dst)?;
            if let Some(item) = next
                .entries
                .iter_mut()
                .find(|item| item.file_id == entry.file_id)
            {
                item.path = dest.clone();
            }
            if let Some(scope) = next.scopes.remove(&entry.path) {
                next.scopes.insert(dest.clone(), scope);
            }
            if let Some(mut conflict) = next.conflicts.remove(&entry.path) {
                conflict.path = dest.clone();
                next.conflicts.insert(dest.clone(), conflict);
            }
            if let Some(seal) = next.conflict_seals.remove(&entry.path) {
                next.conflict_seals.insert(dest.clone(), seal);
            }
            record_rename(&mut renames, entry.path, dest, entry.file_id);
        }
        next.entries.sort_by(|a, b| a.path.cmp(&b.path));
        self.write_wc(&next)?;
        self.set_pending_renames(&renames)?;
        self.record_op("mv")?;
        Ok(())
    }

    pub fn merge(&mut self, other: &str) -> Result<CommitId, Error> {
        self.prepare_mutation()?;
        let head = self
            .head_commit()?
            .ok_or_else(|| Error::Message("cannot merge before the first commit".into()))?;
        let theirs_id = self.resolve_commit(other)?;
        if is_ancestor(&self.store, &self.access.state, theirs_id, head)? {
            return Ok(head);
        }
        if is_ancestor(&self.store, &self.access.state, head, theirs_id)? {
            let view = self.view_tree(theirs_id)?;
            let current = self.working_view()?;
            self.materialize_view(&current, &view)?;
            let branch = self.head_branch()?;
            self.update_ref(&branch, Some(theirs_id))?;
            self.start_pending(&view)?;
            self.record_op("merge")?;
            return Ok(theirs_id);
        }
        let base_id = merge_base(&self.store, &self.access.state, head, theirs_id)?;
        let base = match base_id {
            Some(id) => self.view_tree(id)?,
            None => ViewTree::default(),
        };
        let ours = self.view_tree(head)?;
        let theirs = self.view_tree(theirs_id)?;
        let merged = merge_views(
            &self.store,
            &self.access.state,
            &self.scope_keys,
            &base,
            &ours,
            &theirs,
        )?;
        let change_id = self.pending_change_id()?;
        let id = build_commit(CommitInput {
            store: &self.store,
            access: &self.access.state,
            keys: &self.scope_keys,
            policy: &self.policy,
            author: self.keys_principal.id,
            secret: &self.keys_principal.secret,
            change_id,
            parents: vec![head, theirs_id],
            parent_view: &ours,
            next_view: &merged.view,
            message: format!("merge {other}"),
            reuse: None,
            time: None,
            allow_empty: false,
            provenance: self.commit_provenance(),
        })?;
        let current = self.working_view()?;
        self.materialize_view(&current, &merged.view)?;
        let branch = self.head_branch()?;
        self.update_ref(&branch, Some(id))?;
        self.start_pending(&merged.view)?;
        self.record_op("merge")?;
        Ok(id)
    }

    pub fn rebase(&mut self, upstream: &str) -> Result<CommitId, Error> {
        self.prepare_mutation()?;
        let upstream_id = self.resolve_commit(upstream)?;
        let new_head = rebase_onto(self, upstream_id)?;
        let view = self.view_tree(new_head)?;
        let current = self.working_view()?;
        self.materialize_view(&current, &view)?;
        let branch = self.head_branch()?;
        self.update_ref(&branch, Some(new_head))?;
        self.start_pending(&view)?;
        self.record_op("rebase")?;
        Ok(new_head)
    }

    pub fn amend(&mut self, message: Option<&str>) -> Result<CommitId, Error> {
        self.prepare_mutation()?;
        let head = self
            .head_commit()?
            .ok_or_else(|| Error::Message("nothing to amend".into()))?;
        let commit = load_commit(&self.store, &self.access.state, head)?;
        let parent = commit.parents.first().copied();
        let parent_view = match parent {
            Some(id) => self.view_tree(id)?,
            None => ViewTree::default(),
        };
        let next = self.working_view()?;
        let id = build_commit(CommitInput {
            store: &self.store,
            access: &self.access.state,
            keys: &self.scope_keys,
            policy: &self.policy,
            author: self.keys_principal.id,
            secret: &self.keys_principal.secret,
            change_id: commit.change_id,
            parents: commit.parents,
            parent_view: &parent_view,
            next_view: &next,
            message: message.unwrap_or(&commit.message).to_string(),
            reuse: None,
            time: None,
            allow_empty: false,
            provenance: self.commit_provenance(),
        })?;
        let branch = self.head_branch()?;
        self.update_ref(&branch, Some(id))?;
        self.start_pending(&next)?;
        self.record_op("amend")?;
        Ok(id)
    }

    pub fn resolve(&mut self, path: Option<&str>) -> Result<Vec<String>, Error> {
        self.prepare_mutation()?;
        let current = self.current_view()?;
        if current.conflicts.is_empty() {
            return Ok(Vec::new());
        }
        match path {
            None => Ok(current.conflicts.keys().cloned().collect()),
            Some(path) => {
                let path = normalize_path(path)?;
                if !current.conflicts.contains_key(&path) {
                    return Err(Error::Conflict(path));
                }
                let working = self.working_view()?;
                if working.conflicts.contains_key(&path) {
                    return Err(Error::Message(format!(
                        "{path} still contains conflict markers"
                    )));
                }
                Ok(Vec::new())
            }
        }
    }

    pub fn blame(&mut self, path: &str) -> Result<Vec<BlameLine>, Error> {
        self.maybe_snapshot_for_read()?;
        let head = self
            .head_commit()?
            .ok_or_else(|| Error::Message("no commits yet".into()))?;
        blame_path(self, head, path)
    }

    pub fn bisect_start(&mut self) -> Result<crate::bisect::BisectStatus, Error> {
        crate::bisect::start(self)
    }

    pub fn bisect_bad(&mut self, spec: Option<&str>) -> Result<crate::bisect::BisectStatus, Error> {
        crate::bisect::mark_bad(self, spec)
    }

    pub fn bisect_good(
        &mut self,
        spec: Option<&str>,
    ) -> Result<crate::bisect::BisectStatus, Error> {
        crate::bisect::mark_good(self, spec)
    }

    pub fn bisect_reset(&mut self) -> Result<(), Error> {
        crate::bisect::reset(self)
    }

    pub(crate) fn checkout_commit(&mut self, id: CommitId) -> Result<(), Error> {
        let current = self.working_view()?;
        let target = self.view_tree(id)?;
        self.materialize_view(&current, &target)?;
        self.start_pending(&target)?;
        self.index.set_meta("detached_head", &id.to_string())?;
        Ok(())
    }
}
