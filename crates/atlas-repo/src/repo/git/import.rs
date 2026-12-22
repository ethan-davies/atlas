use std::collections::{BTreeMap, BTreeSet};

use atlas_core::{ChangeId, CommitId, RefFlags, ScopeId, TreeEntry, hash, validate_path};
use atlas_policy::Policy;

use super::{GitFile, GitImportCommit, ImportMapping};
use crate::access::resolve_scope;
use crate::commit::{CommitInput, build_commit};
use crate::error::Error;
use crate::rand::random_file_id;
use crate::repo::{DEFAULT_BRANCH, Repository, validate_branch_name};
use crate::seal::{put_blob, read_blob};
use crate::view::ViewTree;

impl Repository {
    pub fn git_commit_for_sha(&self, git_sha: &str) -> Result<Option<CommitId>, Error> {
        Ok(self.db().git_commit_for_sha(git_sha)?)
    }

    pub fn git_sha_for_commit(&self, commit_id: CommitId) -> Result<Option<String>, Error> {
        Ok(self.db().git_sha_for_commit(&commit_id.to_string())?)
    }

    pub fn prepare_git_import(&mut self, mapping: &ImportMapping) -> Result<(), Error> {
        let has_commits = self
            .refs()
            .list_refs()?
            .into_values()
            .any(|target| target.is_some());
        if has_commits && !self.db().has_git_import()? {
            return Err(Error::Message(
                "git import requires an empty repository or an existing git mapping".into(),
            ));
        }
        match mapping {
            ImportMapping::Scope(label) => {
                if self.access.state.labels.contains_key(label) {
                    resolve_scope(&self.access.state, label)?;
                } else {
                    self.create_scope(label)?;
                }
            }
            ImportMapping::Policy => {
                let labels: BTreeSet<_> = self
                    .policy
                    .rules
                    .iter()
                    .map(|rule| rule.rule.scope.clone())
                    .chain(std::iter::once("restricted".into()))
                    .collect();
                for label in labels {
                    if !self.access.state.labels.contains_key(&label) {
                        self.create_scope(&label)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn write_imported_commit(
        &mut self,
        commit: &GitImportCommit,
        mapping: &ImportMapping,
    ) -> Result<CommitId, Error> {
        if let Some(existing) = self.db().git_commit_for_sha(&commit.git_sha)? {
            return Ok(existing);
        }
        let mut parents = Vec::new();
        for parent in &commit.parents {
            let id = self
                .db()
                .git_commit_for_sha(parent)?
                .ok_or_else(|| Error::Message(format!("missing mapped parent {parent}")))?;
            parents.push(id);
        }
        let parent_view = match parents.first().copied() {
            Some(id) => self.view_tree(id)?,
            None => ViewTree::default(),
        };
        let next = self.view_from_git_files(&parent_view, &commit.files, mapping)?;
        let change_id = change_id_from_git(&commit.git_sha);
        let id = build_commit(CommitInput {
            store: &self.store,
            access: &self.access.state,
            keys: &self.scope_keys,
            policy: &self.policy,
            author: self.keys_principal.id,
            secret: &self.keys_principal.secret,
            change_id,
            parents,
            parent_view: &parent_view,
            next_view: &next,
            message: commit.message.clone(),
            reuse: None,
            time: Some(commit.time),
            allow_empty: true,
            provenance: None,
        })?;
        self.db().put_git_import(
            &commit.git_sha,
            &id.to_string(),
            &commit.tree_sha,
            &commit.commit_bytes,
        )?;
        Ok(id)
    }

    pub fn finish_git_import(
        &mut self,
        refs: &BTreeMap<String, String>,
        tags: &BTreeMap<String, String>,
        head: Option<&str>,
    ) -> Result<(), Error> {
        for (name, sha) in refs {
            validate_branch_name(name)?;
            let id = self
                .index
                .git_commit_for_sha(sha)?
                .ok_or_else(|| Error::CommitNotFound(sha.clone()))?;
            if self.refs().get_ref(name)?.is_none() {
                self.refs().set_ref(name, None)?;
            }
            self.update_ref(name, Some(id))?;
        }
        for (name, sha) in tags {
            let ref_name = tag_ref_name(name, refs);
            validate_branch_name(&ref_name)?;
            let id = self
                .index
                .git_commit_for_sha(sha)?
                .ok_or_else(|| Error::CommitNotFound(sha.clone()))?;
            if self.refs().get_ref(&ref_name)?.is_none() {
                self.refs().set_ref(&ref_name, None)?;
            }
            self.update_ref(&ref_name, Some(id))?;
            let visibility = self.ref_visibility(&ref_name)?;
            let write = self.ref_write_audience(&ref_name)?;
            self.refs().set_ref_meta(
                &ref_name,
                &visibility.to_string(),
                &write
                    .scopes
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                &write
                    .principals
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
                RefFlags {
                    fast_forward_only: false,
                    require_review: false,
                    protected: false,
                    immutable: true,
                }
                .bits(),
            )?;
        }
        let branch = choose_head_branch(refs, head)?;
        if self.refs().get_ref(&branch)?.flatten().is_none() {
            return Err(Error::Message("imported repository has no commits".into()));
        }
        self.index.set_meta("head_branch", &branch)?;
        self.index.delete_meta("detached_head")?;
        let target = self
            .refs()
            .get_ref(&branch)?
            .flatten()
            .ok_or_else(|| Error::Message(format!("branch {branch} has no commits")))?;
        let current = self.current_view()?;
        let target_view = self.view_tree(target)?;
        self.materialize_view(&current, &target_view)?;
        self.start_pending(&target_view)?;
        self.record_op("git import")?;
        Ok(())
    }

    fn view_from_git_files(
        &self,
        parent: &ViewTree,
        files: &[GitFile],
        mapping: &ImportMapping,
    ) -> Result<ViewTree, Error> {
        let parent_ids: BTreeMap<_, _> = parent
            .entries
            .iter()
            .map(|entry| (entry.path.clone(), entry.file_id))
            .collect();
        let mut entries = Vec::new();
        let mut scopes = BTreeMap::new();
        for file in files {
            validate_path(&file.path)?;
            let file_id = parent_ids
                .get(&file.path)
                .copied()
                .unwrap_or(random_file_id()?);
            let scope_id =
                classify_import_path(&self.access.state, &self.policy, mapping, &file.path)?;
            let scope_keys = self.scope_keys.get(&scope_id).ok_or_else(|| {
                Error::ScopeUnreadable(
                    self.access
                        .state
                        .scope(scope_id)
                        .map(|scope| scope.label.clone())
                        .unwrap_or_else(|_| scope_id.to_string()),
                )
            })?;
            let blob = reuse_or_put_blob(
                &self.store,
                &self.access.state,
                &self.scope_keys,
                parent,
                file,
                scope_id,
                scope_keys,
            )?;
            entries.push(TreeEntry {
                path: file.path.clone(),
                file_id,
                blob_refs: vec![blob],
                mode: file.mode,
            });
            scopes.insert(file.path.clone(), scope_id);
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(ViewTree {
            entries,
            scopes,
            conflicts: BTreeMap::new(),
            conflict_seals: BTreeMap::new(),
        })
    }
}

fn reuse_or_put_blob(
    store: &atlas_store::ObjectStore,
    access: &atlas_accesslog::AccessState,
    keys: &BTreeMap<ScopeId, crate::seal::ScopeKeys>,
    parent: &ViewTree,
    file: &GitFile,
    scope_id: ScopeId,
    scope_keys: &crate::seal::ScopeKeys,
) -> Result<atlas_core::BlobId, Error> {
    if let Some(previous) = parent.entries.iter().find(|entry| entry.path == file.path)
        && previous.mode == file.mode
        && parent.scopes.get(&file.path) == Some(&scope_id)
        && let Some(blob) = previous.blob_refs.first().copied()
        && read_blob(store, access, keys, scope_id, blob)? == file.bytes
    {
        return Ok(blob);
    }
    let id = atlas_core::blob_id(&scope_keys.blob_id_key, &file.bytes);
    if store.has_blob(id)? {
        return Ok(id);
    }
    put_blob(store, scope_id, scope_keys, &file.bytes)
}

fn classify_import_path(
    access: &atlas_accesslog::AccessState,
    policy: &Policy,
    mapping: &ImportMapping,
    path: &str,
) -> Result<ScopeId, Error> {
    match mapping {
        ImportMapping::Scope(label) => resolve_scope(access, label),
        ImportMapping::Policy => resolve_scope(access, &policy.classify(path)?.scope),
    }
}

fn change_id_from_git(git_sha: &str) -> ChangeId {
    let digest = hash("atlas/git-change/v1", git_sha.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    ChangeId::from_bytes(bytes)
}

fn tag_ref_name(tag: &str, branches: &BTreeMap<String, String>) -> String {
    if branches.contains_key(tag) {
        format!("tags/{tag}")
    } else {
        tag.to_string()
    }
}

fn choose_head_branch(
    refs: &BTreeMap<String, String>,
    head: Option<&str>,
) -> Result<String, Error> {
    if let Some(head) = head
        && refs.contains_key(head)
    {
        return Ok(head.to_string());
    }
    if refs.contains_key(DEFAULT_BRANCH) {
        return Ok(DEFAULT_BRANCH.into());
    }
    if refs.contains_key("master") {
        return Ok("master".into());
    }
    refs.keys()
        .next()
        .cloned()
        .ok_or_else(|| Error::Message("imported repository has no branches".into()))
}
