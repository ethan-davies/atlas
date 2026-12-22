use std::collections::{BTreeMap, BTreeSet, VecDeque};

use atlas_core::{CommitId, PrincipalId, ScopeId};

use super::{ExportView, GitExportCommit, GitExportSnapshot, GitFile};
use crate::access::{published_scope_keys, unwrap_scope_keys};
use crate::error::Error;
use crate::history::ancestors_from_roots;
use crate::repo::Repository;
use crate::seal::read_blob;
use crate::view::{ViewTree, commit_visible, load_commit, view_at};

const PUBLIC_CACHE: [u8; 32] = [0u8; 32];

impl Repository {
    pub fn git_export_commit(
        &self,
        view_key: &str,
        git_sha: &str,
    ) -> Result<Option<CommitId>, Error> {
        Ok(self.index.git_export_commit(view_key, git_sha)?)
    }

    pub fn record_git_export(
        &self,
        view_key: &str,
        commit_id: CommitId,
        git_sha: &str,
    ) -> Result<(), Error> {
        self.index
            .put_git_export(view_key, &commit_id.to_string(), git_sha)?;
        Ok(())
    }

    pub fn export_git_snapshot(&self, view: &ExportView) -> Result<GitExportSnapshot, Error> {
        let (view_key, keys, cache_principal) = self.export_keys(view)?;
        let refs = self.index.list_refs()?;
        let roots: Vec<_> = refs.values().copied().flatten().collect();
        let mut visible_tips: BTreeMap<CommitId, Vec<CommitId>> = BTreeMap::new();
        let mut commits = Vec::new();
        let mut blob_cache = BTreeMap::new();
        for id in parents_first(&self.store, &self.access.state, &roots)? {
            let commit = load_commit(&self.store, &self.access.state, id)?;
            let parent_tips = unique_tips(&commit.parents, &visible_tips);
            if !commit_visible(&self.store, &keys, id, &self.access.state)? {
                visible_tips.insert(id, parent_tips);
                continue;
            }
            let tree = view_at(
                &self.store,
                &self.index,
                &self.access.state,
                &keys,
                cache_principal,
                id,
            )?;
            let files = files_from_view(self, &tree, &keys, &mut blob_cache)?;
            let imported = self.index.git_import_for_commit(&id.to_string())?;
            commits.push(GitExportCommit {
                commit_id: id,
                parents: parent_tips,
                message: commit.message,
                time: commit.time,
                author: commit.author,
                files,
                imported_sha: imported.as_ref().map(|item| item.0.clone()),
                imported_tree: imported.as_ref().map(|item| item.1.clone()),
                imported_bytes: imported.map(|item| item.2),
            });
            visible_tips.insert(id, vec![id]);
        }
        let mut export_refs = BTreeMap::new();
        for (name, target) in refs {
            if let Some(id) = target
                && let Some(tips) = visible_tips.get(&id)
                && let Some(tip) = tips.first().copied()
            {
                export_refs.insert(name, tip);
            }
        }
        let head = self.head_branch().ok();
        Ok(GitExportSnapshot {
            view_key,
            commits,
            refs: export_refs,
            head,
        })
    }

    fn export_keys(
        &self,
        view: &ExportView,
    ) -> Result<
        (
            String,
            BTreeMap<ScopeId, crate::seal::ScopeKeys>,
            PrincipalId,
        ),
        Error,
    > {
        match view {
            ExportView::Current => Ok((
                format!("principal:{}", self.keys_principal.id),
                self.scope_keys.clone(),
                self.keys_principal.id,
            )),
            ExportView::Public => Ok((
                "public".into(),
                published_scope_keys(&self.access.state),
                PrincipalId::from_bytes(PUBLIC_CACHE),
            )),
            ExportView::Principal(id) => {
                if !self.keyring.has_principal(*id) {
                    return Err(Error::MissingPrincipalKey(id.to_string()));
                }
                let keys_principal = self.keyring.load_principal(*id)?;
                let keys =
                    unwrap_scope_keys(&self.access.state, *id, &keys_principal.wrapping_secret)?;
                Ok((format!("principal:{id}"), keys, *id))
            }
        }
    }
}

fn files_from_view(
    repo: &Repository,
    view: &ViewTree,
    keys: &BTreeMap<ScopeId, crate::seal::ScopeKeys>,
    blob_cache: &mut BTreeMap<atlas_core::BlobId, Vec<u8>>,
) -> Result<Vec<GitFile>, Error> {
    let mut files = Vec::new();
    for entry in &view.entries {
        if view.conflicts.contains_key(&entry.path) {
            continue;
        }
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
        let bytes = if let Some(cached) = blob_cache.get(&blob) {
            cached.clone()
        } else {
            let bytes = read_blob(&repo.store, &repo.access.state, keys, scope_id, blob)?;
            blob_cache.insert(blob, bytes.clone());
            bytes
        };
        files.push(GitFile {
            path: entry.path.clone(),
            mode: entry.mode,
            bytes,
        });
    }
    Ok(files)
}

fn parents_first(
    store: &atlas_store::ObjectStore,
    access: &atlas_accesslog::AccessState,
    roots: &[CommitId],
) -> Result<Vec<CommitId>, Error> {
    let pending: BTreeSet<_> = ancestors_from_roots(store, access, roots)?
        .into_iter()
        .collect();
    let mut children: BTreeMap<CommitId, Vec<CommitId>> = BTreeMap::new();
    let mut indegree: BTreeMap<CommitId, usize> = BTreeMap::new();
    for id in &pending {
        let mut remaining = 0;
        for parent in load_commit(store, access, *id)?.parents {
            if pending.contains(&parent) {
                remaining += 1;
                children.entry(parent).or_default().push(*id);
            }
        }
        indegree.insert(*id, remaining);
    }
    let mut ready: VecDeque<_> = indegree
        .iter()
        .filter(|(_, degree)| **degree == 0)
        .map(|(id, _)| *id)
        .collect();
    let mut ordered = Vec::new();
    while let Some(id) = ready.pop_front() {
        ordered.push(id);
        if let Some(next) = children.get(&id) {
            for child in next {
                let degree = indegree.get_mut(child).expect("child indegree");
                *degree -= 1;
                if *degree == 0 {
                    ready.push_back(*child);
                }
            }
        }
    }
    if ordered.len() != pending.len() {
        return Err(Error::Message("cyclic history during git export".into()));
    }
    Ok(ordered)
}

fn unique_tips(
    parents: &[CommitId],
    visible_tips: &BTreeMap<CommitId, Vec<CommitId>>,
) -> Vec<CommitId> {
    let mut tips = Vec::new();
    for parent in parents {
        if let Some(parent_tips) = visible_tips.get(parent) {
            for tip in parent_tips {
                if !tips.contains(tip) {
                    tips.push(*tip);
                }
            }
        }
    }
    tips
}
