use std::fs;
use std::path::{Path, PathBuf};

use atlas_store::Index;

use super::{DEFAULT_BRANCH, Repository, validate_branch_name};
use crate::error::Error;
use crate::workspace::{
    DEFAULT_WORKSPACE, WorkspaceRecord, ensure_default_workspace, load_registry, save_registry,
    validate_workspace_name, write_linked_workspace,
};

#[derive(Clone, Debug)]
pub struct WorkspaceInfo {
    pub name: String,
    pub path: String,
    pub branch: String,
    pub sparse: Vec<String>,
    pub checkout: bool,
    pub current: bool,
}

pub struct WorkspaceAdd<'a> {
    pub name: &'a str,
    pub path: Option<&'a Path>,
    pub branch: Option<&'a str>,
    pub sparse: &'a [String],
    pub checkout: bool,
    pub token: Option<&'a [u8]>,
}

impl Repository {
    pub fn workspace_add(&mut self, request: WorkspaceAdd<'_>) -> Result<WorkspaceInfo, Error> {
        if self.token.is_some() {
            return Err(Error::Unauthorized(
                "capability tokens cannot add workspaces".into(),
            ));
        }
        validate_workspace_name(request.name)?;
        ensure_default_workspace(&self.shared_root)?;
        let mut registry = load_registry(&self.shared_root)?;
        if registry
            .workspace
            .iter()
            .any(|item| item.name == request.name)
        {
            return Err(Error::Message(format!(
                "workspace {} already exists",
                request.name
            )));
        }
        let dest = match request.path {
            Some(path) => path.to_path_buf(),
            None => self
                .shared_root
                .join(".atlas")
                .join("workspaces")
                .join(request.name),
        };
        if dest.join(".atlas").exists() || dest.join(".git").exists() {
            return Err(Error::AlreadyExists);
        }
        fs::create_dir_all(&dest)?;
        let branch = request.branch.unwrap_or(request.name);
        validate_branch_name(branch)?;
        if self.refs().get_ref(branch)?.is_none() {
            let head = self.head_commit()?.ok_or_else(|| {
                Error::Message("cannot add a workspace before the first commit".into())
            })?;
            self.update_ref(branch, Some(head))?;
        }
        write_linked_workspace(&dest, &self.shared_root, request.name)?;
        let index = Index::open(&dest.join(".atlas").join("index.sqlite"))?;
        index.set_meta("head_branch", branch)?;
        index.set_meta("principal_id", &self.keys_principal.id.to_string())?;
        if let Some(token) = request.token {
            let id = Self::token_id(token)?;
            index.set_meta("token_id", &id)?;
        }
        let target = self
            .refs()
            .get_ref(branch)?
            .flatten()
            .ok_or_else(|| Error::Message(format!("branch {branch} has no commits")))?;
        let view = self.view_tree(target)?;
        let tree_id = self.store.put_tree(&view.entries)?;
        index.set_meta("wc_tree", &hex::encode(tree_id))?;
        index.set_meta(
            "wc_scopes",
            &serde_json::to_string(
                &view
                    .scopes
                    .iter()
                    .map(|(path, scope)| (path.clone(), scope.to_string()))
                    .collect::<std::collections::BTreeMap<_, _>>(),
            )?,
        )?;
        let record = WorkspaceRecord {
            name: request.name.into(),
            path: dest.display().to_string(),
            branch: branch.into(),
            sparse: request.sparse.to_vec(),
            checkout: request.checkout || !request.sparse.is_empty(),
            token: request.token.map(Self::token_id).transpose()?,
        };
        registry.workspace.push(record.clone());
        save_registry(&self.shared_root, &registry)?;
        if record.checkout {
            let mode = crate::workspace::checkout_mode(Some(&record));
            materialize_mode(&dest, &view, &mode, |entry| self.entry_bytes(&view, entry))?;
        }
        self.remember_owned_ref(branch)?;
        let created = Repository::open(&dest)?;
        created.remember_owned_ref(branch)?;
        created.record_op("workspace")?;
        Ok(info(&record, request.name == self.workspace))
    }

    pub fn workspace_list(&self) -> Result<Vec<WorkspaceInfo>, Error> {
        ensure_default_workspace(&self.shared_root)?;
        let registry = load_registry(&self.shared_root)?;
        Ok(registry
            .workspace
            .iter()
            .map(|record| info(record, record.name == self.workspace))
            .collect())
    }

    pub fn workspace_remove(&mut self, name: &str) -> Result<(), Error> {
        if self.token.is_some() {
            return Err(Error::Unauthorized(
                "capability tokens cannot remove workspaces".into(),
            ));
        }
        if name == DEFAULT_WORKSPACE {
            return Err(Error::Message("cannot remove the default workspace".into()));
        }
        let mut registry = load_registry(&self.shared_root)?;
        let Some(index) = registry.workspace.iter().position(|item| item.name == name) else {
            return Err(Error::Message(format!("unknown workspace {name}")));
        };
        let record = registry.workspace.remove(index);
        save_registry(&self.shared_root, &registry)?;
        let path = PathBuf::from(&record.path);
        if path.join(".atlas").join("repo").is_file() {
            fs::remove_dir_all(&path)?;
        }
        Ok(())
    }

    pub(crate) fn path_scanned(&self, path: &str) -> bool {
        self.checkout.scans(path)
    }

    pub(crate) fn path_materialized(&self, path: &str) -> bool {
        self.checkout.materializes(path)
    }

    pub(crate) fn remember_owned_ref(&self, name: &str) -> Result<(), Error> {
        let mut owned = self.owned_refs()?;
        if !owned.iter().any(|item| item == name) {
            owned.push(name.to_string());
            self.index
                .set_meta("owned_refs", &serde_json::to_string(&owned)?)?;
        }
        Ok(())
    }

    pub(crate) fn owned_refs(&self) -> Result<Vec<String>, Error> {
        match self.index.get_meta("owned_refs")? {
            Some(text) => Ok(serde_json::from_str(&text)?),
            None => Ok(vec![
                self.head_branch().unwrap_or_else(|_| DEFAULT_BRANCH.into()),
            ]),
        }
    }
}

fn info(record: &WorkspaceRecord, current: bool) -> WorkspaceInfo {
    WorkspaceInfo {
        name: record.name.clone(),
        path: record.path.clone(),
        branch: record.branch.clone(),
        sparse: record.sparse.clone(),
        checkout: record.checkout,
        current,
    }
}

fn materialize_mode(
    root: &Path,
    view: &crate::view::ViewTree,
    mode: &crate::workspace::CheckoutMode,
    blob_bytes: impl FnMut(&atlas_core::TreeEntry) -> Result<Vec<u8>, Error>,
) -> Result<(), Error> {
    let entries: Vec<_> = view
        .entries
        .iter()
        .filter(|entry| mode.materializes(&entry.path))
        .cloned()
        .collect();
    crate::tree::materialize(root, &[], &entries, blob_bytes)
}
