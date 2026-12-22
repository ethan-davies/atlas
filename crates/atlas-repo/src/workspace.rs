use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::repo::ATLAS_DIR;

pub const DEFAULT_WORKSPACE: &str = "default";
const REGISTRY_FILE: &str = "workspaces.toml";
const REPO_POINTER: &str = "repo";
const WORKSPACE_FILE: &str = "workspace";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WorkspaceRecord {
    pub name: String,
    pub path: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sparse: Vec<String>,
    #[serde(default)]
    pub checkout: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct WorkspaceRegistry {
    #[serde(default)]
    pub workspace: Vec<WorkspaceRecord>,
}

#[derive(Clone, Debug)]
pub struct RepoLayout {
    pub work_root: PathBuf,
    pub shared_root: PathBuf,
    pub workspace: String,
    pub linked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckoutMode {
    Full,
    None,
    Sparse(Vec<String>),
}

impl CheckoutMode {
    pub fn scans(&self, path: &str) -> bool {
        match self {
            Self::Full | Self::None => true,
            Self::Sparse(prefixes) => prefixes.iter().any(|prefix| path_matches(path, prefix)),
        }
    }

    pub fn materializes(&self, path: &str) -> bool {
        match self {
            Self::Full => true,
            Self::None => false,
            Self::Sparse(prefixes) => prefixes.iter().any(|prefix| path_matches(path, prefix)),
        }
    }

    pub fn carries_missing(&self, path: &str, present: bool) -> bool {
        match self {
            Self::Full => false,
            Self::None => !present,
            Self::Sparse(_) => !self.scans(path),
        }
    }
}

pub fn resolve_layout(root: &Path) -> Result<RepoLayout, Error> {
    let local_atlas = root.join(ATLAS_DIR);
    if !local_atlas.is_dir() {
        return Err(Error::NotARepository);
    }
    let pointer = local_atlas.join(REPO_POINTER);
    if pointer.is_file() {
        let shared = fs::read_to_string(&pointer)?;
        let shared_root = PathBuf::from(shared.trim());
        if !shared_root.join(ATLAS_DIR).is_dir() {
            return Err(Error::Message(
                "workspace repository pointer is invalid".into(),
            ));
        }
        let workspace = fs::read_to_string(local_atlas.join(WORKSPACE_FILE))
            .unwrap_or_else(|_| DEFAULT_WORKSPACE.into())
            .trim()
            .to_string();
        return Ok(RepoLayout {
            work_root: root.to_path_buf(),
            shared_root,
            workspace,
            linked: true,
        });
    }
    Ok(RepoLayout {
        work_root: root.to_path_buf(),
        shared_root: root.to_path_buf(),
        workspace: DEFAULT_WORKSPACE.into(),
        linked: false,
    })
}

pub fn registry_path(shared_root: &Path) -> PathBuf {
    shared_root.join(ATLAS_DIR).join(REGISTRY_FILE)
}

pub fn load_registry(shared_root: &Path) -> Result<WorkspaceRegistry, Error> {
    let path = registry_path(shared_root);
    if !path.exists() {
        return Ok(WorkspaceRegistry::default());
    }
    let text = fs::read_to_string(path)?;
    toml::from_str(&text).map_err(|err| Error::Config(err.to_string()))
}

pub fn save_registry(shared_root: &Path, registry: &WorkspaceRegistry) -> Result<(), Error> {
    let text = toml::to_string_pretty(registry).map_err(|err| Error::Config(err.to_string()))?;
    fs::write(registry_path(shared_root), text)?;
    Ok(())
}

pub fn ensure_default_workspace(shared_root: &Path) -> Result<(), Error> {
    let mut registry = load_registry(shared_root)?;
    if registry
        .workspace
        .iter()
        .any(|item| item.name == DEFAULT_WORKSPACE)
    {
        return Ok(());
    }
    registry.workspace.insert(
        0,
        WorkspaceRecord {
            name: DEFAULT_WORKSPACE.into(),
            path: shared_root.display().to_string(),
            branch: "main".into(),
            sparse: Vec::new(),
            checkout: true,
            token: None,
        },
    );
    save_registry(shared_root, &registry)
}

pub fn write_linked_workspace(
    work_root: &Path,
    shared_root: &Path,
    name: &str,
) -> Result<(), Error> {
    let atlas = work_root.join(ATLAS_DIR);
    fs::create_dir_all(&atlas)?;
    fs::write(
        atlas.join(REPO_POINTER),
        format!("{}\n", shared_root.display()),
    )?;
    fs::write(atlas.join(WORKSPACE_FILE), format!("{name}\n"))?;
    Ok(())
}

pub fn validate_workspace_name(name: &str) -> Result<(), Error> {
    if name.is_empty()
        || name == DEFAULT_WORKSPACE
        || name.contains(['/', '\\', ' ', '.'])
        || name.contains("..")
    {
        return Err(Error::Message(format!("invalid workspace name {name}")));
    }
    Ok(())
}

pub fn checkout_mode(record: Option<&WorkspaceRecord>) -> CheckoutMode {
    match record {
        None => CheckoutMode::Full,
        Some(record) if !record.checkout && record.sparse.is_empty() => CheckoutMode::None,
        Some(record) if !record.sparse.is_empty() => CheckoutMode::Sparse(record.sparse.clone()),
        Some(_) => CheckoutMode::Full,
    }
}

fn path_matches(path: &str, prefix: &str) -> bool {
    path == prefix || path.starts_with(&format!("{prefix}/"))
}
