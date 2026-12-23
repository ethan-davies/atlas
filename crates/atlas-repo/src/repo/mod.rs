mod admin;
mod git;
mod groups;
mod history_ops;
mod lifecycle;
mod pull;
mod refs;
mod remote;
mod secrets;
mod server;
mod token;
mod workflow;
mod working;
mod workspace;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use atlas_core::{CommitId, Provenance, ScopeId};
use atlas_crypto::SigningSecret;
use atlas_policy::Policy;
use atlas_proto::CapabilityToken;
use atlas_store::{Index, ObjectStore, RepoState};

use crate::access::{AccessLog, bootstrap_access};
use crate::config::{Config, new_config, parse_id};
use crate::error::Error;
use crate::keyring::{Keyring, PrincipalKeys};
use crate::rand::unix_time;
use crate::seal::ScopeKeys;
use crate::workspace::{
    CheckoutMode, DEFAULT_WORKSPACE, checkout_mode, ensure_default_workspace, load_registry,
    resolve_layout,
};

pub(crate) const ATLAS_DIR: &str = ".atlas";
const DEFAULT_BRANCH: &str = "main";
pub(crate) const POLICY_FILE: &str = "policy.toml";

pub use git::{
    ExportView, GitExportCommit, GitExportSnapshot, GitFile, GitImportCommit, ImportMapping,
};
pub use pull::{PullCommentInfo, PullCreate, PullRequestInfo};
pub use token::TokenInfo;
pub use workspace::{WorkspaceAdd, WorkspaceInfo};

#[derive(Clone, Debug, Default)]
pub struct TokenCreate<'a> {
    pub scopes: &'a [String],
    pub ref_patterns: &'a [String],
    pub read: bool,
    pub write: bool,
    pub secrets: bool,
    pub expiry: i64,
    pub session: Option<&'a str>,
}

#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    pub token: Option<Vec<u8>>,
    pub provenance: Option<Provenance>,
}

#[derive(Clone, Debug)]
pub struct Status {
    pub branch: String,
    pub head: Option<CommitId>,
    pub changes: Vec<atlas_diff::PathChange>,
    pub conflicts: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub id: CommitId,
    pub change_id: atlas_core::ChangeId,
    pub time: i64,
    pub message: String,
    pub provenance: Option<Provenance>,
}

#[derive(Clone, Debug)]
pub struct BranchInfo {
    pub name: String,
    pub current: bool,
    pub target: Option<CommitId>,
}

#[derive(Clone, Debug)]
pub struct OpInfo {
    pub id: i64,
    pub command: String,
    pub current: bool,
}

#[derive(Clone, Debug)]
pub struct ScopeInfo {
    pub id: ScopeId,
    pub label: String,
}

#[derive(Clone, Debug)]
pub struct PrincipalInfo {
    pub id: atlas_core::PrincipalId,
    pub active: bool,
}

#[derive(Clone, Debug)]
pub struct GroupInfo {
    pub name: String,
    pub members: Vec<atlas_core::PrincipalId>,
}

#[derive(Clone, Debug)]
pub struct RemoteInfo {
    pub name: String,
    pub url: String,
}

pub struct Repository {
    pub(crate) root: PathBuf,
    pub(crate) shared_root: PathBuf,
    pub(crate) workspace: String,
    pub(crate) linked: bool,
    pub(crate) config: Config,
    pub(crate) keys_principal: PrincipalKeys,
    pub(crate) keyring: Keyring,
    pub(crate) store: ObjectStore,
    pub(crate) index: Index,
    pub(crate) shared_index: Option<Index>,
    pub(crate) access: AccessLog,
    pub(crate) scope_keys: BTreeMap<ScopeId, ScopeKeys>,
    pub(crate) policy: Policy,
    pub(crate) token: Option<CapabilityToken>,
    pub(crate) provenance: Option<Provenance>,
    pub(crate) checkout: CheckoutMode,
}

impl Repository {
    pub fn init(root: &Path) -> Result<Self, Error> {
        let atlas_dir = root.join(ATLAS_DIR);
        if atlas_dir.exists() {
            return Err(Error::AlreadyExists);
        }
        fs::create_dir_all(root)?;
        fs::create_dir_all(atlas_dir.join("keyring"))?;
        atlas_store::write_disk_format(&atlas_dir)?;
        let store = ObjectStore::open(&atlas_dir)?;
        let index = Index::open(&atlas_dir.join("index.sqlite"))?;
        let keyring = Keyring::create(&atlas_dir.join("keyring"))?;
        let secret = SigningSecret::generate()?;
        let founder = keyring.store_principal(&secret)?;
        let config = new_config(founder.id);
        config.save(&atlas_dir.join("config.toml"))?;

        let policy = Policy::builtin()?;
        fs::write(atlas_dir.join(POLICY_FILE), Policy::default_source())?;
        crate::sync::store_policy(&atlas_dir, Policy::default_source())?;

        let access = bootstrap_access(&atlas_dir.join("access.log"), &founder)?;

        index.set_meta("head_branch", DEFAULT_BRANCH)?;
        index.set_meta("principal_id", &founder.id.to_string())?;
        index.set_ref(DEFAULT_BRANCH, None)?;
        let empty_tree = store.put_tree(&[])?;
        index.set_meta("wc_tree", &hex::encode(empty_tree))?;
        index.set_meta("wc_scopes", "{}")?;
        ensure_default_workspace(root)?;

        let mut repo = Self {
            root: root.to_path_buf(),
            shared_root: root.to_path_buf(),
            workspace: DEFAULT_WORKSPACE.into(),
            linked: false,
            config,
            keys_principal: founder,
            keyring,
            store,
            index,
            shared_index: None,
            access,
            scope_keys: BTreeMap::new(),
            policy,
            token: None,
            provenance: None,
            checkout: CheckoutMode::Full,
        };
        repo.reload_scope_keys()?;
        repo.record_op("init")?;
        Ok(repo)
    }

    pub fn open(root: &Path) -> Result<Self, Error> {
        Self::open_with(root, OpenOptions::default())
    }

    pub fn open_with(root: &Path, options: OpenOptions) -> Result<Self, Error> {
        let layout = resolve_layout(root)?;
        let atlas_dir = layout.shared_root.join(ATLAS_DIR);
        let local_atlas = layout.work_root.join(ATLAS_DIR);
        crate::migrate::ensure_repository_format(&atlas_dir)?;
        let config = Config::load(&atlas_dir.join("config.toml"))?;
        let keyring = Keyring::open(&atlas_dir.join("keyring"))?;
        let index = Index::open(&local_atlas.join("index.sqlite"))?;
        let shared_index = if layout.linked {
            Some(Index::open(&atlas_dir.join("index.sqlite"))?)
        } else {
            None
        };
        let principal = match index.get_meta("principal_id")? {
            Some(hex) => atlas_core::PrincipalId::from_bytes(parse_id::<32>(&hex)?),
            None => config.principal_id()?,
        };
        let keys_principal = keyring.load_principal(principal)?;
        let store = ObjectStore::open(&atlas_dir)?;
        let access = AccessLog::open(&atlas_dir.join("access.log"))?;
        let policy = Policy::parse(&fs::read(atlas_dir.join(POLICY_FILE))?)?;
        let registry = load_registry(&layout.shared_root)?;
        let record = registry
            .workspace
            .iter()
            .find(|item| item.name == layout.workspace);
        let checkout = checkout_mode(record);
        let mut repo = Self {
            root: layout.work_root,
            shared_root: layout.shared_root,
            workspace: layout.workspace,
            linked: layout.linked,
            config,
            keys_principal,
            keyring,
            store,
            index,
            shared_index,
            access,
            scope_keys: BTreeMap::new(),
            policy,
            token: None,
            provenance: options.provenance,
            checkout,
        };
        repo.reload_scope_keys()?;
        if let Some(bytes) = options.token {
            repo.apply_token_bytes(&bytes)?;
        } else if let Some(bytes) = repo.bound_token_bytes()? {
            repo.apply_token_bytes(&bytes)?;
        }
        if repo.provenance.is_none()
            && let Some(token) = &repo.token
            && !token.session.is_empty()
        {
            repo.provenance = Some(Provenance {
                agent: String::new(),
                model: String::new(),
                session: token.session.clone(),
                tool_calls_digest: None,
            });
        }
        Ok(repo)
    }

    pub fn discover(start: &Path) -> Result<PathBuf, Error> {
        let mut dir = start.canonicalize()?;
        loop {
            if dir.join(ATLAS_DIR).is_dir() {
                return Ok(dir);
            }
            if !dir.pop() {
                return Err(Error::NotARepository);
            }
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn workspace_name(&self) -> &str {
        &self.workspace
    }

    pub fn set_provenance(&mut self, provenance: Option<Provenance>) {
        self.provenance = provenance;
    }

    pub(crate) fn atlas_dir(&self) -> PathBuf {
        self.shared_root.join(ATLAS_DIR)
    }

    pub(crate) fn db(&self) -> &Index {
        self.shared_index.as_ref().unwrap_or(&self.index)
    }

    pub(crate) fn refs(&self) -> &Index {
        self.db()
    }

    pub(crate) fn commit_provenance(&self) -> Option<Provenance> {
        let mut provenance = self.provenance.clone();
        if let Some(token) = &self.token
            && !token.session.is_empty()
        {
            let entry = provenance.get_or_insert(Provenance {
                agent: String::new(),
                model: String::new(),
                session: String::new(),
                tool_calls_digest: None,
            });
            if entry.session.is_empty() {
                entry.session = token.session.clone();
            }
        }
        provenance.filter(|item| {
            !item.agent.is_empty()
                || !item.model.is_empty()
                || !item.session.is_empty()
                || item.tool_calls_digest.is_some()
        })
    }

    pub fn principal_id(&self) -> atlas_core::PrincipalId {
        self.keys_principal.id
    }

    pub fn signing_secret(&self) -> &atlas_crypto::SigningSecret {
        &self.keys_principal.secret
    }

    pub(crate) fn restore_op(&mut self, id: i64) -> Result<i64, Error> {
        self.require_write()?;
        let op = self
            .index
            .get_op(id)
            .map_err(|_| Error::OperationNotFound(id))?;
        let current = self.working_view()?;
        self.restore_workspace_state(&op.state)?;
        if let Some(hex) = &op.state.principal_id {
            let principal = atlas_core::PrincipalId::from_bytes(parse_id::<32>(hex)?);
            if principal != self.keys_principal.id {
                self.keys_principal = self.keyring.load_principal(principal)?;
                self.reload_scope_keys()?;
            }
        }
        let target = self.current_view()?;
        self.materialize_view(&current, &target)?;
        self.index.set_cursor(id)?;
        self.reconcile_ref_logs()?;
        Ok(id)
    }

    pub(crate) fn maybe_snapshot_for_read(&mut self) -> Result<(), Error> {
        self.require_read()?;
        if self.token.as_ref().is_some_and(|token| !token.write) {
            return Ok(());
        }
        if self.auto_snapshot()? {
            self.record_op("snapshot")?;
        }
        Ok(())
    }

    pub(crate) fn prepare_mutation(&mut self) -> Result<(), Error> {
        self.require_write()?;
        if self.config.auto_snapshot {
            self.snapshot()?;
        } else if self.is_dirty()? {
            return Err(Error::DirtyWorkingCopy);
        }
        Ok(())
    }

    pub(crate) fn head_branch(&self) -> Result<String, Error> {
        self.index
            .get_meta("head_branch")?
            .ok_or_else(|| Error::Message("missing head branch".into()))
    }

    pub(crate) fn head_commit(&self) -> Result<Option<CommitId>, Error> {
        if let Some(hex) = self.index.get_meta("detached_head")? {
            return Ok(Some(self.resolve_commit(&hex)?));
        }
        let branch = self.head_branch()?;
        Ok(self.refs().get_ref(&branch)?.flatten())
    }

    pub(crate) fn record_op(&self, command: &str) -> Result<(), Error> {
        let state = self.snapshot_workspace_state()?;
        self.index.append_op(unix_time(), command, &state)?;
        Ok(())
    }

    fn snapshot_workspace_state(&self) -> Result<RepoState, Error> {
        let mut state = self.index.snapshot_state()?;
        if self.linked {
            state.refs.clear();
            for (name, target) in self.refs().list_refs()? {
                state.refs.insert(name, target.map(|id| id.to_string()));
            }
        }
        Ok(state)
    }

    fn restore_workspace_state(&self, state: &RepoState) -> Result<(), Error> {
        if !self.linked {
            self.index.restore_state(state)?;
            return Ok(());
        }
        let current_head = self.head_branch().unwrap_or_default();
        self.index.restore_state(&RepoState {
            refs: BTreeMap::new(),
            ..state.clone()
        })?;
        let mut owned = self.owned_refs()?;
        if !owned.iter().any(|name| name == &current_head) {
            owned.push(current_head);
        }
        if !owned.iter().any(|name| name == &state.head_branch) {
            owned.push(state.head_branch.clone());
        }
        for name in owned {
            match state.refs.get(&name) {
                Some(Some(hex)) => self
                    .refs()
                    .set_ref(&name, Some(parse_commit_id_hex(hex)?))?,
                Some(None) => self.refs().set_ref(&name, None)?,
                None => self.refs().delete_ref(&name)?,
            }
        }
        Ok(())
    }

    pub fn resolve_commit(&self, spec: &str) -> Result<CommitId, Error> {
        if let Ok(bytes) = hex::decode(spec)
            && bytes.len() == 32
        {
            let id = CommitId::try_from_slice(&bytes)?;
            if self.store.get_commit(id).is_ok() {
                return Ok(id);
            }
        }
        if let Some(target) = self.refs().get_ref(spec)? {
            return target.ok_or_else(|| Error::CommitNotFound(spec.into()));
        }
        let roots: Vec<_> = self.refs().list_refs()?.into_values().flatten().collect();
        if let Ok(bytes) = hex::decode(spec)
            && bytes.len() == 16
        {
            let change_id = atlas_core::ChangeId::try_from_slice(&bytes)?;
            let found = crate::history::find_by_change_id(
                &self.store,
                &self.access.state,
                &roots,
                change_id,
            )?;
            return match found.as_slice() {
                [id] => Ok(*id),
                [] => Err(Error::CommitNotFound(spec.into())),
                _ => Err(Error::Message(format!("ambiguous change {spec}"))),
            };
        }
        let mut matches = Vec::new();
        for id in crate::history::ancestors_from_roots(&self.store, &self.access.state, &roots)? {
            if id.to_string().starts_with(spec) && !matches.contains(&id) {
                matches.push(id);
            }
            let commit = self.store.get_commit(id)?;
            if commit.change_id.to_string().starts_with(spec) && !matches.contains(&id) {
                matches.push(id);
            }
        }
        match matches.as_slice() {
            [id] => Ok(*id),
            [] => Err(Error::CommitNotFound(spec.into())),
            _ => Err(Error::Message(format!("ambiguous commit {spec}"))),
        }
    }
}

pub(crate) fn validate_branch_name(name: &str) -> Result<(), Error> {
    if name.is_empty()
        || name.contains('\\')
        || name.contains(' ')
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains("//")
        || name
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(Error::Message(format!("invalid branch name {name}")));
    }
    Ok(())
}

fn parse_commit_id_hex(hex: &str) -> Result<CommitId, Error> {
    let bytes = hex::decode(hex).map_err(|_| Error::Message(format!("invalid commit id {hex}")))?;
    CommitId::try_from_slice(&bytes).map_err(Error::from)
}
