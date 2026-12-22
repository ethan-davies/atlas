mod admin;
mod workflow;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use atlas_core::{ChangeId, CommitId, ScopeId, TreeEntry};
use atlas_crypto::SigningSecret;
use atlas_diff::{tree_changes, unified_file_diff};
use atlas_policy::Policy;
use atlas_store::{Index, ObjectStore};

use crate::access::{AccessLog, bootstrap_access, unwrap_scope_keys};
use crate::commit::{CommitInput, build_commit, view_from_scan};
use crate::config::{Config, new_config, parse_id};
use crate::error::Error;
use crate::keyring::{Keyring, PrincipalKeys};
use crate::rand::{random_change_id, unix_time};
use crate::scan::scan_working_copy;
use crate::seal::{ScopeKeys, get_blob};
use crate::tree::materialize;
use crate::view::{ViewTree, view_at};

pub(crate) const ATLAS_DIR: &str = ".atlas";
const DEFAULT_BRANCH: &str = "main";
pub(crate) const POLICY_FILE: &str = "policy.toml";

#[derive(Clone, Debug)]
pub struct Status {
    pub branch: String,
    pub head: Option<CommitId>,
    pub changes: Vec<atlas_diff::PathChange>,
}

#[derive(Clone, Debug)]
pub struct LogEntry {
    pub id: CommitId,
    pub time: i64,
    pub message: String,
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

pub struct Repository {
    pub(crate) root: PathBuf,
    pub(crate) config: Config,
    pub(crate) keys_principal: PrincipalKeys,
    pub(crate) keyring: Keyring,
    pub(crate) store: ObjectStore,
    pub(crate) index: Index,
    pub(crate) access: AccessLog,
    pub(crate) scope_keys: BTreeMap<ScopeId, ScopeKeys>,
    pub(crate) policy: Policy,
}

impl Repository {
    pub fn init(root: &Path) -> Result<Self, Error> {
        let atlas_dir = root.join(ATLAS_DIR);
        if atlas_dir.exists() {
            return Err(Error::AlreadyExists);
        }
        fs::create_dir_all(root)?;
        fs::create_dir_all(atlas_dir.join("keyring"))?;
        let store = ObjectStore::open(&atlas_dir)?;
        let index = Index::open(&atlas_dir.join("index.sqlite"))?;
        let keyring = Keyring::create(&atlas_dir.join("keyring"))?;
        let secret = SigningSecret::generate()?;
        let founder = keyring.store_principal(&secret)?;
        let config = new_config(founder.id);
        config.save(&atlas_dir.join("config.toml"))?;

        let policy = Policy::builtin()?;
        fs::write(atlas_dir.join(POLICY_FILE), Policy::default_source())?;

        let access = bootstrap_access(&atlas_dir.join("access.log"), &founder)?;
        let scope_keys = unwrap_scope_keys(&access.state, founder.id, &founder.wrapping_secret)?;

        index.set_meta("head_branch", DEFAULT_BRANCH)?;
        index.set_meta("principal_id", &founder.id.to_string())?;
        index.set_ref(DEFAULT_BRANCH, None)?;
        let empty_tree = store.put_tree(&[])?;
        index.set_meta("wc_tree", &hex::encode(empty_tree))?;
        index.set_meta("wc_scopes", "{}")?;

        let repo = Self {
            root: root.to_path_buf(),
            config,
            keys_principal: founder,
            keyring,
            store,
            index,
            access,
            scope_keys,
            policy,
        };
        repo.record_op("init")?;
        Ok(repo)
    }

    pub fn open(root: &Path) -> Result<Self, Error> {
        let atlas_dir = root.join(ATLAS_DIR);
        if !atlas_dir.is_dir() {
            return Err(Error::NotARepository);
        }
        let config = Config::load(&atlas_dir.join("config.toml"))?;
        let keyring = Keyring::open(&atlas_dir.join("keyring"))?;
        let index = Index::open(&atlas_dir.join("index.sqlite"))?;
        let principal = match index.get_meta("principal_id")? {
            Some(hex) => atlas_core::PrincipalId::from_bytes(parse_id::<32>(&hex)?),
            None => config.principal_id()?,
        };
        let keys_principal = keyring.load_principal(principal)?;
        let store = ObjectStore::open(&atlas_dir)?;
        let access = AccessLog::open(&atlas_dir.join("access.log"))?;
        let policy = Policy::parse(&fs::read(atlas_dir.join(POLICY_FILE))?)?;
        let scope_keys =
            unwrap_scope_keys(&access.state, principal, &keys_principal.wrapping_secret)?;
        Ok(Self {
            root: root.to_path_buf(),
            config,
            keys_principal,
            keyring,
            store,
            index,
            access,
            scope_keys,
            policy,
        })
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

    pub fn principal_id(&self) -> atlas_core::PrincipalId {
        self.keys_principal.id
    }

    pub(crate) fn restore_op(&mut self, id: i64) -> Result<i64, Error> {
        let op = self
            .index
            .get_op(id)
            .map_err(|_| Error::OperationNotFound(id))?;
        let current = self.working_view()?;
        self.index.restore_state(&op.state)?;
        if let Some(hex) = &op.state.principal_id {
            let principal = atlas_core::PrincipalId::from_bytes(parse_id::<32>(hex)?);
            if principal != self.keys_principal.id {
                self.keys_principal = self.keyring.load_principal(principal)?;
                self.scope_keys = unwrap_scope_keys(
                    &self.access.state,
                    principal,
                    &self.keys_principal.wrapping_secret,
                )?;
            }
        }
        let target = self.current_view()?;
        self.materialize_view(&current, &target)?;
        self.index.set_cursor(id)?;
        Ok(id)
    }

    pub(crate) fn maybe_snapshot_for_read(&mut self) -> Result<(), Error> {
        if self.auto_snapshot()? {
            self.record_op("snapshot")?;
        }
        Ok(())
    }

    pub(crate) fn prepare_mutation(&mut self) -> Result<(), Error> {
        if self.config.auto_snapshot {
            self.snapshot()?;
        } else if self.is_dirty()? {
            return Err(Error::DirtyWorkingCopy);
        }
        Ok(())
    }

    fn write_pending(&mut self, view: &ViewTree) -> Result<(), Error> {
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
        if view.entries != parent_view.entries || view.scopes != parent_view.scopes {
            let id = build_commit(CommitInput {
                store: &self.store,
                access: &self.access.state,
                keys: &self.scope_keys,
                policy: &self.policy,
                author: self.keys_principal.id,
                secret: &self.keys_principal.secret,
                change_id,
                parent,
                parent_view: &parent_view,
                next_view: view,
                message: String::new(),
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
        Ok(())
    }

    fn write_wc(&self, view: &ViewTree) -> Result<(), Error> {
        let tree_id = self.store.put_tree(&view.entries)?;
        self.index.set_meta("wc_tree", &hex::encode(tree_id))?;
        self.index
            .set_meta("wc_scopes", &encode_scope_map(&view.scopes)?)?;
        Ok(())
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

    fn current_view(&self) -> Result<ViewTree, Error> {
        if let Some(hex) = self.index.get_meta("wc_tree")? {
            let entries = self.store.get_tree(parse_tree_id(&hex)?)?;
            let scopes = match self.index.get_meta("wc_scopes")? {
                Some(text) => decode_scope_map(&text)?,
                None => BTreeMap::new(),
            };
            return Ok(ViewTree { entries, scopes });
        }
        match self.head_commit()? {
            Some(id) => self.view_tree(id),
            None => Ok(ViewTree::default()),
        }
    }

    pub(crate) fn working_view(&self) -> Result<ViewTree, Error> {
        let previous = self.current_view()?;
        let scanned = scan_working_copy(&self.root, &previous.entries)?;
        view_from_scan(
            &self.store,
            &self.access.state,
            &self.scope_keys,
            &self.policy,
            &scanned,
            false,
        )
    }

    pub(crate) fn is_dirty(&self) -> Result<bool, Error> {
        Ok(self.working_view()?.entries != self.current_view()?.entries)
    }

    pub(crate) fn head_branch(&self) -> Result<String, Error> {
        self.index
            .get_meta("head_branch")?
            .ok_or_else(|| Error::Message("missing head branch".into()))
    }

    pub(crate) fn head_commit(&self) -> Result<Option<CommitId>, Error> {
        let branch = self.head_branch()?;
        Ok(self.index.get_ref(&branch)?.flatten())
    }

    pub(crate) fn pending_change_id(&self) -> Result<ChangeId, Error> {
        match self.index.get_meta("pending_change_id")? {
            Some(hex) => parse_change_id(&hex),
            None => random_change_id(),
        }
    }

    pub(crate) fn record_op(&self, command: &str) -> Result<(), Error> {
        let state = self.index.snapshot_state()?;
        self.index.append_op(unix_time(), command, &state)?;
        Ok(())
    }

    pub(crate) fn resolve_commit(&self, spec: &str) -> Result<CommitId, Error> {
        if let Ok(bytes) = hex::decode(spec)
            && bytes.len() == 32
        {
            let id = CommitId::try_from_slice(&bytes)?;
            if self.store.get_commit(id).is_ok() {
                return Ok(id);
            }
        }
        if let Some(target) = self.index.get_ref(spec)? {
            return target.ok_or_else(|| Error::CommitNotFound(spec.into()));
        }
        let mut matches = Vec::new();
        for (_, target) in self.index.list_refs()? {
            let mut current = target;
            while let Some(id) = current {
                if id.to_string().starts_with(spec) && !matches.contains(&id) {
                    matches.push(id);
                }
                current = self.store.get_commit(id)?.parents.first().copied();
            }
        }
        match matches.as_slice() {
            [id] => Ok(*id),
            [] => Err(Error::CommitNotFound(spec.into())),
            _ => Err(Error::Message(format!("ambiguous commit {spec}"))),
        }
    }

    pub(crate) fn materialize_view(
        &self,
        current: &ViewTree,
        target: &ViewTree,
    ) -> Result<(), Error> {
        materialize(&self.root, &current.entries, &target.entries, |entry| {
            self.blob_bytes(target, entry)
        })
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
        let keys = self
            .scope_keys
            .get(&scope_id)
            .ok_or_else(|| Error::ScopeUnreadable(scope_id.to_string()))?;
        get_blob(&self.store, scope_id, keys, blob)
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

pub(crate) fn validate_branch_name(name: &str) -> Result<(), Error> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains(' ')
        || name == "."
        || name == ".."
    {
        return Err(Error::Message(format!("invalid branch name {name}")));
    }
    Ok(())
}
