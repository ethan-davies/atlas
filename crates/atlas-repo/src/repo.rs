use std::fs;
use std::path::{Path, PathBuf};

use atlas_core::{
    ChangeId, Commit, CommitId, FORMAT_VERSION, LayerPlain, LayerRef, TreeEntry, commit_id,
    empty_policy_ref,
};
use atlas_crypto::{Signature, SigningSecret, sign, verify};
use atlas_diff::{PathChange, tree_changes, unified_file_diff};
use atlas_store::{Index, ObjectStore};

use crate::config::{Config, new_config, read_secret, write_secret};
use crate::error::Error;
use crate::rand::{random_change_id, random_salt, random_scope_id, unix_time};
use crate::scan::{scan_working_copy, tree_from_scan};
use crate::tree::{apply_ops, materialize, ops_between};

const ATLAS_DIR: &str = ".atlas";
const DEFAULT_BRANCH: &str = "main";

#[derive(Clone, Debug)]
pub struct Status {
    pub branch: String,
    pub head: Option<CommitId>,
    pub changes: Vec<PathChange>,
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

pub struct Repository {
    root: PathBuf,
    config: Config,
    secret: SigningSecret,
    store: ObjectStore,
    index: Index,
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
        let secret = SigningSecret::generate()?;
        write_secret(&atlas_dir.join("keyring").join("signing.key"), &secret)?;
        let scope_id = random_scope_id()?;
        let config = new_config(scope_id, &secret);
        config.save(&atlas_dir.join("config.toml"))?;
        index.set_meta("head_branch", DEFAULT_BRANCH)?;
        index.set_ref(DEFAULT_BRANCH, None)?;
        let empty_tree = store.put_tree(&[])?;
        index.set_meta("wc_tree", &hex::encode(empty_tree))?;
        let repo = Self {
            root: root.to_path_buf(),
            config,
            secret,
            store,
            index,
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
        let secret = read_secret(&atlas_dir.join("keyring").join("signing.key"))?;
        let store = ObjectStore::open(&atlas_dir)?;
        let index = Index::open(&atlas_dir.join("index.sqlite"))?;
        Ok(Self {
            root: root.to_path_buf(),
            config,
            secret,
            store,
            index,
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

    pub fn auto_snapshot(&mut self) -> Result<bool, Error> {
        if !self.config.auto_snapshot {
            return Ok(false);
        }
        self.snapshot()
    }

    pub fn snapshot(&mut self) -> Result<bool, Error> {
        let previous = self.current_tree()?;
        let scanned = scan_working_copy(&self.root, &previous)?;
        for file in &scanned {
            self.store.put_blob(&file.bytes)?;
        }
        let tree = tree_from_scan(&scanned);
        if tree == previous {
            let tree_id = self.store.put_tree(&tree)?;
            self.index.set_meta("wc_tree", &hex::encode(tree_id))?;
            return Ok(false);
        }
        self.write_pending(&tree)?;
        Ok(true)
    }

    pub fn commit(&mut self, message: &str) -> Result<CommitId, Error> {
        if message.trim().is_empty() {
            return Err(Error::Message("commit message is empty".into()));
        }
        self.prepare_mutation()?;
        let head = self.head_commit()?;
        let pending_tree = self.pending_tree()?;
        let head_tree = match head {
            Some(id) => self.tree_at(id)?,
            None => Vec::new(),
        };
        if pending_tree == head_tree {
            return Err(Error::NothingToCommit);
        }
        let change_id = self.pending_change_id()?;
        let commit = self.build_commit(
            change_id,
            head,
            &head_tree,
            &pending_tree,
            message.to_string(),
        )?;
        let id = self.store_signed_commit(commit)?;
        let branch = self.head_branch()?;
        self.index.set_ref(&branch, Some(id))?;
        self.start_pending(Some(id), &pending_tree)?;
        self.record_op("commit")?;
        Ok(id)
    }

    pub fn status(&mut self) -> Result<Status, Error> {
        self.maybe_snapshot_for_read()?;
        let head = self.head_commit()?;
        let head_tree = match head {
            Some(id) => self.tree_at(id)?,
            None => Vec::new(),
        };
        let current = self.working_tree()?;
        Ok(Status {
            branch: self.head_branch()?,
            head,
            changes: tree_changes(&head_tree, &current),
        })
    }

    pub fn log(&mut self) -> Result<Vec<LogEntry>, Error> {
        self.maybe_snapshot_for_read()?;
        let mut entries = Vec::new();
        let mut current = self.head_commit()?;
        while let Some(id) = current {
            let commit = self.load_commit(id)?;
            entries.push(LogEntry {
                id,
                time: commit.time,
                message: commit.message,
            });
            current = commit.parents.first().copied();
        }
        Ok(entries)
    }

    pub fn diff(&mut self, commit: Option<&str>) -> Result<String, Error> {
        self.maybe_snapshot_for_read()?;
        match commit {
            None => {
                let head_tree = match self.head_commit()? {
                    Some(id) => self.tree_at(id)?,
                    None => Vec::new(),
                };
                let current = self.working_tree()?;
                self.render_diff(&head_tree, &current, true)
            }
            Some(spec) => {
                let id = self.resolve_commit(spec)?;
                let commit = self.load_commit(id)?;
                let parent_tree = match commit.parents.first().copied() {
                    Some(parent) => self.tree_at(parent)?,
                    None => Vec::new(),
                };
                let tree = self.tree_at(id)?;
                self.render_diff(&parent_tree, &tree, false)
            }
        }
    }

    pub fn branches(&self) -> Result<Vec<BranchInfo>, Error> {
        let current = self.head_branch()?;
        Ok(self
            .index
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
        if self.index.get_ref(name)?.is_some() {
            return Err(Error::BranchExists(name.into()));
        }
        let head = self.head_commit()?.ok_or_else(|| {
            Error::Message("cannot create a branch before the first commit".into())
        })?;
        self.index.set_ref(name, Some(head))?;
        self.record_op("branch")?;
        Ok(())
    }

    pub fn checkout(&mut self, name: &str) -> Result<(), Error> {
        self.prepare_mutation()?;
        let target = self
            .index
            .get_ref(name)?
            .ok_or_else(|| Error::BranchNotFound(name.into()))?
            .ok_or_else(|| Error::Message(format!("branch {name} has no commits")))?;
        let current_tree = self.working_tree()?;
        let target_tree = self.tree_at(target)?;
        materialize(&self.root, &self.store, &current_tree, &target_tree)?;
        self.index.set_meta("head_branch", name)?;
        self.start_pending(Some(target), &target_tree)?;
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

    fn restore_op(&mut self, id: i64) -> Result<i64, Error> {
        let op = self
            .index
            .get_op(id)
            .map_err(|_| Error::OperationNotFound(id))?;
        let current_tree = self.working_tree()?;
        self.index.restore_state(&op.state)?;
        let target_tree = match &op.state.wc_tree {
            Some(hex) => self.store.get_tree(parse_tree_id(hex)?)?,
            None => Vec::new(),
        };
        materialize(&self.root, &self.store, &current_tree, &target_tree)?;
        self.index.set_cursor(id)?;
        Ok(id)
    }

    fn maybe_snapshot_for_read(&mut self) -> Result<(), Error> {
        if self.auto_snapshot()? {
            self.record_op("snapshot")?;
        }
        Ok(())
    }

    fn prepare_mutation(&mut self) -> Result<(), Error> {
        if self.config.auto_snapshot {
            self.snapshot()?;
        } else if self.is_dirty()? {
            return Err(Error::DirtyWorkingCopy);
        }
        Ok(())
    }

    fn write_pending(&mut self, tree: &[TreeEntry]) -> Result<(), Error> {
        let parent = self.head_commit()?;
        let change_id = match self.index.get_meta("pending_change_id")? {
            Some(hex) => parse_change_id(&hex)?,
            None => random_change_id()?,
        };
        self.index
            .set_meta("pending_change_id", &change_id.to_string())?;
        let parent_tree = match parent {
            Some(id) => self.tree_at(id)?,
            None => Vec::new(),
        };
        let commit = self.build_commit(change_id, parent, &parent_tree, tree, String::new())?;
        let id = self.store_signed_commit(commit)?;
        self.index.set_meta("pending_commit", &id.to_string())?;
        let tree_id = self.store.put_tree(tree)?;
        self.index.set_meta("wc_tree", &hex::encode(tree_id))?;
        Ok(())
    }

    fn start_pending(&mut self, parent: Option<CommitId>, tree: &[TreeEntry]) -> Result<(), Error> {
        let change_id = random_change_id()?;
        self.index
            .set_meta("pending_change_id", &change_id.to_string())?;
        let parent_tree = tree.to_vec();
        let commit = self.build_commit(change_id, parent, &parent_tree, tree, String::new())?;
        let id = self.store_signed_commit(commit)?;
        self.index.set_meta("pending_commit", &id.to_string())?;
        let tree_id = self.store.put_tree(tree)?;
        self.index.set_meta("wc_tree", &hex::encode(tree_id))?;
        Ok(())
    }

    fn build_commit(
        &self,
        change_id: ChangeId,
        parent: Option<CommitId>,
        parent_tree: &[TreeEntry],
        tree: &[TreeEntry],
        message: String,
    ) -> Result<Commit, Error> {
        let ops = ops_between(parent_tree, tree);
        let layer = LayerPlain {
            version: FORMAT_VERSION,
            ops,
            deps: vec![],
            salt: random_salt()?,
            checkpoint: Some(tree.to_vec()),
            note: None,
        };
        let commitment = self.store.put_layer(&layer)?;
        let mut layers = vec![LayerRef {
            scope_id: self.config.scope_id()?,
            commitment,
        }];
        layers.sort_by_key(|layer| layer.scope_id);
        Ok(Commit {
            version: FORMAT_VERSION,
            change_id,
            parents: parent.into_iter().collect(),
            layers,
            policy_ref: empty_policy_ref(),
            author: self.config.principal_id()?,
            time: unix_time(),
            message,
            provenance: None,
            signature: None,
        })
    }

    fn store_signed_commit(&self, mut commit: Commit) -> Result<CommitId, Error> {
        let id = commit_id(&commit)?;
        let signature = sign(&self.secret, id.as_bytes());
        commit.signature = Some(signature.as_bytes().to_vec());
        let stored = self.store.put_commit(&commit)?;
        self.verify_commit(&commit, stored)?;
        Ok(stored)
    }

    fn load_commit(&self, id: CommitId) -> Result<Commit, Error> {
        let commit = self.store.get_commit(id)?;
        self.verify_commit(&commit, id)?;
        Ok(commit)
    }

    fn verify_commit(&self, commit: &Commit, id: CommitId) -> Result<(), Error> {
        if commit_id(commit)? != id {
            return Err(Error::BadSignature);
        }
        let signature = commit
            .signature
            .as_deref()
            .ok_or(Error::BadSignature)
            .and_then(|bytes| Signature::try_from_slice(bytes).map_err(|_| Error::BadSignature))?;
        verify(&self.config.verifying_key()?, id.as_bytes(), &signature)
            .map_err(|_| Error::BadSignature)?;
        Ok(())
    }

    fn tree_at(&self, id: CommitId) -> Result<Vec<TreeEntry>, Error> {
        let commit = self.load_commit(id)?;
        let scope_id = self.config.scope_id()?;
        if let Some(layer_ref) = commit
            .layers
            .iter()
            .find(|layer| layer.scope_id == scope_id)
        {
            let layer = self.store.get_layer(layer_ref.commitment)?;
            if let Some(checkpoint) = layer.checkpoint {
                atlas_core::validate_tree(&checkpoint)?;
                return Ok(checkpoint);
            }
            let parent_tree = match commit.parents.first().copied() {
                Some(parent) => self.tree_at(parent)?,
                None => Vec::new(),
            };
            return apply_ops(&parent_tree, &layer.ops);
        }
        match commit.parents.first().copied() {
            Some(parent) => self.tree_at(parent),
            None => Ok(Vec::new()),
        }
    }

    fn current_tree(&self) -> Result<Vec<TreeEntry>, Error> {
        if let Some(hex) = self.index.get_meta("wc_tree")? {
            return Ok(self.store.get_tree(parse_tree_id(&hex)?)?);
        }
        match self.head_commit()? {
            Some(id) => self.tree_at(id),
            None => Ok(Vec::new()),
        }
    }

    fn pending_tree(&self) -> Result<Vec<TreeEntry>, Error> {
        self.current_tree()
    }

    fn working_tree(&self) -> Result<Vec<TreeEntry>, Error> {
        let previous = self.current_tree()?;
        let scanned = scan_working_copy(&self.root, &previous)?;
        Ok(tree_from_scan(&scanned))
    }

    fn is_dirty(&self) -> Result<bool, Error> {
        Ok(self.working_tree()? != self.current_tree()?)
    }

    fn head_branch(&self) -> Result<String, Error> {
        self.index
            .get_meta("head_branch")?
            .ok_or_else(|| Error::Message("missing head branch".into()))
    }

    fn head_commit(&self) -> Result<Option<CommitId>, Error> {
        let branch = self.head_branch()?;
        Ok(self.index.get_ref(&branch)?.flatten())
    }

    fn pending_change_id(&self) -> Result<ChangeId, Error> {
        match self.index.get_meta("pending_change_id")? {
            Some(hex) => parse_change_id(&hex),
            None => random_change_id(),
        }
    }

    fn record_op(&self, command: &str) -> Result<(), Error> {
        let state = self.index.snapshot_state()?;
        self.index.append_op(unix_time(), command, &state)?;
        Ok(())
    }

    fn resolve_commit(&self, spec: &str) -> Result<CommitId, Error> {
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

    fn render_diff(
        &self,
        before: &[TreeEntry],
        after: &[TreeEntry],
        working_copy: bool,
    ) -> Result<String, Error> {
        let mut out = String::new();
        for change in tree_changes(before, after) {
            let old = before.iter().find(|entry| entry.path == change.path);
            let new = after.iter().find(|entry| entry.path == change.path);
            let old_bytes = match old {
                Some(entry) => Some(self.blob_bytes(entry)?),
                None => None,
            };
            let new_bytes = match new {
                Some(entry) if working_copy => Some(self.working_bytes(&entry.path)?),
                Some(entry) => Some(self.blob_bytes(entry)?),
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

    fn blob_bytes(&self, entry: &TreeEntry) -> Result<Vec<u8>, Error> {
        let blob = entry
            .blob_refs
            .first()
            .copied()
            .ok_or_else(|| Error::Message(format!("missing blob for {}", entry.path)))?;
        Ok(self.store.get_blob(blob)?)
    }

    fn working_bytes(&self, path: &str) -> Result<Vec<u8>, Error> {
        let mut fs_path = self.root.clone();
        for part in path.split('/') {
            fs_path.push(part);
        }
        Ok(fs::read(fs_path)?)
    }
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

fn validate_branch_name(name: &str) -> Result<(), Error> {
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
