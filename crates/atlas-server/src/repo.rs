use std::fs;
use std::path::{Path, PathBuf};

use atlas_accesslog::{AccessState, decode_log, encode_log, verify_and_replay};
use atlas_core::{
    CommentId, Commit, CommitId, Commitment, LayerSealed, PullRequest, PullRequestComment,
    PullRequestId, Ref,
};
use atlas_remote::FolderStore;
use atlas_store::ObjectStore;

use crate::error::Error;

pub struct HostedRepo {
    pub name: String,
    pub root: PathBuf,
    pub store: ObjectStore,
    pub files: FolderStore,
}

impl HostedRepo {
    pub fn open(root: &Path, name: &str) -> Result<Self, Error> {
        fs::create_dir_all(root)?;
        Ok(Self {
            name: name.into(),
            root: root.to_path_buf(),
            store: ObjectStore::open(root)?,
            files: FolderStore::open(root)?,
        })
    }

    pub fn exists(root: &Path) -> bool {
        root.join("access.log").exists()
    }

    pub fn access_bytes(&self) -> Result<Vec<u8>, Error> {
        if !self.root.join("access.log").exists() {
            return Ok(Vec::new());
        }
        Ok(fs::read(self.root.join("access.log"))?)
    }

    pub fn access_state(&self) -> Result<AccessState, Error> {
        let bytes = self.access_bytes()?;
        if bytes.is_empty() {
            return Err(Error::NotFound);
        }
        Ok(verify_and_replay(&decode_log(&bytes)?)?)
    }

    pub fn write_access(&self, bytes: &[u8]) -> Result<AccessState, Error> {
        let entries = decode_log(bytes)?;
        let state = verify_and_replay(&entries)?;
        fs::write(self.root.join("access.log"), encode_log(&entries)?)?;
        Ok(state)
    }

    pub fn policy_bytes(&self, state: &AccessState) -> Result<Vec<u8>, Error> {
        let policy_ref = state
            .policy_ref
            .ok_or_else(|| Error::Message("missing policy ref".into()))?;
        let path = self.root.join("policy").join(hex::encode(policy_ref));
        if !path.exists() {
            return Err(Error::NotFound);
        }
        Ok(fs::read(path)?)
    }

    pub fn write_policy(&self, bytes: &[u8]) -> Result<(), Error> {
        let policy_ref = atlas_core::policy_ref(bytes);
        let dir = self.root.join("policy");
        fs::create_dir_all(&dir)?;
        fs::write(dir.join(policy_ref.to_string()), bytes)?;
        Ok(())
    }

    pub fn list_ref_names(&self) -> Result<Vec<String>, Error> {
        let dir = self.root.join("refs");
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn read_ref(&self, name: &str) -> Result<Ref, Error> {
        let path = self.root.join("refs").join(name);
        if !path.exists() {
            return Err(Error::NotFound);
        }
        Ok(Ref::decode(&fs::read(path)?)?)
    }

    pub fn read_reflog(&self, name: &str) -> Result<Vec<u8>, Error> {
        let path = self.root.join("reflogs").join(name);
        if !path.exists() {
            return Err(Error::NotFound);
        }
        Ok(fs::read(path)?)
    }

    pub fn write_ref(&self, name: &str, reference: &[u8], reflog: &[u8]) -> Result<(), Error> {
        fs::create_dir_all(self.root.join("refs"))?;
        fs::create_dir_all(self.root.join("reflogs"))?;
        fs::write(self.root.join("refs").join(name), reference)?;
        fs::write(self.root.join("reflogs").join(name), reflog)?;
        Ok(())
    }

    pub fn put_commit_bytes(&self, bytes: &[u8]) -> Result<CommitId, Error> {
        let commit = Commit::decode(bytes)?;
        Ok(self.store.put_commit(&commit)?)
    }

    pub fn put_layer_bytes(&self, commitment: Commitment, bytes: &[u8]) -> Result<(), Error> {
        let layer = LayerSealed::decode(bytes)?;
        self.store.replace_layer(commitment, &layer)?;
        Ok(())
    }

    pub fn secrets(&self) -> Result<Option<Vec<u8>>, Error> {
        let path = self.root.join("secrets.sealed");
        if path.exists() {
            Ok(Some(fs::read(path)?))
        } else {
            Ok(None)
        }
    }

    pub fn write_secrets(&self, bytes: &[u8]) -> Result<(), Error> {
        fs::write(self.root.join("secrets.sealed"), bytes)?;
        Ok(())
    }

    pub fn put_pull_bytes(&self, bytes: &[u8]) -> Result<PullRequestId, Error> {
        let pull = PullRequest::decode(bytes)?;
        self.store.put_pull(&pull)?;
        Ok(pull.id)
    }

    pub fn get_pull(&self, id: PullRequestId) -> Result<PullRequest, Error> {
        Ok(self.store.get_pull(id)?)
    }

    pub fn list_pulls(&self) -> Result<Vec<PullRequest>, Error> {
        let mut pulls = Vec::new();
        for id in self.store.list_pulls()? {
            pulls.push(self.store.get_pull(id)?);
        }
        Ok(pulls)
    }

    pub fn put_comment_bytes(&self, bytes: &[u8]) -> Result<CommentId, Error> {
        let comment = PullRequestComment::decode(bytes)?;
        self.store.put_comment(&comment)?;
        Ok(comment.id)
    }

    pub fn list_comments(&self) -> Result<Vec<PullRequestComment>, Error> {
        let mut comments = Vec::new();
        for id in self.store.list_comments()? {
            comments.push(self.store.get_comment(id)?);
        }
        Ok(comments)
    }
}
