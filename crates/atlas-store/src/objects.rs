use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use atlas_core::{
    BlobId, CommentId, Commit, CommitId, Commitment, LayerSealed, PullRequest, PullRequestComment,
    PullRequestId, TreeEntry, commit_id, decode_tree, encode_tree, tree_id,
};

use crate::error::Error;

#[derive(Clone, Debug)]
pub struct ObjectStore {
    root: PathBuf,
}

impl ObjectStore {
    pub fn open(atlas_dir: &Path) -> Result<Self, Error> {
        let root = atlas_dir.join("store");
        for kind in ["blobs", "layers", "commits", "trees", "prs", "comments"] {
            fs::create_dir_all(root.join(kind))?;
        }
        Ok(Self { root })
    }

    pub fn put_blob(&self, id: BlobId, bytes: &[u8]) -> Result<(), Error> {
        self.write_if_absent("blobs", &id.to_string(), bytes)
    }

    pub fn replace_blob(&self, id: BlobId, bytes: &[u8]) -> Result<(), Error> {
        self.write_replace("blobs", &id.to_string(), bytes)
    }

    pub fn get_blob(&self, id: BlobId) -> Result<Vec<u8>, Error> {
        self.read("blobs", &id.to_string())
    }

    pub fn put_layer(&self, commitment: Commitment, layer: &LayerSealed) -> Result<(), Error> {
        let bytes = layer.encode()?;
        self.write_if_absent("layers", &commitment.to_string(), &bytes)
    }

    pub fn replace_layer(&self, commitment: Commitment, layer: &LayerSealed) -> Result<(), Error> {
        let bytes = layer.encode()?;
        self.write_replace("layers", &commitment.to_string(), &bytes)
    }

    pub fn get_layer(&self, id: Commitment) -> Result<LayerSealed, Error> {
        let bytes = self.read("layers", &id.to_string())?;
        LayerSealed::decode(&bytes).map_err(|err| Error::Corrupt {
            kind: "layer",
            id: format!("{id}: {err}"),
        })
    }

    pub fn has_layer(&self, id: Commitment) -> Result<bool, Error> {
        let path = self.object_path("layers", &id.to_string())?;
        Ok(path.exists())
    }

    pub fn has_blob(&self, id: BlobId) -> Result<bool, Error> {
        Ok(self.object_path("blobs", &id.to_string())?.exists())
    }

    pub fn has_commit(&self, id: CommitId) -> Result<bool, Error> {
        Ok(self.object_path("commits", &id.to_string())?.exists())
    }

    pub fn list_blobs(&self) -> Result<Vec<BlobId>, Error> {
        self.list_ids("blobs")?
            .into_iter()
            .map(|hex| parse_id(&hex).map(BlobId::from_bytes))
            .collect()
    }

    pub fn list_layers(&self) -> Result<Vec<Commitment>, Error> {
        self.list_ids("layers")?
            .into_iter()
            .map(|hex| parse_id(&hex).map(Commitment::from_bytes))
            .collect()
    }

    pub fn list_commits(&self) -> Result<Vec<CommitId>, Error> {
        self.list_ids("commits")?
            .into_iter()
            .map(|hex| parse_id(&hex).map(CommitId::from_bytes))
            .collect()
    }

    pub fn put_pull(&self, pull: &PullRequest) -> Result<(), Error> {
        let bytes = pull.encode()?;
        self.write_replace("prs", &pull.id.to_string(), &bytes)
    }

    pub fn get_pull(&self, id: PullRequestId) -> Result<PullRequest, Error> {
        let bytes = self.read("prs", &id.to_string())?;
        let pull = PullRequest::decode(&bytes)?;
        if pull.id != id {
            return Err(Error::Corrupt {
                kind: "pull",
                id: id.to_string(),
            });
        }
        Ok(pull)
    }

    pub fn has_pull(&self, id: PullRequestId) -> Result<bool, Error> {
        Ok(self.object_path("prs", &id.to_string())?.exists())
    }

    pub fn list_pulls(&self) -> Result<Vec<PullRequestId>, Error> {
        self.list_ids("prs")?
            .into_iter()
            .map(|hex| parse_id16(&hex).map(PullRequestId::from_bytes))
            .collect()
    }

    pub fn put_comment(&self, comment: &PullRequestComment) -> Result<(), Error> {
        let bytes = comment.encode()?;
        self.write_if_absent("comments", &comment.id.to_string(), &bytes)
    }

    pub fn get_comment(&self, id: CommentId) -> Result<PullRequestComment, Error> {
        let bytes = self.read("comments", &id.to_string())?;
        let comment = PullRequestComment::decode(&bytes)?;
        if comment.id != id {
            return Err(Error::Corrupt {
                kind: "comment",
                id: id.to_string(),
            });
        }
        Ok(comment)
    }

    pub fn has_comment(&self, id: CommentId) -> Result<bool, Error> {
        Ok(self.object_path("comments", &id.to_string())?.exists())
    }

    pub fn list_comments(&self) -> Result<Vec<CommentId>, Error> {
        self.list_ids("comments")?
            .into_iter()
            .map(|hex| parse_id16(&hex).map(CommentId::from_bytes))
            .collect()
    }

    pub fn get_blob_bytes(&self, id: BlobId) -> Result<Vec<u8>, Error> {
        self.get_blob(id)
    }

    pub fn put_raw(&self, kind: &str, id: &str, bytes: &[u8]) -> Result<(), Error> {
        self.write_if_absent(kind, id, bytes)
    }

    pub fn replace_raw(&self, kind: &str, id: &str, bytes: &[u8]) -> Result<(), Error> {
        self.write_replace(kind, id, bytes)
    }

    pub fn get_raw(&self, kind: &'static str, id: &str) -> Result<Vec<u8>, Error> {
        self.read(kind, id)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn put_commit(&self, commit: &Commit) -> Result<CommitId, Error> {
        let id = commit_id(commit)?;
        let bytes = commit.encode()?;
        self.write_if_absent("commits", &id.to_string(), &bytes)?;
        Ok(id)
    }

    pub fn replace_commit(&self, commit: &Commit) -> Result<CommitId, Error> {
        let id = commit_id(commit)?;
        let bytes = commit.encode()?;
        self.write_replace("commits", &id.to_string(), &bytes)?;
        Ok(id)
    }

    pub fn delete_commit(&self, id: CommitId) -> Result<(), Error> {
        let path = self.object_path("commits", &id.to_string())?;
        if path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    pub fn get_commit(&self, id: CommitId) -> Result<Commit, Error> {
        let bytes = self.read("commits", &id.to_string())?;
        let commit = Commit::decode(&bytes)?;
        if commit_id(&commit)? != id {
            return Err(Error::Corrupt {
                kind: "commit",
                id: id.to_string(),
            });
        }
        Ok(commit)
    }

    pub fn put_tree(&self, entries: &[TreeEntry]) -> Result<[u8; 32], Error> {
        let id = *tree_id(entries)?.as_bytes();
        let bytes = encode_tree(entries)?;
        self.write_if_absent("trees", &hex::encode(id), &bytes)?;
        Ok(id)
    }

    pub fn get_tree(&self, id: [u8; 32]) -> Result<Vec<TreeEntry>, Error> {
        let hex_id = hex::encode(id);
        let bytes = self.read("trees", &hex_id)?;
        let entries = decode_tree(&bytes)?;
        if tree_id(&entries)?.as_bytes() != &id {
            return Err(Error::Corrupt {
                kind: "tree",
                id: hex_id,
            });
        }
        Ok(entries)
    }

    fn list_ids(&self, kind: &str) -> Result<Vec<String>, Error> {
        let dir = self.root.join(kind);
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::new();
        for prefix in fs::read_dir(&dir)? {
            let prefix = prefix?;
            if !prefix.file_type()?.is_dir() {
                continue;
            }
            let prefix_name = prefix.file_name();
            let prefix_name = prefix_name.to_string_lossy();
            for entry in fs::read_dir(prefix.path())? {
                let entry = entry?;
                if !entry.file_type()?.is_file() {
                    continue;
                }
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.ends_with(".tmp") {
                    continue;
                }
                ids.push(format!("{prefix_name}{name}"));
            }
        }
        ids.sort();
        Ok(ids)
    }

    fn object_path(&self, kind: &str, id: &str) -> Result<PathBuf, Error> {
        if id.len() < 2 {
            return Err(Error::Index(format!("invalid object id {id}")));
        }
        Ok(self.root.join(kind).join(&id[..2]).join(&id[2..]))
    }

    fn read(&self, kind: &'static str, id: &str) -> Result<Vec<u8>, Error> {
        let path = self.object_path(kind, id)?;
        match fs::read(&path) {
            Ok(bytes) => Ok(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(Error::Missing {
                kind,
                id: id.to_string(),
            }),
            Err(err) => Err(err.into()),
        }
    }

    fn write_if_absent(&self, kind: &str, id: &str, bytes: &[u8]) -> Result<(), Error> {
        let path = self.object_path(kind, id)?;
        if path.exists() {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        match crate::fs::atomic_replace(&tmp, &path) {
            Ok(()) => Ok(()),
            Err(_) if path.exists() => {
                let _ = fs::remove_file(&tmp);
                Ok(())
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp);
                Err(err.into())
            }
        }
    }

    fn write_replace(&self, kind: &str, id: &str, bytes: &[u8]) -> Result<(), Error> {
        let path = self.object_path(kind, id)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        crate::fs::atomic_replace(&tmp, &path)?;
        Ok(())
    }
}

fn parse_id(hex_id: &str) -> Result<[u8; 32], Error> {
    let bytes =
        hex::decode(hex_id).map_err(|_| Error::Index(format!("invalid object id {hex_id}")))?;
    bytes
        .try_into()
        .map_err(|_| Error::Index(format!("invalid object id {hex_id}")))
}

fn parse_id16(hex_id: &str) -> Result<[u8; 16], Error> {
    let bytes =
        hex::decode(hex_id).map_err(|_| Error::Index(format!("invalid object id {hex_id}")))?;
    bytes
        .try_into()
        .map_err(|_| Error::Index(format!("invalid object id {hex_id}")))
}
