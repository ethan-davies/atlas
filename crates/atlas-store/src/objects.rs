use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use atlas_core::{
    BlobId, Commit, CommitId, Commitment, LayerSealed, TreeEntry, commit_id, decode_tree,
    encode_tree, tree_id,
};

use crate::error::Error;

#[derive(Clone, Debug)]
pub struct ObjectStore {
    root: PathBuf,
}

impl ObjectStore {
    pub fn open(atlas_dir: &Path) -> Result<Self, Error> {
        let root = atlas_dir.join("store");
        for kind in ["blobs", "layers", "commits", "trees"] {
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

    pub fn put_commit(&self, commit: &Commit) -> Result<CommitId, Error> {
        let id = commit_id(commit)?;
        let bytes = commit.encode()?;
        self.write_if_absent("commits", &id.to_string(), &bytes)?;
        Ok(id)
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
        match fs::rename(&tmp, &path) {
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
        fs::rename(&tmp, &path)?;
        Ok(())
    }
}
