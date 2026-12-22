use std::fs;
use std::path::PathBuf;

use crate::error::Error;
use crate::ext::ObjectStore;
use crate::repo::HostedRepo;

pub struct FsObjectStore {
    root: PathBuf,
}

impl FsObjectStore {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn path_for(&self, name: &str) -> Result<PathBuf, Error> {
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(Error::NotFound);
        }
        Ok(self.root.join(name))
    }
}

impl ObjectStore for FsObjectStore {
    fn open_repo(&self, name: &str) -> Result<HostedRepo, Error> {
        HostedRepo::open(&self.path_for(name)?, name)
    }

    fn list_repos(&self) -> Result<Vec<String>, Error> {
        if !self.root.exists() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        names.sort();
        Ok(names)
    }

    fn create_repo(&self, name: &str) -> Result<HostedRepo, Error> {
        let path = self.path_for(name)?;
        if path.join("access.log").exists() {
            return Err(Error::Message("repository exists".into()));
        }
        HostedRepo::open(&path, name)
    }

    fn delete_repo(&self, name: &str) -> Result<(), Error> {
        let path = self.path_for(name)?;
        if path.exists() {
            fs::remove_dir_all(path)?;
        }
        Ok(())
    }
}
