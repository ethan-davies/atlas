use std::fs;
use std::path::{Path, PathBuf};

use crate::error::Error;
use crate::store::RemoteStore;

pub struct FolderStore {
    root: PathBuf,
}

impl FolderStore {
    pub fn open(root: &Path) -> Result<Self, Error> {
        fs::create_dir_all(root)?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    pub fn lock(&self) -> Result<FolderLock, Error> {
        let path = self.root.join("lock");
        for _ in 0..50 {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(_) => return Ok(FolderLock { path }),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(err) => return Err(err.into()),
            }
        }
        Err(Error::Message("remote is locked".into()))
    }

    fn path_for(&self, key: &str) -> Result<PathBuf, Error> {
        if key.is_empty() || key.contains("..") || key.starts_with('/') || key.contains('\\') {
            return Err(Error::Message(format!("invalid remote key {key}")));
        }
        Ok(self.root.join(key))
    }
}

pub struct FolderLock {
    path: PathBuf,
}

impl Drop for FolderLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

impl RemoteStore for FolderStore {
    fn get(&self, key: &str) -> Result<Vec<u8>, Error> {
        let path = self.path_for(key)?;
        match fs::read(&path) {
            Ok(bytes) => Ok(bytes),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(Error::Missing(key.into()))
            }
            Err(err) => Err(err.into()),
        }
    }

    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), Error> {
        let path = self.path_for(key)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, bytes)?;
        atomic_replace(&tmp, &path)?;
        Ok(())
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, Error> {
        let mut keys = Vec::new();
        collect_keys(&self.root, &self.root, prefix, &mut keys)?;
        keys.sort();
        Ok(keys)
    }

    fn delete(&self, key: &str) -> Result<(), Error> {
        let path = self.path_for(key)?;
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

fn collect_keys(
    root: &Path,
    dir: &Path,
    prefix: &str,
    keys: &mut Vec<String>,
) -> Result<(), Error> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            collect_keys(root, &path, prefix, keys)?;
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .map_err(|_| Error::Message("invalid remote path".into()))?;
        let key = rel.to_string_lossy().replace('\\', "/");
        if key == "lock" || key == "FORMAT" || key.ends_with(".tmp") {
            continue;
        }
        if prefix.is_empty() || key.starts_with(prefix) {
            keys.push(key);
        }
    }
    Ok(())
}

fn atomic_replace(tmp: &Path, dest: &Path) -> Result<(), Error> {
    match fs::rename(tmp, dest) {
        Ok(()) => Ok(()),
        Err(_) if dest.exists() => {
            if dest.is_dir() {
                fs::remove_dir_all(dest)?;
            } else {
                fs::remove_file(dest)?;
            }
            fs::rename(tmp, dest)?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}
