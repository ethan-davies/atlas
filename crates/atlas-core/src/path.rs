use crate::error::Error;
use crate::object::TreeEntry;

pub fn validate_path(path: &str) -> Result<(), Error> {
    if path.is_empty() {
        return Err(Error::InvalidPath("path is empty".into()));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(Error::InvalidPath(path.into()));
    }
    if path.contains('\\') || path.contains('\0') {
        return Err(Error::InvalidPath(path.into()));
    }
    if path.ends_with('/') {
        return Err(Error::InvalidPath(path.into()));
    }
    let mut parts = path.split('/');
    let first = parts.next().unwrap_or("");
    if first == ".atlas" || first == ".git" {
        return Err(Error::InvalidPath(path.into()));
    }
    for part in std::iter::once(first).chain(parts) {
        if part.is_empty() || part == "." || part == ".." {
            return Err(Error::InvalidPath(path.into()));
        }
    }
    Ok(())
}

pub fn validate_tree(entries: &[TreeEntry]) -> Result<(), Error> {
    for entry in entries {
        validate_path(&entry.path)?;
    }
    if !entries.windows(2).all(|pair| pair[0].path < pair[1].path) {
        if let Some(pair) = entries.windows(2).find(|pair| pair[0].path == pair[1].path) {
            return Err(Error::DuplicatePath(pair[0].path.clone()));
        }
        return Err(Error::UnsortedTree);
    }
    Ok(())
}

pub fn normalize_path(path: &str) -> Result<String, Error> {
    let normalized = path.replace('\\', "/");
    validate_path(&normalized)?;
    Ok(normalized)
}
