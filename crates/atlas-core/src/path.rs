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
        validate_component(path, part)?;
    }
    Ok(())
}

fn validate_component(path: &str, part: &str) -> Result<(), Error> {
    if part.is_empty() || part == "." || part == ".." {
        return Err(Error::InvalidPath(path.into()));
    }
    if part.ends_with('.') || part.ends_with(' ') {
        return Err(Error::InvalidPath(path.into()));
    }
    if part
        .bytes()
        .any(|byte| byte < 0x20 || matches!(byte, b'<' | b'>' | b':' | b'"' | b'|' | b'?' | b'*'))
    {
        return Err(Error::InvalidPath(path.into()));
    }
    if is_windows_reserved(part) {
        return Err(Error::InvalidPath(path.into()));
    }
    Ok(())
}

fn is_windows_reserved(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part);
    let upper = stem.to_ascii_uppercase();
    matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && matches!(upper.as_bytes()[3], b'1'..=b'9'))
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

pub fn case_collision(entries: &[TreeEntry]) -> Option<(String, String)> {
    let mut seen = std::collections::BTreeMap::new();
    for entry in entries {
        let folded = entry.path.to_lowercase();
        if let Some(previous) = seen.insert(folded, entry.path.clone())
            && previous != entry.path
        {
            return Some((previous, entry.path.clone()));
        }
    }
    None
}

pub fn normalize_path(path: &str) -> Result<String, Error> {
    let normalized = path.replace('\\', "/");
    validate_path(&normalized)?;
    Ok(normalized)
}
