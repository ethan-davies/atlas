use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use atlas_repo::GitFile;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use sha1::{Digest, Sha1};
use sha2::Sha256;

use crate::error::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashKind {
    Sha1,
    Sha256,
}

impl HashKind {
    pub fn hex_len(self) -> usize {
        match self {
            Self::Sha1 => 40,
            Self::Sha256 => 64,
        }
    }
}

pub fn hash_object(kind: HashKind, object_kind: &str, data: &[u8]) -> String {
    let mut framed = Vec::with_capacity(object_kind.len() + 16 + data.len());
    framed.extend_from_slice(object_kind.as_bytes());
    framed.push(b' ');
    framed.extend_from_slice(data.len().to_string().as_bytes());
    framed.push(0);
    framed.extend_from_slice(data);
    match kind {
        HashKind::Sha1 => hex::encode(Sha1::digest(&framed)),
        HashKind::Sha256 => hex::encode(Sha256::digest(&framed)),
    }
}

pub fn write_loose_object(
    git_dir: &Path,
    kind: HashKind,
    object_kind: &str,
    data: &[u8],
) -> Result<String, Error> {
    let sha = hash_object(kind, object_kind, data);
    let path = object_path(git_dir, &sha)?;
    if path.exists() {
        return Ok(sha);
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut framed = Vec::with_capacity(object_kind.len() + 16 + data.len());
    framed.extend_from_slice(object_kind.as_bytes());
    framed.push(b' ');
    framed.extend_from_slice(data.len().to_string().as_bytes());
    framed.push(0);
    framed.extend_from_slice(data);
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&framed)?;
    let compressed = encoder.finish()?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, compressed)?;
    match fs::rename(&tmp, &path) {
        Ok(()) => Ok(sha),
        Err(_) if path.exists() => {
            let _ = fs::remove_file(&tmp);
            Ok(sha)
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp);
            Err(err.into())
        }
    }
}

pub fn write_tree(git_dir: &Path, kind: HashKind, files: &[GitFile]) -> Result<String, Error> {
    let mut root = Node::default();
    for file in files {
        root.insert(&file.path, file.mode, file)?;
    }
    root.write(git_dir, kind)
}

pub fn encode_commit(
    tree: &str,
    parents: &[String],
    author: &str,
    committer: &str,
    message: &str,
) -> Vec<u8> {
    let mut out = String::new();
    out.push_str("tree ");
    out.push_str(tree);
    out.push('\n');
    for parent in parents {
        out.push_str("parent ");
        out.push_str(parent);
        out.push('\n');
    }
    out.push_str("author ");
    out.push_str(author);
    out.push('\n');
    out.push_str("committer ");
    out.push_str(committer);
    out.push_str("\n\n");
    out.push_str(message);
    if !message.ends_with('\n') {
        out.push('\n');
    }
    out.into_bytes()
}

pub fn parse_commit_parents(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut parents = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if let Some(parent) = line.strip_prefix("parent ") {
            parents.push(parent.to_string());
        }
    }
    parents
}

pub fn parse_commit_identity(bytes: &[u8], key: &str) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let prefix = format!("{key} ");
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if let Some(value) = line.strip_prefix(&prefix) {
            return Some(value.to_string());
        }
    }
    None
}

pub fn detect_hash_kind(git_dir: &Path) -> HashKind {
    if let Ok(config) = fs::read_to_string(git_dir.join("config"))
        && config.lines().any(|line| {
            let line = line.trim();
            line.eq_ignore_ascii_case("objectformat = sha256")
                || line.eq_ignore_ascii_case("objectformat=sha256")
        })
    {
        return HashKind::Sha256;
    }
    let head = git_dir.join("HEAD");
    if let Ok(text) = fs::read_to_string(&head)
        && let Some(sha) = text.split_whitespace().last()
        && sha.len() == 64
    {
        return HashKind::Sha256;
    }
    HashKind::Sha1
}

pub fn infer_hash_kind(
    dest: &Path,
    imported_shas: impl IntoIterator<Item = impl AsRef<str>>,
) -> HashKind {
    let git_dir = if dest.join(".git").is_dir() {
        dest.join(".git")
    } else {
        dest.to_path_buf()
    };
    if git_dir.join("HEAD").exists() || git_dir.join("config").exists() {
        return detect_hash_kind(&git_dir);
    }
    if imported_shas
        .into_iter()
        .any(|sha| sha.as_ref().len() == HashKind::Sha256.hex_len())
    {
        HashKind::Sha256
    } else {
        HashKind::Sha1
    }
}

fn object_path(git_dir: &Path, sha: &str) -> Result<PathBuf, Error> {
    if sha.len() < 3 {
        return Err(Error::Message(format!("invalid git object id {sha}")));
    }
    Ok(git_dir.join("objects").join(&sha[..2]).join(&sha[2..]))
}

#[derive(Default)]
struct Node {
    files: BTreeMap<String, (u32, Vec<u8>)>,
    dirs: BTreeMap<String, Node>,
}

impl Node {
    fn insert(&mut self, path: &str, mode: u32, file: &GitFile) -> Result<(), Error> {
        let name = path
            .split('/')
            .next()
            .ok_or_else(|| Error::Message("empty git path".into()))?;
        if let Some(rest) = path.strip_prefix(&format!("{name}/")) {
            self.dirs
                .entry(name.to_string())
                .or_default()
                .insert(rest, mode, file)
        } else {
            self.files
                .insert(name.to_string(), (mode, file.bytes.clone()));
            Ok(())
        }
    }

    fn write(&self, git_dir: &Path, kind: HashKind) -> Result<String, Error> {
        self.write_inner(git_dir, kind).map(|(sha, _)| sha)
    }

    fn write_inner(&self, git_dir: &Path, kind: HashKind) -> Result<(String, Vec<u8>), Error> {
        let mut entries = Vec::new();
        for (name, (mode, bytes)) in &self.files {
            let sha = write_loose_object(git_dir, kind, "blob", bytes)?;
            entries.push(TreeEntry {
                name: name.clone(),
                tree: false,
                mode: git_mode(*mode),
                sha,
            });
        }
        for (name, dir) in &self.dirs {
            let (sha, _) = dir.write_inner(git_dir, kind)?;
            entries.push(TreeEntry {
                name: name.clone(),
                tree: true,
                mode: "40000".into(),
                sha,
            });
        }
        entries.sort_by(git_tree_order);
        let mut data = Vec::new();
        for entry in entries {
            data.extend_from_slice(entry.mode.as_bytes());
            data.push(b' ');
            data.extend_from_slice(entry.name.as_bytes());
            data.push(0);
            data.extend_from_slice(&decode_sha(kind, &entry.sha)?);
        }
        let sha = write_loose_object(git_dir, kind, "tree", &data)?;
        Ok((sha, data))
    }
}

struct TreeEntry {
    name: String,
    tree: bool,
    mode: String,
    sha: String,
}

fn git_tree_order(a: &TreeEntry, b: &TreeEntry) -> std::cmp::Ordering {
    let a_name = if a.tree {
        format!("{}/", a.name)
    } else {
        a.name.clone()
    };
    let b_name = if b.tree {
        format!("{}/", b.name)
    } else {
        b.name.clone()
    };
    a_name.cmp(&b_name)
}

fn git_mode(mode: u32) -> String {
    match mode {
        0o100755 => "100755".into(),
        0o120000 => "120000".into(),
        _ => "100644".into(),
    }
}

fn decode_sha(kind: HashKind, sha: &str) -> Result<Vec<u8>, Error> {
    if sha.len() != kind.hex_len() {
        return Err(Error::Message(format!("invalid git object id {sha}")));
    }
    hex::decode(sha).map_err(|_| Error::Message(format!("invalid git object id {sha}")))
}
