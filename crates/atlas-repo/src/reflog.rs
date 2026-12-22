use std::fs;
use std::path::{Path, PathBuf};

use atlas_accesslog::AccessState;
use atlas_core::{CommitId, RefLogEntry, ZERO_HASH, decode_ref_log, encode_ref_log};
use atlas_crypto::{Signature, SigningSecret, sign, verify};

use crate::error::Error;
use crate::history::is_ancestor;
use crate::rand::unix_time;
use atlas_store::ObjectStore;

pub fn reflog_dir(atlas_dir: &Path) -> PathBuf {
    atlas_dir.join("reflogs")
}

pub fn reflog_path(atlas_dir: &Path, name: &str) -> PathBuf {
    reflog_dir(atlas_dir).join(name)
}

pub fn read_reflog(path: &Path) -> Result<Vec<RefLogEntry>, Error> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    Ok(decode_ref_log(&fs::read(path)?)?)
}

pub fn write_reflog(path: &Path, entries: &[RefLogEntry]) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, encode_ref_log(entries)?)?;
    Ok(())
}

pub fn append_local_ref_update(
    atlas_dir: &Path,
    name: &str,
    old: Option<CommitId>,
    new: Option<CommitId>,
    signer: atlas_core::PrincipalId,
    secret: &SigningSecret,
) -> Result<RefLogEntry, Error> {
    if old == new {
        let entries = read_reflog(&reflog_path(atlas_dir, name))?;
        return entries
            .last()
            .cloned()
            .ok_or_else(|| Error::Message(format!("missing ref log for {name}")));
    }
    let path = reflog_path(atlas_dir, name);
    let mut entries = read_reflog(&path)?;
    let (seq, prev) = match entries.last() {
        Some(last) => (last.seq + 1, last.hash()?),
        None => (0, ZERO_HASH),
    };
    if let Some(last) = entries.last()
        && last.new != old
    {
        return Err(Error::Verify(format!(
            "ref log for {name} does not match current target"
        )));
    }
    let mut entry = RefLogEntry::unsigned(seq, prev, name.into(), old, new, signer, unix_time());
    let hash = entry.hash()?;
    entry.signature = sign(secret, &hash).as_bytes().to_vec();
    entries.push(entry.clone());
    write_reflog(&path, &entries)?;
    Ok(entry)
}

pub fn verify_ref_log(
    entries: &[RefLogEntry],
    name: &str,
    access: &AccessState,
    store: &ObjectStore,
    previous: Option<(u64, [u8; 32])>,
) -> Result<[u8; 32], Error> {
    if entries.is_empty() {
        return Err(Error::Verify(format!("ref log for {name} is empty")));
    }
    let mut prev = ZERO_HASH;
    let mut last_new = None;
    for (index, entry) in entries.iter().enumerate() {
        if entry.name != name {
            return Err(Error::Verify(format!("ref log name mismatch for {name}")));
        }
        if entry.seq != index as u64 {
            return Err(Error::Verify(format!(
                "ref log sequence {} is out of order for {name}",
                entry.seq
            )));
        }
        if entry.prev.as_slice() != prev {
            return Err(Error::Verify(format!("ref log chain is broken for {name}")));
        }
        if entry.old != last_new {
            return Err(Error::Verify(format!(
                "ref log old target mismatch for {name}"
            )));
        }
        let key = access.verifying_key(entry.signer)?;
        let signature = Signature::try_from_slice(&entry.signature)
            .map_err(|_| Error::Verify(format!("ref log signature is invalid for {name}")))?;
        verify(&key, &entry.hash()?, &signature)
            .map_err(|_| Error::Verify(format!("ref log signature failed for {name}")))?;
        prev = entry.hash()?;
        last_new = entry.new;
    }
    if let Some((seq, tip)) = previous {
        if (entries.last().unwrap().seq) < seq {
            return Err(Error::Verify(format!(
                "ref log rollback detected for {name}"
            )));
        }
        let seen = entries
            .iter()
            .find(|entry| entry.seq == seq)
            .ok_or_else(|| Error::Verify(format!("ref log rollback detected for {name}")))?;
        if seen.hash()? != tip {
            return Err(Error::Verify(format!("ref log fork detected for {name}")));
        }
    }
    let _ = store;
    Ok(prev)
}

pub fn enforce_ref_update(
    store: &ObjectStore,
    access: &AccessState,
    flags: atlas_core::RefFlags,
    old: Option<CommitId>,
    new: Option<CommitId>,
) -> Result<(), Error> {
    if flags.immutable && old.is_some() && old != new {
        return Err(Error::Verify("immutable ref cannot move".into()));
    }
    if flags.fast_forward_only
        && let (Some(old), Some(new)) = (old, new)
        && old != new
        && !is_ancestor(store, access, old, new)?
    {
        return Err(Error::Verify("ref update is not a fast-forward".into()));
    }
    Ok(())
}

pub fn signer_can_write(
    access: &AccessState,
    write: &atlas_core::WriteAudience,
    signer: atlas_core::PrincipalId,
) -> bool {
    if write.principals.contains(&signer) {
        return true;
    }
    write.scopes.iter().any(|scope| {
        access.has_grant(*scope, signer)
            || access.scope(*scope).ok().is_some_and(|s| s.is_published())
    })
}
