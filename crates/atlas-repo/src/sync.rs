use std::fs;
use std::path::Path;

use atlas_core::{CommitId, FORMAT_VERSION, Ref, decode_ref_log};
use atlas_remote::RemoteStore;
use atlas_store::ObjectStore;

use crate::error::Error;
use crate::reflog::{read_reflog, write_reflog};

pub fn policy_dir(atlas_dir: &Path) -> std::path::PathBuf {
    atlas_dir.join("policy")
}

pub fn store_policy(atlas_dir: &Path, bytes: &[u8]) -> Result<atlas_core::Commitment, Error> {
    let policy_ref = atlas_core::policy_ref(bytes);
    let dir = policy_dir(atlas_dir);
    fs::create_dir_all(&dir)?;
    fs::write(dir.join(policy_ref.to_string()), bytes)?;
    Ok(policy_ref)
}

pub fn load_policy_bytes(
    atlas_dir: &Path,
    policy_ref: atlas_core::Commitment,
) -> Result<Vec<u8>, Error> {
    let path = policy_dir(atlas_dir).join(policy_ref.to_string());
    if path.exists() {
        return Ok(fs::read(path)?);
    }
    let fallback = atlas_dir.join("policy.toml");
    let bytes = fs::read(fallback)?;
    if atlas_core::policy_ref(&bytes) != policy_ref {
        return Err(Error::Verify("policy bytes do not match policy ref".into()));
    }
    Ok(bytes)
}

pub fn upload_objects(store: &ObjectStore, remote: &dyn RemoteStore) -> Result<(), Error> {
    for id in store.list_blobs()? {
        remote.put(
            &format!(
                "store/blobs/{}/{}",
                &id.to_string()[..2],
                &id.to_string()[2..]
            ),
            &store.get_blob(id)?,
        )?;
    }
    for id in store.list_layers()? {
        let sealed = store.get_layer(id)?;
        remote.put(
            &format!(
                "store/layers/{}/{}",
                &id.to_string()[..2],
                &id.to_string()[2..]
            ),
            &sealed.encode()?,
        )?;
    }
    for id in store.list_commits()? {
        let commit = store.get_commit(id)?;
        remote.put(
            &format!(
                "store/commits/{}/{}",
                &id.to_string()[..2],
                &id.to_string()[2..]
            ),
            &commit.encode()?,
        )?;
    }
    for id in store.list_pulls()? {
        let pull = store.get_pull(id)?;
        remote.put(
            &format!(
                "store/prs/{}/{}",
                &id.to_string()[..2],
                &id.to_string()[2..]
            ),
            &pull.encode()?,
        )?;
    }
    for id in store.list_comments()? {
        let comment = store.get_comment(id)?;
        remote.put(
            &format!(
                "store/comments/{}/{}",
                &id.to_string()[..2],
                &id.to_string()[2..]
            ),
            &comment.encode()?,
        )?;
    }
    Ok(())
}

pub fn download_objects(store: &ObjectStore, remote: &dyn RemoteStore) -> Result<(), Error> {
    for key in remote.list("store/")? {
        let bytes = remote.get(&key)?;
        let Some((kind, id)) = parse_object_key(&key) else {
            continue;
        };
        match kind {
            "blobs" => {
                let blob = atlas_core::BlobId::try_from_slice(&hex_id(&id)?)?;
                store.replace_blob(blob, &bytes)?;
            }
            "layers" => {
                let commitment = atlas_core::Commitment::try_from_slice(&hex_id(&id)?)?;
                let layer = atlas_core::LayerSealed::decode(&bytes)?;
                store.replace_layer(commitment, &layer)?;
            }
            "commits" => {
                let commit = atlas_core::Commit::decode(&bytes)?;
                let commit_id = atlas_core::commit_id(&commit)?;
                if commit_id.to_string() != id {
                    return Err(Error::Verify(format!(
                        "remote commit {id} failed integrity check"
                    )));
                }
                if store.has_commit(commit_id)? {
                    let local = store.get_commit(commit_id)?;
                    if local.encode()? != bytes {
                        return Err(Error::Verify(format!(
                            "remote commit {id} does not match local object"
                        )));
                    }
                } else {
                    store.put_commit(&commit)?;
                }
            }
            "trees" => {
                let entries = atlas_core::decode_tree(&bytes)?;
                store.put_tree(&entries)?;
            }
            "prs" => {
                let pull = atlas_core::PullRequest::decode(&bytes)?;
                if pull.id.to_string() != id {
                    return Err(Error::Verify(format!(
                        "remote pull request {id} failed integrity check"
                    )));
                }
                store.put_pull(&pull)?;
            }
            "comments" => {
                let comment = atlas_core::PullRequestComment::decode(&bytes)?;
                if comment.id.to_string() != id {
                    return Err(Error::Verify(format!(
                        "remote comment {id} failed integrity check"
                    )));
                }
                store.put_comment(&comment)?;
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn upload_ref(
    remote: &dyn RemoteStore,
    name: &str,
    target: CommitId,
    visibility: atlas_core::ScopeId,
    write: atlas_core::WriteAudience,
    flags: atlas_core::RefFlags,
    atlas_dir: &Path,
) -> Result<(), Error> {
    let reference = Ref {
        version: FORMAT_VERSION,
        name: name.into(),
        target,
        visibility,
        write,
        flags,
    };
    remote.put(&format!("refs/{name}"), &reference.encode()?)?;
    let entries = read_reflog(&crate::reflog::reflog_path(atlas_dir, name))?;
    remote.put(
        &format!("reflogs/{name}"),
        &atlas_core::encode_ref_log(&entries)?,
    )?;
    Ok(())
}

pub fn download_ref_log(
    remote: &dyn RemoteStore,
    name: &str,
) -> Result<Vec<atlas_core::RefLogEntry>, Error> {
    let bytes = remote.get(&format!("reflogs/{name}"))?;
    Ok(decode_ref_log(&bytes)?)
}

fn parse_object_key(key: &str) -> Option<(&str, String)> {
    let rest = key.strip_prefix("store/")?;
    let (kind, rest) = rest.split_once('/')?;
    let (prefix, suffix) = rest.split_once('/')?;
    Some((kind, format!("{prefix}{suffix}")))
}

fn hex_id(hex_id: &str) -> Result<Vec<u8>, Error> {
    hex::decode(hex_id).map_err(|_| Error::Message(format!("invalid object id {hex_id}")))
}

pub fn write_downloaded_reflog(
    atlas_dir: &Path,
    name: &str,
    entries: &[atlas_core::RefLogEntry],
) -> Result<(), Error> {
    write_reflog(&crate::reflog::reflog_path(atlas_dir, name), entries)
}
