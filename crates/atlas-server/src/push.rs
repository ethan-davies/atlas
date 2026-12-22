use atlas_accesslog::{decode_log, verify_and_replay};
use atlas_api::PushRequest;
use atlas_core::{BlobId, Commitment, Ref, decode_ref_log};
use atlas_repo::history::is_ancestor;
use atlas_repo::reflog::{enforce_ref_update, signer_can_write, verify_ref_log};
use atlas_repo::view::load_commit;

use crate::error::Error;
use crate::repo::HostedRepo;
use crate::session::Session;

pub fn push(repo: &HostedRepo, session: &Session, request: &PushRequest) -> Result<(), Error> {
    if !session.can_write() {
        return Err(Error::Unauthorized);
    }
    let incoming = decode_log(&request.access_log)?;
    let state = verify_and_replay(&incoming)?;
    if repo.root.join("access.log").exists() {
        let current = decode_log(&repo.access_bytes()?)?;
        if incoming.len() < current.len()
            || incoming[..current.len()]
                .iter()
                .zip(current.iter())
                .any(|(left, right)| left != right)
        {
            return Err(Error::Message("access log diverged".into()));
        }
    }
    if !state.principals.contains_key(&session.principal) {
        return Err(Error::Unauthorized);
    }

    if !request.policy.is_empty() {
        repo.write_policy(&request.policy)?;
    }
    for bytes in &request.commits {
        let id = repo.put_commit_bytes(bytes)?;
        load_commit(&repo.store, &state, id)?;
    }
    for layer in &request.layers {
        let commitment = Commitment::try_from_slice(&layer.commitment)?;
        repo.put_layer_bytes(commitment, &layer.data)?;
    }
    for blob in &request.blobs {
        let id = BlobId::try_from_slice(&blob.id)?;
        repo.store.replace_blob(id, &blob.data)?;
    }
    if !request.secrets.is_empty() {
        repo.write_secrets(&request.secrets)?;
    }
    crate::pull::accept_pushed_pulls(repo, &state, session, &request.pulls, &request.comments)?;

    for item in &request.refs {
        if !session.allows_ref(&item.name) {
            return Err(Error::Unauthorized);
        }
        let reference = Ref::decode(&item.reference)?;
        if reference.name != item.name {
            return Err(Error::Message("ref name mismatch".into()));
        }
        if repo.root.join("refs").join(&item.name).exists() {
            let current = repo.read_ref(&item.name)?;
            if current.flags.protected
                && !signer_can_write(&state, &current.write, session.principal)
            {
                return Err(Error::Unauthorized);
            }
        }
        if reference.flags.protected
            && !signer_can_write(&state, &reference.write, session.principal)
        {
            return Err(Error::Unauthorized);
        }
        let log = decode_ref_log(&item.reflog)?;
        let previous = if repo.root.join("reflogs").join(&item.name).exists() {
            let current_log = decode_ref_log(&repo.read_reflog(&item.name)?)?;
            let last = current_log
                .last()
                .ok_or_else(|| Error::Message("ref log is empty".into()))?;
            Some((last.seq, last.hash()?))
        } else {
            None
        };
        verify_ref_log(&log, &item.name, &state, &repo.store, previous)?;
        if let Ok(current) = repo.read_ref(&item.name)
            && current.target != reference.target
            && (current.flags.fast_forward_only || reference.flags.fast_forward_only)
            && !is_ancestor(&repo.store, &state, current.target, reference.target)?
        {
            return Err(Error::Message("ref update is not a fast-forward".into()));
        }
        for entry in &log {
            if !signer_can_write(&state, &reference.write, entry.signer) {
                return Err(Error::Unauthorized);
            }
            if reference.flags.require_review && !crate::pull::merged_review_allows(repo)? {
                return Err(Error::Message("ref requires review".into()));
            }
            enforce_ref_update(&repo.store, &state, reference.flags, entry.old, entry.new)?;
            if let (Some(old), Some(new)) = (entry.old, entry.new)
                && old != new
                && reference.flags.fast_forward_only
                && !is_ancestor(&repo.store, &state, old, new)?
            {
                return Err(Error::Message("ref update is not a fast-forward".into()));
            }
        }
        if let Some(target) = log.last().and_then(|entry| entry.new) {
            load_commit(&repo.store, &state, target)?;
            if reference.target != target {
                return Err(Error::Message("ref does not match log tip".into()));
            }
        }
        repo.write_ref(&item.name, &item.reference, &item.reflog)?;
    }

    repo.write_access(&request.access_log)?;
    Ok(())
}
