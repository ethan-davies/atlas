use atlas_accesslog::AccessState;
use atlas_core::{
    CommitId, FORMAT_VERSION, Ref, RefFlags, RefLogEntry, WriteAudience, encode_ref_log,
};
use atlas_crypto::{Signature, verify};
use atlas_repo::view::load_commit;

use crate::error::Error;
use crate::repo::HostedRepo;
use crate::session::Session;

pub fn pending_ref_entry(
    repo: &HostedRepo,
    name: &str,
    old: Option<CommitId>,
    new: CommitId,
    signer: atlas_core::PrincipalId,
) -> Result<RefLogEntry, Error> {
    let entries = if repo.root.join("reflogs").join(name).exists() {
        atlas_core::decode_ref_log(&repo.read_reflog(name)?)?
    } else {
        Vec::new()
    };
    let (seq, prev) = match entries.last() {
        Some(last) => (last.seq + 1, last.hash()?),
        None => (0, atlas_core::ZERO_HASH),
    };
    Ok(RefLogEntry::unsigned(
        seq,
        prev,
        name.into(),
        old,
        Some(new),
        signer,
        crate::config::unix_time(),
    ))
}

pub fn finish_ref(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    name: &str,
    mut entry: RefLogEntry,
    ref_signature: &[u8],
    immutable: bool,
) -> Result<(), Error> {
    let target = entry.new.ok_or(Error::NotFound)?;
    let key = state
        .verifying_key(session.principal)
        .map_err(|_| Error::NotFound)?;
    let hash = entry.hash()?;
    let signature = Signature::try_from_slice(ref_signature).map_err(|_| Error::NotFound)?;
    verify(&key, &hash, &signature).map_err(|_| Error::NotFound)?;
    entry.signature = ref_signature.to_vec();
    let current = repo.read_ref(name).ok();
    let mut entries = if repo.root.join("reflogs").join(name).exists() {
        atlas_core::decode_ref_log(&repo.read_reflog(name)?)?
    } else {
        Vec::new()
    };
    entries.push(entry);
    let visibility = current
        .as_ref()
        .map(|item| item.visibility)
        .or_else(|| state.scope_by_label("public").ok().map(|scope| scope.id))
        .ok_or(Error::NotFound)?;
    let reference = Ref {
        version: FORMAT_VERSION,
        name: name.into(),
        target,
        visibility,
        write: current
            .as_ref()
            .map(|item| item.write.clone())
            .unwrap_or(WriteAudience {
                scopes: Vec::new(),
                principals: vec![session.principal],
            }),
        flags: RefFlags {
            fast_forward_only: current
                .as_ref()
                .map(|item| item.flags.fast_forward_only)
                .unwrap_or(false),
            require_review: current
                .as_ref()
                .map(|item| item.flags.require_review)
                .unwrap_or(false),
            protected: current
                .as_ref()
                .map(|item| item.flags.protected)
                .unwrap_or(false),
            immutable,
        },
    };
    repo.write_ref(name, &reference.encode()?, &encode_ref_log(&entries)?)?;
    Ok(())
}

pub fn update_ref_signed(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    name: &str,
    target: CommitId,
    ref_signature: &[u8],
    immutable: bool,
) -> Result<(), Error> {
    if !session.allows_ref(name) {
        return Err(Error::NotFound);
    }
    load_commit(&repo.store, state, target)?;
    let current = repo.read_ref(name).ok();
    if current.as_ref().is_some_and(|item| item.flags.immutable) {
        return Err(Error::NotFound);
    }
    let old = current.as_ref().map(|item| item.target);
    let visibility = current
        .as_ref()
        .map(|item| item.visibility)
        .or_else(|| state.scope_by_label("public").ok().map(|scope| scope.id))
        .ok_or(Error::NotFound)?;
    if !state.can_read_scope(visibility, session.principal) {
        return Err(Error::NotFound);
    }
    let entry = pending_ref_entry(repo, name, old, target, session.principal)?;
    finish_ref(repo, state, session, name, entry, ref_signature, immutable)
}
