use atlas_accesslog::AccessState;
use atlas_api::SubmitCommitRequest;
use atlas_core::CommitId;
use atlas_crypto::{Signature, verify};
use atlas_repo::view::load_commit;

use crate::error::Error;
use crate::repo::HostedRepo;
use crate::session::Session;

use super::pending::{clear_pending, load_pending};
use super::refs::finish_ref;

pub fn submit(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    request: &SubmitCommitRequest,
) -> Result<CommitId, Error> {
    if !session.can_write() {
        return Err(Error::NotFound);
    }
    let id = CommitId::try_from_slice(&request.commit_id).map_err(|_| Error::NotFound)?;
    let pending = load_pending(repo, id)?;
    let mut commit = pending.commit;
    let key = state
        .verifying_key(session.principal)
        .map_err(|_| Error::NotFound)?;
    let signature = Signature::try_from_slice(&request.signature).map_err(|_| Error::NotFound)?;
    verify(&key, id.as_bytes(), &signature).map_err(|_| Error::NotFound)?;
    commit.signature = Some(request.signature.clone());
    repo.store.replace_commit(&commit)?;
    load_commit(&repo.store, state, id)?;
    let reference = if request.reference.is_empty() {
        "main"
    } else {
        request.reference.as_str()
    };
    finish_ref(
        repo,
        state,
        session,
        reference,
        pending.reflog,
        &request.ref_signature,
        false,
    )?;
    clear_pending(repo, id);
    Ok(id)
}
