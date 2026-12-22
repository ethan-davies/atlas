use atlas_accesslog::AccessState;
use atlas_api::RefRecord;
use atlas_core::{Ref, decode_ref_log};

use crate::access::can_read_scope;
use crate::error::Error;
use crate::repo::HostedRepo;
use crate::session::Session;

pub fn visible_refs(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
) -> Result<Vec<RefRecord>, Error> {
    if !session.can_read() {
        return Err(Error::Unauthorized);
    }
    let mut refs = Vec::new();
    for name in repo.list_ref_names()? {
        if !session.allows_ref(&name) {
            continue;
        }
        let reference = repo.read_ref(&name)?;
        if !can_read_scope(state, session, reference.visibility) {
            continue;
        }
        refs.push(RefRecord {
            name: name.clone(),
            reference: reference.encode()?,
            reflog: repo.read_reflog(&name)?,
        });
    }
    Ok(refs)
}

pub fn require_visible_ref(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    name: &str,
) -> Result<Ref, Error> {
    if !session.allows_ref(name) {
        return Err(Error::NotFound);
    }
    let reference = repo.read_ref(name).map_err(|_| Error::NotFound)?;
    if !can_read_scope(state, session, reference.visibility) {
        return Err(Error::NotFound);
    }
    let _ = decode_ref_log(&repo.read_reflog(name)?)?;
    Ok(reference)
}
