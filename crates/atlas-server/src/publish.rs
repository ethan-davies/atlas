use atlas_accesslog::{EntryBody, sign_next};
use atlas_core::ScopeId;
use atlas_crypto::wrapping_keys;
use atlas_repo::access::unwrap_scope_keys;

use crate::config::unix_time;
use crate::error::Error;
use crate::identity::ServerIdentity;
use crate::repo::HostedRepo;

pub fn schedule_publish(
    repo: &HostedRepo,
    author: atlas_core::PrincipalId,
    scope_id: ScopeId,
    time: i64,
    publisher: atlas_core::PrincipalId,
) -> Result<Vec<u8>, Error> {
    let _ = (scope_id, time, publisher);
    let state = repo.access_state()?;
    if !state.is_admin(author) {
        return Err(Error::Unauthorized);
    }
    Err(Error::Message(
        "schedule publish must be recorded in a signed access log and pushed".into(),
    ))
}

pub fn publish_scope(
    repo: &HostedRepo,
    identity: &ServerIdentity,
    scope_id: ScopeId,
) -> Result<Vec<u8>, Error> {
    let mut entries = atlas_accesslog::decode_log(&repo.access_bytes()?)?;
    let mut state = atlas_accesslog::verify_and_replay(&entries)?;
    let (wrapping, _) = wrapping_keys(&identity.secret)?;
    let keys = unwrap_scope_keys(&state, identity.record.id, &wrapping)?;
    let scope_keys = keys
        .get(&scope_id)
        .ok_or_else(|| Error::Message("server does not hold scope key".into()))?;
    for epoch in scope_keys.epochs() {
        let key = scope_keys
            .epoch_key_for(epoch)
            .ok_or_else(|| Error::Message("missing epoch key".into()))?;
        let entry = sign_next(
            &state,
            identity.record.id,
            &identity.secret,
            unix_time(),
            EntryBody::Publish {
                scope_id,
                epoch,
                key: key.to_vec(),
            },
        )?;
        state.apply(&entry)?;
        entries.push(entry);
    }
    let bytes = atlas_accesslog::encode_log(&entries)?;
    repo.write_access(&bytes)?;
    Ok(bytes)
}
