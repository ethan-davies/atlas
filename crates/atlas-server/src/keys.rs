use std::collections::BTreeMap;

use atlas_accesslog::AccessState;
use atlas_core::ScopeId;
use atlas_crypto::wrapping_keys;
use atlas_repo::access::{published_scope_keys, unwrap_scope_keys};
use atlas_repo::seal::ScopeKeys;

use crate::access::can_read_scope;
use crate::error::Error;
use crate::identity::ServerIdentity;
use crate::session::Session;

pub fn view_keys(
    state: &AccessState,
    session: &Session,
    identity: &ServerIdentity,
) -> Result<BTreeMap<ScopeId, ScopeKeys>, Error> {
    let mut keys = published_scope_keys(state);
    let (wrapping, _) = wrapping_keys(&identity.secret)?;
    for (scope, scope_keys) in unwrap_scope_keys(state, identity.record.id, &wrapping)? {
        keys.insert(scope, scope_keys);
    }
    keys.retain(|scope, _| can_read_scope(state, session, *scope));
    Ok(keys)
}
