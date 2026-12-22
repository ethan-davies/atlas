use atlas_accesslog::AccessState;
use atlas_core::{PrincipalId, ScopeId};

use crate::session::Session;

pub fn can_read_scope(state: &AccessState, session: &Session, scope: ScopeId) -> bool {
    session.allows_scope(scope) && state.can_read_scope(scope, session.principal)
}

pub fn is_member(state: &AccessState, principal: PrincipalId) -> bool {
    state.principals.contains_key(&principal)
}
