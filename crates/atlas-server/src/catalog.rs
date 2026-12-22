use atlas_accesslog::AccessState;
use atlas_api::*;

use crate::access::can_read_scope;
use crate::error::Error;
use crate::session::Session;

pub fn scopes(state: &AccessState, session: &Session) -> Result<ListScopesResponse, Error> {
    let mut scopes = Vec::new();
    for scope in state.scopes.values() {
        if scope.deleted {
            continue;
        }
        if !can_read_scope(state, session, scope.id) && scope.label != "meta" {
            continue;
        }
        scopes.push(ScopeRecord {
            id: scope.id.as_bytes().to_vec(),
            label: scope.label.clone(),
            published: scope.is_published(),
        });
    }
    scopes.sort_by(|left, right| left.label.cmp(&right.label));
    Ok(ListScopesResponse { scopes })
}

pub fn principals(state: &AccessState) -> ListPrincipalsResponse {
    ListPrincipalsResponse {
        principals: state
            .principals
            .values()
            .map(|record| PrincipalRecord {
                id: record.id.as_bytes().to_vec(),
                verifying_key: record.verifying_key.clone(),
                wrapping_key: record.wrapping_key.clone(),
            })
            .collect(),
    }
}

pub fn groups(state: &AccessState) -> ListGroupsResponse {
    ListGroupsResponse {
        groups: state
            .groups
            .iter()
            .map(|(name, members)| GroupRecord {
                name: name.clone(),
                members: members.iter().map(|id| id.as_bytes().to_vec()).collect(),
            })
            .collect(),
    }
}
