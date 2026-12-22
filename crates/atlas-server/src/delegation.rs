use std::collections::HashMap;
use std::sync::Mutex;

use atlas_accesslog::AccessState;
use atlas_core::{PrincipalId, ScopeId};
use atlas_crypto::{Signature, verify};
use atlas_proto::CapabilityToken;

use crate::config::{random_bytes, unix_time};
use crate::error::Error;

#[derive(Clone, Debug)]
pub struct Delegation {
    pub id: Vec<u8>,
    pub platform: PrincipalId,
    pub user: PrincipalId,
    pub scopes: Vec<ScopeId>,
    pub ref_patterns: Vec<String>,
    pub read: bool,
    pub write: bool,
    pub expiry: i64,
}

pub struct DelegationRequest<'a> {
    pub platform: PrincipalId,
    pub user: PrincipalId,
    pub scopes: Vec<ScopeId>,
    pub ref_patterns: Vec<String>,
    pub read: bool,
    pub write: bool,
    pub expiry: i64,
    pub state: &'a AccessState,
    pub consent_nonce: &'a [u8],
    pub consent_signature: &'a [u8],
    pub custodial: bool,
}

pub struct DelegationStore {
    items: Mutex<HashMap<Vec<u8>, Delegation>>,
}

impl DelegationStore {
    pub fn new() -> Self {
        Self {
            items: Mutex::new(HashMap::new()),
        }
    }

    pub fn create(&self, request: DelegationRequest<'_>) -> Result<Delegation, Error> {
        let DelegationRequest {
            platform,
            user,
            scopes,
            ref_patterns,
            read,
            write,
            expiry,
            state,
            consent_nonce,
            consent_signature,
            custodial,
        } = request;
        if !state.principals.contains_key(&platform) || !state.principals.contains_key(&user) {
            return Err(Error::NotFound);
        }
        if expiry <= unix_time() {
            return Err(Error::Unauthorized);
        }
        if !custodial {
            let key = state.verifying_key(user).map_err(|_| Error::Unauthorized)?;
            let signature =
                Signature::try_from_slice(consent_signature).map_err(|_| Error::Unauthorized)?;
            verify(&key, consent_nonce, &signature).map_err(|_| Error::Unauthorized)?;
        }
        for scope in &scopes {
            if !state.can_read_scope(*scope, user) || !state.can_read_scope(*scope, platform) {
                return Err(Error::NotFound);
            }
        }
        if scopes.is_empty() {
            return Err(Error::NotFound);
        }
        let delegation = Delegation {
            id: random_bytes::<32>()?.to_vec(),
            platform,
            user,
            scopes,
            ref_patterns,
            read,
            write,
            expiry,
        };
        self.items
            .lock()
            .expect("delegations")
            .insert(delegation.id.clone(), delegation.clone());
        Ok(delegation)
    }

    pub fn get(&self, id: &[u8]) -> Result<Delegation, Error> {
        let item = self
            .items
            .lock()
            .expect("delegations")
            .get(id)
            .cloned()
            .ok_or(Error::Unauthorized)?;
        if unix_time() >= item.expiry {
            return Err(Error::Unauthorized);
        }
        Ok(item)
    }
}

impl Default for DelegationStore {
    fn default() -> Self {
        Self::new()
    }
}

impl Delegation {
    pub fn token(&self) -> CapabilityToken {
        let mut token = CapabilityToken::unsigned(self.id.clone(), self.user, self.expiry);
        token.scopes = self.scopes.clone();
        token.ref_patterns = self.ref_patterns.clone();
        token.read = self.read;
        token.write = self.write;
        token.session = hex::encode(&self.id);
        token
    }
}
