use atlas_api::*;
use atlas_core::PrincipalId;
use tonic::{Request, Response, Status};

use crate::error::Error;

use crate::service::AtlasService;

impl AtlasService {
    pub(crate) async fn link_user_key(
        &self,
        request: Request<LinkUserKeyRequest>,
    ) -> Result<Response<LinkUserKeyResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let principal = PrincipalId::try_from_slice(&request.principal_id)
            .map_err(|_| Error::NotFound)
            .map_err(Self::map)?;
        if session.principal != principal && session.actor != session.principal {
            return Err(Self::map(Error::NotFound));
        }
        let record = self
            .links
            .link(crate::linking::LinkRequest {
                account: &request.account,
                principal,
                verifying_key: &request.verifying_key,
                wrapping_key: &request.wrapping_key,
                kind: &request.kind,
                nonce: &request.nonce,
                signature: &request.signature,
                custodial_secret: &request.custodial_secret,
            })
            .map_err(Self::map)?;
        let response = LinkUserKeyResponse {
            principal_id: principal.as_bytes().to_vec(),
            kind: record.kind,
        };
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn create_delegation(
        &self,
        request: Request<CreateDelegationRequest>,
    ) -> Result<Response<CreateDelegationResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let user = PrincipalId::try_from_slice(&request.user)
            .map_err(|_| Error::NotFound)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let mut scopes = request
            .scopes
            .iter()
            .map(|bytes| atlas_core::ScopeId::try_from_slice(bytes).map_err(|_| Error::NotFound))
            .collect::<Result<Vec<_>, _>>()
            .map_err(Self::map)?;
        if scopes.is_empty() {
            scopes = state
                .scopes
                .keys()
                .copied()
                .filter(|scope| {
                    state.can_read_scope(*scope, user)
                        && state.can_read_scope(*scope, session.principal)
                })
                .collect();
        }
        let custodial = self
            .links
            .get(user)
            .is_some_and(|link| link.kind == "custodial");
        if !custodial {
            self.sessions
                .take_challenge(&request.repo, user, &request.consent_nonce)
                .map_err(Self::map)?;
        }
        let expiry = if request.expiry == 0 {
            crate::config::unix_time() + 3600
        } else {
            request.expiry
        };
        let delegation = self
            .delegations
            .create(crate::delegation::DelegationRequest {
                platform: session.principal,
                user,
                scopes,
                ref_patterns: request.ref_patterns,
                read: request.read,
                write: request.write,
                expiry,
                state: &state,
                consent_nonce: &request.consent_nonce,
                consent_signature: &request.consent_signature,
                custodial,
            })
            .map_err(Self::map)?;
        let response = CreateDelegationResponse {
            delegation: delegation.id,
            expiry: delegation.expiry,
        };
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn exchange_delegation(
        &self,
        request: Request<ExchangeDelegationRequest>,
    ) -> Result<Response<AuthenticateResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let delegation = self
            .delegations
            .get(&request.delegation)
            .map_err(Self::map)?;
        if delegation.platform != session.principal {
            return Err(Self::map(Error::NotFound));
        }
        let key_link = self
            .links
            .get(delegation.user)
            .map(|link| link.kind)
            .unwrap_or_default();
        let created = self
            .sessions
            .create_as(
                delegation.user,
                delegation.platform,
                Some(delegation.token()),
                key_link,
            )
            .map_err(Self::map)?;
        Ok(Response::new(AuthenticateResponse {
            session: created.id,
            expiry: created.expiry.min(delegation.expiry),
            principal_id: delegation.user.as_bytes().to_vec(),
            actor_id: delegation.platform.as_bytes().to_vec(),
        }))
    }
}
