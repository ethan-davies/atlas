use atlas_api::*;
use atlas_core::PrincipalId;
use atlas_proto::CapabilityToken;
use tonic::{Request, Response, Status};

use crate::auth::{verify_challenge, verifying_key_for};
use crate::error::Error;
use crate::token::verify_token;

use crate::service::AtlasService;

impl AtlasService {
    pub(crate) async fn health(
        &self,
        _request: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        Ok(Response::new(HealthResponse {
            status: "ok".into(),
        }))
    }

    pub(crate) async fn metrics(
        &self,
        request: Request<MetricsRequest>,
    ) -> Result<Response<MetricsResponse>, Status> {
        let request = request.into_inner();
        if !request.session.is_empty() {
            let _ = self.sessions.get(&request.session).map_err(Self::map)?;
        }
        Ok(Response::new(MetricsResponse {
            requests: self.metrics.load(std::sync::atomic::Ordering::Relaxed),
            denied: 0,
            events: 0,
        }))
    }

    pub(crate) async fn challenge(
        &self,
        request: Request<ChallengeRequest>,
    ) -> Result<Response<ChallengeResponse>, Status> {
        let request = request.into_inner();
        let principal = PrincipalId::try_from_slice(&request.principal_id)
            .map_err(|_| Error::NotFound)
            .map_err(Self::map)?;
        let nonce = self
            .sessions
            .issue_challenge(&request.repo, principal)
            .map_err(Self::map)?;
        Ok(Response::new(ChallengeResponse { nonce }))
    }

    pub(crate) async fn authenticate(
        &self,
        request: Request<AuthenticateRequest>,
    ) -> Result<Response<AuthenticateResponse>, Status> {
        let request = request.into_inner();
        let principal = PrincipalId::try_from_slice(&request.principal_id)
            .map_err(|_| Error::Unauthorized)
            .map_err(Self::map)?;
        self.sessions
            .take_challenge(&request.repo, principal, &request.nonce)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let key = verifying_key_for(&repo, principal, &request.verifying_key).map_err(Self::map)?;
        verify_challenge(&key, &request.nonce, &request.signature).map_err(Self::map)?;
        let mapped = self
            .auth
            .map_identity(&principal.to_string())
            .map_err(Self::map)?;
        if mapped != principal {
            return Err(Self::map(Error::Unauthorized));
        }
        let session = self.sessions.create(principal, None).map_err(Self::map)?;
        self.audit
            .append(Some(principal), "auth", &request.repo)
            .map_err(Self::map)?;
        Ok(Response::new(AuthenticateResponse {
            session: session.id,
            expiry: session.expiry,
            principal_id: principal.as_bytes().to_vec(),
            actor_id: principal.as_bytes().to_vec(),
        }))
    }

    pub(crate) async fn exchange_token(
        &self,
        request: Request<ExchangeTokenRequest>,
    ) -> Result<Response<AuthenticateResponse>, Status> {
        let request = request.into_inner();
        let token = CapabilityToken::decode(&request.token)
            .map_err(|_| Error::Unauthorized)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        verify_token(&token, &state, self.sessions.is_revoked(&token.id)).map_err(Self::map)?;
        let session = self
            .sessions
            .create(token.delegator, Some(token.clone()))
            .map_err(Self::map)?;
        Ok(Response::new(AuthenticateResponse {
            session: session.id,
            expiry: session.expiry.min(token.expiry),
            principal_id: token.delegator.as_bytes().to_vec(),
            actor_id: token.delegator.as_bytes().to_vec(),
        }))
    }

    pub(crate) async fn refresh(
        &self,
        request: Request<RefreshRequest>,
    ) -> Result<Response<AuthenticateResponse>, Status> {
        let request = request.into_inner();
        let session = self.sessions.refresh(&request.session).map_err(Self::map)?;
        Ok(Response::new(AuthenticateResponse {
            principal_id: session.principal.as_bytes().to_vec(),
            actor_id: session.actor.as_bytes().to_vec(),
            session: session.id,
            expiry: session.expiry,
        }))
    }

    pub(crate) async fn revoke_session(
        &self,
        request: Request<RevokeSessionRequest>,
    ) -> Result<Response<RevokeSessionResponse>, Status> {
        self.sessions.revoke(&request.into_inner().session);
        Ok(Response::new(RevokeSessionResponse {}))
    }

    pub(crate) async fn introspect(
        &self,
        request: Request<IntrospectRequest>,
    ) -> Result<Response<IntrospectResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        Ok(Response::new(IntrospectResponse {
            active: true,
            principal_id: session.principal.as_bytes().to_vec(),
            actor_id: session.actor.as_bytes().to_vec(),
            expiry: session.expiry,
            read: session.can_read(),
            write: session.can_write(),
            scopes: session
                .token
                .as_ref()
                .map(|token| {
                    token
                        .scopes
                        .iter()
                        .map(|scope| scope.as_bytes().to_vec())
                        .collect()
                })
                .unwrap_or_default(),
            ref_patterns: session
                .token
                .as_ref()
                .map(|token| token.ref_patterns.clone())
                .unwrap_or_default(),
            key_link: session.key_link,
        }))
    }

    pub(crate) async fn server_principal(
        &self,
        _request: Request<ServerPrincipalRequest>,
    ) -> Result<Response<ServerPrincipalResponse>, Status> {
        Ok(Response::new(ServerPrincipalResponse {
            principal_id: self.identity.record.id.as_bytes().to_vec(),
            verifying_key: self.identity.record.verifying_key.clone(),
            wrapping_key: self.identity.record.wrapping_key.clone(),
        }))
    }
}
