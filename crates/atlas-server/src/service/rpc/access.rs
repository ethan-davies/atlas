use atlas_api::*;
use tonic::{Request, Response, Status};

use crate::error::Error;
use crate::publish::{publish_scope, schedule_publish as record_schedule};

use crate::service::AtlasService;

impl AtlasService {
    pub(crate) async fn publish(
        &self,
        request: Request<PublishRequest>,
    ) -> Result<Response<PublishResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        if !state.is_admin(session.principal) {
            return Err(Self::map(Error::Unauthorized));
        }
        match self.hooks.pre_publish(&request.repo, session.principal) {
            crate::ext::HookDecision::Deny(_) => return Err(Self::map(Error::NotFound)),
            crate::ext::HookDecision::Allow => {}
        }
        let scope = atlas_core::ScopeId::try_from_slice(&request.scope_id)
            .map_err(|_| Error::NotFound)
            .map_err(Self::map)?;
        let access_log = publish_scope(&repo, &self.identity, scope).map_err(Self::map)?;
        self.events
            .emit(&request.repo, "scope.published", scope.as_bytes().to_vec());
        Ok(Response::new(PublishResponse { access_log }))
    }

    pub(crate) async fn schedule_publish(
        &self,
        request: Request<SchedulePublishRequest>,
    ) -> Result<Response<SchedulePublishResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        if !state.is_admin(session.principal) {
            return Err(Self::map(Error::Unauthorized));
        }
        match self.hooks.pre_publish(&request.repo, session.principal) {
            crate::ext::HookDecision::Deny(_) => return Err(Self::map(Error::NotFound)),
            crate::ext::HookDecision::Allow => {}
        }
        let scope = atlas_core::ScopeId::try_from_slice(&request.scope_id)
            .map_err(|_| Error::NotFound)
            .map_err(Self::map)?;
        let publisher = atlas_core::PrincipalId::try_from_slice(&request.publisher)
            .map_err(|_| Error::NotFound)
            .map_err(Self::map)?;
        let access_log = record_schedule(&repo, session.principal, scope, request.time, publisher)
            .map_err(Self::map)?;
        Ok(Response::new(SchedulePublishResponse { access_log }))
    }

    pub(crate) async fn list_secrets(
        &self,
        request: Request<ListSecretsRequest>,
    ) -> Result<Response<ListSecretsResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .effective_session(&request.repo, &request.session, &request.on_behalf_of)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(ListSecretsResponse {
            names: crate::secrets::list(&repo, &state, &session, &self.identity)
                .map_err(Self::map)?,
        }))
    }

    pub(crate) async fn rotate_secret(
        &self,
        request: Request<RotateSecretRequest>,
    ) -> Result<Response<RotateSecretResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        crate::secrets::rotate(
            &repo,
            &state,
            &session,
            &self.identity,
            &request.name,
            &request.value,
        )
        .map_err(Self::map)?;
        self.events
            .emit(&request.repo, "secret.rotated", request.name.into_bytes());
        let response = RotateSecretResponse {};
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn render_secret(
        &self,
        request: Request<RenderSecretRequest>,
    ) -> Result<Response<RenderSecretResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(RenderSecretResponse {
            value: crate::secrets::render(&repo, &state, &session, &self.identity, &request.name)
                .map_err(Self::map)?,
        }))
    }
}
