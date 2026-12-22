use atlas_api::*;
use tonic::{Request, Response, Status};

use crate::service::AtlasService;

impl AtlasService {
    pub(crate) async fn put_extension(
        &self,
        request: Request<PutExtensionRequest>,
    ) -> Result<Response<PutExtensionResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let id = crate::extensions::put(
            &repo,
            &state,
            &session,
            crate::extensions::PutRequest {
                namespace: &request.namespace,
                kind: &request.kind,
                id: &request.id,
                scope_id: &request.scope_id,
                payload: &request.payload,
                signature: &request.signature,
            },
        )
        .map_err(Self::map)?;
        let response = PutExtensionResponse { id };
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn get_extension(
        &self,
        request: Request<GetExtensionRequest>,
    ) -> Result<Response<GetExtensionResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .effective_session(&request.repo, &request.session, &request.on_behalf_of)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(GetExtensionResponse {
            object: Some(
                crate::extensions::get(
                    &repo,
                    &state,
                    &session,
                    &request.namespace,
                    &request.kind,
                    &request.id,
                )
                .map_err(Self::map)?,
            ),
        }))
    }

    pub(crate) async fn list_extensions(
        &self,
        request: Request<ListExtensionsRequest>,
    ) -> Result<Response<ListExtensionsResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .effective_session(&request.repo, &request.session, &request.on_behalf_of)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(ListExtensionsResponse {
            objects: crate::extensions::list(
                &repo,
                &state,
                &session,
                &request.namespace,
                &request.kind,
            )
            .map_err(Self::map)?,
        }))
    }
}
