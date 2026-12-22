use atlas_api::*;
use tonic::{Request, Response, Status};

use crate::service::AtlasService;

impl AtlasService {
    pub(crate) async fn view_tree(
        &self,
        request: Request<ViewTreeRequest>,
    ) -> Result<Response<ViewTreeResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .effective_session(&request.repo, &request.session, &request.on_behalf_of)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(
            crate::views::tree(
                &repo,
                &state,
                &session,
                &self.identity,
                &self.etag_key,
                &request,
            )
            .map_err(Self::map)?,
        ))
    }

    pub(crate) async fn view_file(
        &self,
        request: Request<ViewFileRequest>,
    ) -> Result<Response<ViewFileResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .effective_session(&request.repo, &request.session, &request.on_behalf_of)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(
            crate::views::file(
                &repo,
                &state,
                &session,
                &self.identity,
                &self.etag_key,
                &request,
            )
            .map_err(Self::map)?,
        ))
    }

    pub(crate) async fn view_log(
        &self,
        request: Request<ViewLogRequest>,
    ) -> Result<Response<ViewLogResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .effective_session(&request.repo, &request.session, &request.on_behalf_of)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(
            crate::views::log(
                &repo,
                &state,
                &session,
                &self.identity,
                &self.etag_key,
                &request,
            )
            .map_err(Self::map)?,
        ))
    }

    pub(crate) async fn view_diff(
        &self,
        request: Request<ViewDiffRequest>,
    ) -> Result<Response<ViewDiffResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .effective_session(&request.repo, &request.session, &request.on_behalf_of)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(
            crate::views::diff(
                &repo,
                &state,
                &session,
                &self.identity,
                &self.etag_key,
                &request,
            )
            .map_err(Self::map)?,
        ))
    }

    pub(crate) async fn view_blame(
        &self,
        request: Request<ViewBlameRequest>,
    ) -> Result<Response<ViewBlameResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .effective_session(&request.repo, &request.session, &request.on_behalf_of)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(
            crate::views::blame(
                &repo,
                &state,
                &session,
                &self.identity,
                &self.etag_key,
                &request,
            )
            .map_err(Self::map)?,
        ))
    }

    pub(crate) async fn view_compare(
        &self,
        request: Request<ViewCompareRequest>,
    ) -> Result<Response<ViewCompareResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .effective_session(&request.repo, &request.session, &request.on_behalf_of)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(
            crate::views::compare(
                &repo,
                &state,
                &session,
                &self.identity,
                &self.etag_key,
                &request,
            )
            .map_err(Self::map)?,
        ))
    }

    pub(crate) async fn list_scopes(
        &self,
        request: Request<ListScopesRequest>,
    ) -> Result<Response<ListScopesResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .effective_session(&request.repo, &request.session, &request.on_behalf_of)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(
            crate::catalog::scopes(&state, &session).map_err(Self::map)?,
        ))
    }

    pub(crate) async fn list_principals(
        &self,
        request: Request<ListPrincipalsRequest>,
    ) -> Result<Response<ListPrincipalsResponse>, Status> {
        let request = request.into_inner();
        let _ = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(crate::catalog::principals(&state)))
    }

    pub(crate) async fn list_groups(
        &self,
        request: Request<ListGroupsRequest>,
    ) -> Result<Response<ListGroupsResponse>, Status> {
        let request = request.into_inner();
        let _ = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(crate::catalog::groups(&state)))
    }
}
