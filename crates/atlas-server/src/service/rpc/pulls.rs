use atlas_api::*;
use tonic::{Request, Response, Status};

use crate::service::AtlasService;

impl AtlasService {
    pub(crate) async fn create_pull_request(
        &self,
        request: Request<CreatePullRequestRequest>,
    ) -> Result<Response<CreatePullRequestResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let id = crate::pull::create_pull(&repo, &state, &session, &request).map_err(Self::map)?;
        let pull = repo.get_pull(id).map_err(Self::map)?;
        self.events.emit(
            &request.repo,
            "pr.opened",
            pull.scope_id.as_bytes().to_vec(),
        );
        Ok(Response::new(CreatePullRequestResponse {
            id: id.as_bytes().to_vec(),
        }))
    }

    pub(crate) async fn list_pull_requests(
        &self,
        request: Request<ListPullRequestsRequest>,
    ) -> Result<Response<ListPullRequestsResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(
            crate::pull::list_response(&repo, &state, &session).map_err(Self::map)?,
        ))
    }

    pub(crate) async fn get_pull_request(
        &self,
        request: Request<GetPullRequestRequest>,
    ) -> Result<Response<GetPullRequestResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(
            crate::pull::get_pull(&repo, &state, &session, &request.id).map_err(Self::map)?,
        ))
    }

    pub(crate) async fn comment_pull_request(
        &self,
        request: Request<CommentPullRequestRequest>,
    ) -> Result<Response<CommentPullRequestResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let id = crate::pull::comment_pull(&repo, &state, &session, &request).map_err(Self::map)?;
        let comment = repo
            .store
            .get_comment(id)
            .map_err(|err| Self::map(err.into()))?;
        self.events.emit(
            &request.repo,
            "pr.commented",
            comment.scope_id.as_bytes().to_vec(),
        );
        Ok(Response::new(CommentPullRequestResponse {
            id: id.as_bytes().to_vec(),
        }))
    }

    pub(crate) async fn review_pull_request(
        &self,
        request: Request<ReviewPullRequestRequest>,
    ) -> Result<Response<ReviewPullRequestResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let id = crate::pull::review_pull(&repo, &state, &session, &request).map_err(Self::map)?;
        let comment = repo
            .store
            .get_comment(id)
            .map_err(|err| Self::map(err.into()))?;
        self.events.emit(
            &request.repo,
            "pr.commented",
            comment.scope_id.as_bytes().to_vec(),
        );
        Ok(Response::new(ReviewPullRequestResponse {
            id: id.as_bytes().to_vec(),
        }))
    }

    pub(crate) async fn merge_pull_request(
        &self,
        request: Request<MergePullRequestRequest>,
    ) -> Result<Response<MergePullRequestResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let pull =
            atlas_core::PullRequest::decode(&request.pull).map_err(|err| Self::map(err.into()))?;
        let response = crate::pull::merge_pull(&repo, &state, &session, &self.identity, &request)
            .map_err(Self::map)?;
        self.events.emit(
            &request.repo,
            "pr.merged",
            pull.scope_id.as_bytes().to_vec(),
        );
        if request.publish {
            self.events.emit(
                &request.repo,
                "scope.published",
                pull.scope_id.as_bytes().to_vec(),
            );
        }
        Ok(Response::new(response))
    }
}
