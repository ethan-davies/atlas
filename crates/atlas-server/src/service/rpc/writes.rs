use atlas_api::*;
use tonic::{Request, Response, Status};

use crate::error::Error;

use crate::service::AtlasService;

impl AtlasService {
    pub(crate) async fn prepare_commit(
        &self,
        request: Request<PrepareCommitRequest>,
    ) -> Result<Response<PrepareCommitResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .effective_session(&request.repo, &request.session, &request.on_behalf_of)
            .map_err(Self::map)?;
        match self.hooks.pre_receive(&request.repo, session.principal) {
            crate::ext::HookDecision::Deny(_) => return Err(Self::map(Error::NotFound)),
            crate::ext::HookDecision::Allow => {}
        }
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let response = crate::writes::prepare(&repo, &state, &session, &self.identity, &request)
            .map_err(Self::map)?;
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn submit_commit(
        &self,
        request: Request<SubmitCommitRequest>,
    ) -> Result<Response<SubmitCommitResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let id = crate::writes::submit(&repo, &state, &session, &request).map_err(Self::map)?;
        self.hooks.post_receive(&request.repo, session.principal);
        self.events
            .emit(&request.repo, "commit.pushed", id.as_bytes().to_vec());
        let reference = if request.reference.is_empty() {
            "main"
        } else {
            request.reference.as_str()
        };
        self.events
            .emit(&request.repo, "ref.updated", reference.as_bytes().to_vec());
        let response = SubmitCommitResponse {
            commit_id: id.as_bytes().to_vec(),
            etag: crate::etag::etag(&self.etag_key, session.principal, "commit", id.as_bytes()),
        };
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn update_ref(
        &self,
        request: Request<UpdateRefRequest>,
    ) -> Result<Response<UpdateRefResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let target = atlas_core::CommitId::try_from_slice(&request.target)
            .map_err(|_| Error::NotFound)
            .map_err(Self::map)?;
        crate::writes::update_ref_signed(
            &repo,
            &state,
            &session,
            &request.name,
            target,
            &request.ref_signature,
            false,
        )
        .map_err(Self::map)?;
        self.events.emit(
            &request.repo,
            "ref.updated",
            request.name.as_bytes().to_vec(),
        );
        let response = UpdateRefResponse {
            etag: crate::etag::etag(
                &self.etag_key,
                session.principal,
                &request.name,
                &request.target,
            ),
        };
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn create_tag(
        &self,
        request: Request<CreateTagRequest>,
    ) -> Result<Response<CreateTagResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let target = atlas_core::CommitId::try_from_slice(&request.target)
            .map_err(|_| Error::NotFound)
            .map_err(Self::map)?;
        crate::writes::update_ref_signed(
            &repo,
            &state,
            &session,
            &request.name,
            target,
            &request.ref_signature,
            true,
        )
        .map_err(Self::map)?;
        let response = CreateTagResponse {
            etag: crate::etag::etag(
                &self.etag_key,
                session.principal,
                &request.name,
                &request.target,
            ),
        };
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn merge(
        &self,
        request: Request<MergeRequest>,
    ) -> Result<Response<MergeResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let source = crate::refs::require_visible_ref(&repo, &state, &session, &request.source)
            .map_err(Self::map)?;
        crate::writes::update_ref_signed(
            &repo,
            &state,
            &session,
            &request.target,
            source.target,
            &request.signature,
            false,
        )
        .map_err(Self::map)?;
        let response = MergeResponse {
            commit_id: source.target.as_bytes().to_vec(),
        };
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn revert(
        &self,
        request: Request<RevertRequest>,
    ) -> Result<Response<PrepareCommitResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let response = crate::writes::revert(&repo, &state, &session, &self.identity, &request)
            .map_err(Self::map)?;
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn cherry_pick(
        &self,
        request: Request<CherryPickRequest>,
    ) -> Result<Response<PrepareCommitResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let response =
            crate::writes::cherry_pick(&repo, &state, &session, &self.identity, &request)
                .map_err(Self::map)?;
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }
}
