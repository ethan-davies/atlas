use atlas_api::*;
use tonic::{Request, Response, Status};

use crate::error::Error;
use crate::fetch::fetch;
use crate::push::push;
use crate::refs::visible_refs;
use crate::repo::HostedRepo;

use crate::service::AtlasService;

impl AtlasService {
    pub(crate) async fn create_repository(
        &self,
        request: Request<CreateRepositoryRequest>,
    ) -> Result<Response<CreateRepositoryResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self.sessions.get(&request.session).map_err(Self::map)?;
        let response =
            crate::repos::create(self.objects.as_ref(), &session, &request).map_err(Self::map)?;
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn list_repositories(
        &self,
        request: Request<ListRepositoriesRequest>,
    ) -> Result<Response<ListRepositoriesResponse>, Status> {
        let request = request.into_inner();
        let session = self.sessions.get(&request.session).map_err(Self::map)?;
        Ok(Response::new(
            crate::repos::list(self.objects.as_ref(), &session, &self.etag_key, &request)
                .map_err(Self::map)?,
        ))
    }

    pub(crate) async fn get_repository(
        &self,
        request: Request<GetRepositoryRequest>,
    ) -> Result<Response<GetRepositoryResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        Ok(Response::new(
            crate::repos::get(&repo, &session, &self.etag_key).map_err(Self::map)?,
        ))
    }

    pub(crate) async fn update_repository(
        &self,
        request: Request<UpdateRepositoryRequest>,
    ) -> Result<Response<UpdateRepositoryResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        if !state.is_admin(session.principal) {
            return Err(Self::map(Error::NotFound));
        }
        if !request.policy.is_empty() {
            repo.write_policy(&request.policy).map_err(Self::map)?;
        }
        let response = UpdateRepositoryResponse {
            etag: crate::etag::etag(
                &self.etag_key,
                session.principal,
                &request.repo,
                &request.policy,
            ),
        };
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn delete_repository(
        &self,
        request: Request<DeleteRepositoryRequest>,
    ) -> Result<Response<DeleteRepositoryResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        if !state.is_admin(session.principal) {
            return Err(Self::map(Error::NotFound));
        }
        self.objects.delete_repo(&request.repo).map_err(Self::map)?;
        let response = DeleteRepositoryResponse {};
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn list_refs(
        &self,
        request: Request<ListRefsRequest>,
    ) -> Result<Response<ListRefsResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .effective_session(&request.repo, &request.session, &request.on_behalf_of)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        if !HostedRepo::exists(&repo.root) {
            return Err(Self::map(Error::NotFound));
        }
        let state = repo.access_state().map_err(Self::map)?;
        let refs = visible_refs(&repo, &state, &session).map_err(Self::map)?;
        Ok(Response::new(ListRefsResponse {
            etag: crate::etag::etag(
                &self.etag_key,
                session.principal,
                "refs",
                format!("{}", refs.len()).as_bytes(),
            ),
            refs,
        }))
    }

    pub(crate) async fn fetch(
        &self,
        request: Request<FetchRequest>,
    ) -> Result<Response<FetchResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        if !HostedRepo::exists(&repo.root) {
            return Err(Self::map(Error::NotFound));
        }
        let state = repo.access_state().map_err(Self::map)?;
        let response = fetch(
            &repo,
            &state,
            &session,
            &self.identity,
            &request.wants,
            &request.haves,
            &request.blobs,
        )
        .map_err(Self::map)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn push(
        &self,
        request: Request<PushRequest>,
    ) -> Result<Response<PushResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        push(&repo, &session, &request).map_err(Self::map)?;
        self.audit
            .append(Some(session.principal), "push", &request.repo)
            .map_err(Self::map)?;
        self.events.emit(&request.repo, "commit.pushed", Vec::new());
        for item in &request.refs {
            self.events
                .emit(&request.repo, "ref.updated", item.name.as_bytes().to_vec());
        }
        let response = PushResponse { ok: true };
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn sync_access_log(
        &self,
        request: Request<SyncAccessLogRequest>,
    ) -> Result<Response<SyncAccessLogResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let _ = session;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        if !HostedRepo::exists(&repo.root) {
            return Err(Self::map(Error::NotFound));
        }
        let state = repo.access_state().map_err(Self::map)?;
        Ok(Response::new(SyncAccessLogResponse {
            access_log: repo.access_bytes().map_err(Self::map)?,
            policy: repo.policy_bytes(&state).unwrap_or_default(),
        }))
    }
}
