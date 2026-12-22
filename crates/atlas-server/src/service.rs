use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use atlas_api::atlas_server::Atlas;
use atlas_api::*;
use atlas_core::PrincipalId;
use atlas_proto::CapabilityToken;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status};

use crate::audit::AuditLog;
use crate::auth::{verify_challenge, verifying_key_for};
use crate::backup::backup_dir;
use crate::config::ServerConfig;
use crate::error::Error;
use crate::events::{EventBus, visible_to};
use crate::fetch::fetch;
use crate::identity::ServerIdentity;
use crate::publish::publish_scope;
use crate::push::push;
use crate::ratelimit::RateLimiter;
use crate::refs::visible_refs;
use crate::repo::HostedRepo;
use crate::session::SessionStore;
use crate::token::verify_token;
use crate::webhook::{WebhookStore, subscriber_can_receive};

pub struct AtlasService {
    pub config: ServerConfig,
    pub identity: Arc<ServerIdentity>,
    pub sessions: SessionStore,
    pub audit: AuditLog,
    pub limiter: RateLimiter,
    pub webhooks: WebhookStore,
    pub events: EventBus,
}

impl AtlasService {
    pub fn new(config: ServerConfig, identity: ServerIdentity) -> Result<Self, Error> {
        std::fs::create_dir_all(config.data_dir.join("repos"))?;
        std::fs::create_dir_all(config.data_dir.join("meta"))?;
        Ok(Self {
            sessions: SessionStore::open(&config.data_dir.join("meta"), config.session_ttl)?,
            audit: AuditLog::open(&config.data_dir.join("meta"))?,
            limiter: RateLimiter::open(
                &config.data_dir.join("meta"),
                config.rate_limit,
                config.rate_window,
            )?,
            webhooks: WebhookStore::open(&config.data_dir.join("meta"))?,
            events: EventBus::new(),
            identity: Arc::new(identity),
            config,
        })
    }

    fn repo_path(&self, name: &str) -> PathBuf {
        self.config.data_dir.join("repos").join(name)
    }

    fn open_repo(&self, name: &str) -> Result<HostedRepo, Error> {
        if name.is_empty() || name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(Error::NotFound);
        }
        HostedRepo::open(&self.repo_path(name), name)
    }

    fn session(&self, repo: &str, session: &[u8]) -> Result<crate::session::Session, Error> {
        let session = self.sessions.get(session)?;
        self.limiter.check(session.principal)?;
        let _ = repo;
        Ok(session)
    }

    fn map(err: Error) -> Status {
        err.status()
    }

    fn principal_is_admin(&self, principal: PrincipalId) -> Result<bool, Status> {
        let repos = self.config.data_dir.join("repos");
        if !repos.exists() {
            return Ok(false);
        }
        for entry in std::fs::read_dir(repos).map_err(|err| Self::map(err.into()))? {
            let entry = entry.map_err(|err| Self::map(err.into()))?;
            if !entry
                .file_type()
                .map_err(|err| Self::map(err.into()))?
                .is_dir()
            {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let repo = HostedRepo::open(&entry.path(), &name).map_err(Self::map)?;
            if HostedRepo::exists(&repo.root)
                && repo
                    .access_state()
                    .map(|state| state.is_admin(principal))
                    .unwrap_or(false)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[tonic::async_trait]
impl Atlas for AtlasService {
    async fn health(
        &self,
        _request: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        Ok(Response::new(HealthResponse {
            status: "ok".into(),
        }))
    }

    async fn challenge(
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

    async fn authenticate(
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
        let session = self.sessions.create(principal, None).map_err(Self::map)?;
        self.audit
            .append(Some(principal), "auth", &request.repo)
            .map_err(Self::map)?;
        Ok(Response::new(AuthenticateResponse {
            session: session.id,
            expiry: session.expiry,
            principal_id: principal.as_bytes().to_vec(),
        }))
    }

    async fn exchange_token(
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
        }))
    }

    async fn refresh(
        &self,
        request: Request<RefreshRequest>,
    ) -> Result<Response<AuthenticateResponse>, Status> {
        let request = request.into_inner();
        let session = self.sessions.refresh(&request.session).map_err(Self::map)?;
        Ok(Response::new(AuthenticateResponse {
            principal_id: session.principal.as_bytes().to_vec(),
            session: session.id,
            expiry: session.expiry,
        }))
    }

    async fn revoke_session(
        &self,
        request: Request<RevokeSessionRequest>,
    ) -> Result<Response<RevokeSessionResponse>, Status> {
        self.sessions.revoke(&request.into_inner().session);
        Ok(Response::new(RevokeSessionResponse {}))
    }

    async fn list_refs(
        &self,
        request: Request<ListRefsRequest>,
    ) -> Result<Response<ListRefsResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        if !HostedRepo::exists(&repo.root) {
            return Err(Self::map(Error::NotFound));
        }
        let state = repo.access_state().map_err(Self::map)?;
        let refs = visible_refs(&repo, &state, &session).map_err(Self::map)?;
        Ok(Response::new(ListRefsResponse { refs }))
    }

    async fn fetch(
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

    async fn push(&self, request: Request<PushRequest>) -> Result<Response<PushResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        push(&repo, &session, &request).map_err(Self::map)?;
        self.audit
            .append(Some(session.principal), "push", &request.repo)
            .map_err(Self::map)?;
        self.events.emit(&request.repo, "commit.pushed", Vec::new());
        self.events.emit(&request.repo, "ref.updated", Vec::new());
        deliver_webhooks(self, &request.repo, "commit.pushed").await;
        Ok(Response::new(PushResponse { ok: true }))
    }

    async fn sync_access_log(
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

    async fn publish(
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
        let scope = atlas_core::ScopeId::try_from_slice(&request.scope_id)
            .map_err(|_| Error::NotFound)
            .map_err(Self::map)?;
        let access_log = publish_scope(&repo, &self.identity, scope).map_err(Self::map)?;
        self.events
            .emit(&request.repo, "scope.published", scope.as_bytes().to_vec());
        Ok(Response::new(PublishResponse { access_log }))
    }

    async fn schedule_publish(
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
        self.events
            .emit(&request.repo, "publish.scheduled", request.scope_id.clone());
        Ok(Response::new(SchedulePublishResponse {
            access_log: repo.access_bytes().map_err(Self::map)?,
        }))
    }

    type SubscribeStream = Pin<Box<dyn Stream<Item = Result<Event, Status>> + Send + 'static>>;

    async fn subscribe(
        &self,
        request: Request<SubscribeRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        let stream = BroadcastStream::new(self.events.subscribe()).filter_map(move |item| {
            let session = session.clone();
            let state = state.clone();
            let repo = request.repo.clone();
            match item {
                Ok(event) if event.repo == repo && visible_to(&event, &state, &session) => {
                    Some(Ok(event))
                }
                _ => None,
            }
        });
        Ok(Response::new(Box::pin(stream)))
    }

    async fn register_webhook(
        &self,
        request: Request<RegisterWebhookRequest>,
    ) -> Result<Response<RegisterWebhookResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let hook = self
            .webhooks
            .register(&request.repo, &request.url, &request.secret, &session)
            .map_err(Self::map)?;
        Ok(Response::new(RegisterWebhookResponse { id: hook.id }))
    }

    async fn list_webhooks(
        &self,
        request: Request<ListWebhooksRequest>,
    ) -> Result<Response<ListWebhooksResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let webhooks = self
            .webhooks
            .list(&request.repo, &session)
            .map_err(Self::map)?
            .into_iter()
            .map(|hook| WebhookRecord {
                id: hook.id,
                url: hook.url,
            })
            .collect();
        Ok(Response::new(ListWebhooksResponse { webhooks }))
    }

    async fn audit_log(
        &self,
        request: Request<AuditLogRequest>,
    ) -> Result<Response<AuditLogResponse>, Status> {
        let request = request.into_inner();
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let repo = self.open_repo(&request.repo).map_err(Self::map)?;
        let state = repo.access_state().map_err(Self::map)?;
        if !state.is_admin(session.principal) {
            return Err(Self::map(Error::Unauthorized));
        }
        let cursor = request.cursor.parse().unwrap_or(0);
        let limit = if request.limit == 0 {
            50
        } else {
            request.limit as usize
        };
        let (entries, next) = self.audit.read(cursor, limit).map_err(Self::map)?;
        Ok(Response::new(AuditLogResponse {
            entries: entries
                .into_iter()
                .map(|entry| AuditEntry {
                    time: entry.time,
                    principal_id: entry
                        .principal
                        .and_then(|id| hex::decode(id).ok())
                        .unwrap_or_default(),
                    action: entry.action,
                    detail: entry.detail,
                })
                .collect(),
            next_cursor: next.map(|value| value.to_string()).unwrap_or_default(),
        }))
    }

    async fn backup(
        &self,
        request: Request<BackupRequest>,
    ) -> Result<Response<BackupResponse>, Status> {
        let request = request.into_inner();
        let session = self.sessions.get(&request.session).map_err(Self::map)?;
        if !self.principal_is_admin(session.principal)? {
            return Err(Self::map(Error::Unauthorized));
        }
        let destination = if request.destination.is_empty() {
            self.config.data_dir.join("backup")
        } else {
            PathBuf::from(request.destination)
        };
        backup_dir(&self.config.data_dir, &destination).map_err(Self::map)?;
        self.audit
            .append(
                Some(session.principal),
                "backup",
                &destination.display().to_string(),
            )
            .map_err(Self::map)?;
        Ok(Response::new(BackupResponse {
            path: destination.display().to_string(),
        }))
    }

    async fn server_principal(
        &self,
        _request: Request<ServerPrincipalRequest>,
    ) -> Result<Response<ServerPrincipalResponse>, Status> {
        Ok(Response::new(ServerPrincipalResponse {
            principal_id: self.identity.record.id.as_bytes().to_vec(),
            verifying_key: self.identity.record.verifying_key.clone(),
            wrapping_key: self.identity.record.wrapping_key.clone(),
        }))
    }

    async fn create_pull_request(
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
        deliver_webhooks(self, &request.repo, "pr.opened").await;
        Ok(Response::new(CreatePullRequestResponse {
            id: id.as_bytes().to_vec(),
        }))
    }

    async fn list_pull_requests(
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

    async fn get_pull_request(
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

    async fn comment_pull_request(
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
        deliver_webhooks(self, &request.repo, "pr.commented").await;
        Ok(Response::new(CommentPullRequestResponse {
            id: id.as_bytes().to_vec(),
        }))
    }

    async fn review_pull_request(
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

    async fn merge_pull_request(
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
        deliver_webhooks(self, &request.repo, "pr.merged").await;
        Ok(Response::new(response))
    }
}

async fn deliver_webhooks(service: &AtlasService, repo: &str, kind: &str) {
    let Ok(hosted) = service.open_repo(repo) else {
        return;
    };
    let Ok(state) = hosted.access_state() else {
        return;
    };
    if let Ok(hooks) = service.webhooks.all_for_repo(repo) {
        let body = serde_json::json!({ "kind": kind, "repo": repo }).to_string();
        for hook in hooks {
            let Ok(principal) = atlas_core::PrincipalId::try_from_slice(
                &hex::decode(&hook.principal).unwrap_or_default(),
            ) else {
                continue;
            };
            if !subscriber_can_receive(&hosted, &state, principal) {
                continue;
            }
            let _ = crate::webhook::deliver(&hook, body.as_bytes()).await;
        }
    }
}
