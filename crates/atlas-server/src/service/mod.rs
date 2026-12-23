use std::pin::Pin;
use std::sync::Arc;

use atlas_api::atlas_server::Atlas;
use atlas_api::*;
use atlas_core::PrincipalId;
use tokio_stream::Stream;
use tonic::{Request, Response, Status};

use crate::audit::AuditLog;
use crate::config::ServerConfig;
use crate::defaults::{AllowAll, ChallengeAuth, FsObjectStore, RateQuota};
use crate::delegation::DelegationStore;
use crate::error::Error;
use crate::events::EventBus;
use crate::ext::{AuthProvider, ObjectStore, PolicyHook, QuotaProvider};
use crate::idempotency::IdempotencyStore;
use crate::identity::ServerIdentity;
use crate::linking::LinkStore;
use crate::ratelimit::RateLimiter;
use crate::repo::HostedRepo;
use crate::session::SessionStore;
use crate::status::StatusStore;
use crate::webhook::WebhookStore;

pub struct AtlasService {
    pub config: ServerConfig,
    pub identity: Arc<ServerIdentity>,
    pub sessions: SessionStore,
    pub audit: AuditLog,
    pub limiter: RateLimiter,
    pub webhooks: WebhookStore,
    pub events: EventBus,
    pub objects: Arc<dyn ObjectStore>,
    pub auth: Arc<dyn AuthProvider>,
    pub hooks: Arc<dyn PolicyHook>,
    pub quota: Arc<dyn QuotaProvider>,
    pub scheduler: Arc<dyn crate::ext::Scheduler>,
    pub links: LinkStore,
    pub delegations: DelegationStore,
    pub statuses: StatusStore,
    pub idempotency: IdempotencyStore,
    pub etag_key: [u8; 32],
    pub metrics: std::sync::atomic::AtomicU64,
}

impl AtlasService {
    pub fn new(config: ServerConfig, identity: ServerIdentity) -> Result<Self, Error> {
        std::fs::create_dir_all(&config.data_dir)?;
        atlas_store::ensure_disk_format(&config.data_dir)
            .map_err(|err| Error::Message(err.to_string()))?;
        std::fs::create_dir_all(config.data_dir.join("repos"))?;
        std::fs::create_dir_all(config.data_dir.join("meta"))?;
        let limiter = RateLimiter::open(
            &config.data_dir.join("meta"),
            config.rate_limit,
            config.rate_window,
        )?;
        let etag_path = config.data_dir.join("meta").join("etag.key");
        let etag_key = if etag_path.exists() {
            let bytes = std::fs::read(&etag_path)?;
            bytes
                .try_into()
                .map_err(|_| Error::Message("etag key must be 32 bytes".into()))?
        } else {
            let key = crate::config::random_bytes::<32>()?;
            std::fs::write(&etag_path, key)?;
            atlas_store::restrict_file(&etag_path)?;
            key
        };
        let identity = Arc::new(identity);
        let events = EventBus::new();
        Ok(Self {
            sessions: SessionStore::open(&config.data_dir.join("meta"), config.session_ttl)?,
            audit: AuditLog::open(&config.data_dir.join("meta"))?,
            limiter,
            webhooks: WebhookStore::open(&config.data_dir.join("meta"))?,
            events: events.clone(),
            objects: Arc::new(FsObjectStore::new(config.data_dir.join("repos"))),
            auth: Arc::new(ChallengeAuth),
            hooks: Arc::new(AllowAll),
            quota: Arc::new(RateQuota::new(RateLimiter::open(
                &config.data_dir.join("meta"),
                config.rate_limit,
                config.rate_window,
            )?)),
            links: LinkStore::open(&config.data_dir.join("meta"))?,
            delegations: DelegationStore::new(),
            statuses: StatusStore::open(&config.data_dir.join("meta"))?,
            idempotency: IdempotencyStore::new(),
            etag_key,
            metrics: std::sync::atomic::AtomicU64::new(0),
            scheduler: Arc::new(crate::defaults::IntervalScheduler::new(
                config.data_dir.clone(),
                identity.clone(),
                events,
            )),
            identity,
            config,
        })
    }

    fn open_repo(&self, name: &str) -> Result<HostedRepo, Error> {
        self.objects.open_repo(name)
    }

    fn session(&self, repo: &str, session: &[u8]) -> Result<crate::session::Session, Error> {
        let session = self.sessions.get(session)?;
        self.quota.check(session.principal)?;
        self.metrics
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let _ = repo;
        Ok(session)
    }

    fn effective_session(
        &self,
        repo: &str,
        session: &[u8],
        on_behalf_of: &[u8],
    ) -> Result<crate::session::Session, Error> {
        let session = self.session(repo, session)?;
        if !on_behalf_of.is_empty() {
            let user = PrincipalId::try_from_slice(on_behalf_of).map_err(|_| Error::NotFound)?;
            if session.principal != user {
                return Err(Error::NotFound);
            }
        }
        Ok(session)
    }

    fn map(err: Error) -> Status {
        err.status()
    }

    pub(crate) fn replay_write<T: serde::de::DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<Option<T>, Status> {
        self.idempotency.replay(key).map_err(Self::map)
    }

    pub(crate) fn remember_write<T: serde::Serialize>(
        &self,
        key: &str,
        value: &T,
    ) -> Result<(), Status> {
        self.idempotency.remember(key, value).map_err(Self::map)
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

mod rpc;

#[tonic::async_trait]
impl Atlas for AtlasService {
    type SubscribeStream = Pin<Box<dyn Stream<Item = Result<Event, Status>> + Send + 'static>>;

    async fn health(
        &self,
        _request: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        self.health(_request).await
    }

    async fn metrics(
        &self,
        request: Request<MetricsRequest>,
    ) -> Result<Response<MetricsResponse>, Status> {
        self.metrics(request).await
    }

    async fn challenge(
        &self,
        request: Request<ChallengeRequest>,
    ) -> Result<Response<ChallengeResponse>, Status> {
        self.challenge(request).await
    }

    async fn authenticate(
        &self,
        request: Request<AuthenticateRequest>,
    ) -> Result<Response<AuthenticateResponse>, Status> {
        self.authenticate(request).await
    }

    async fn exchange_token(
        &self,
        request: Request<ExchangeTokenRequest>,
    ) -> Result<Response<AuthenticateResponse>, Status> {
        self.exchange_token(request).await
    }

    async fn refresh(
        &self,
        request: Request<RefreshRequest>,
    ) -> Result<Response<AuthenticateResponse>, Status> {
        self.refresh(request).await
    }

    async fn revoke_session(
        &self,
        request: Request<RevokeSessionRequest>,
    ) -> Result<Response<RevokeSessionResponse>, Status> {
        self.revoke_session(request).await
    }

    async fn introspect(
        &self,
        request: Request<IntrospectRequest>,
    ) -> Result<Response<IntrospectResponse>, Status> {
        self.introspect(request).await
    }

    async fn server_principal(
        &self,
        _request: Request<ServerPrincipalRequest>,
    ) -> Result<Response<ServerPrincipalResponse>, Status> {
        self.server_principal(_request).await
    }

    async fn link_user_key(
        &self,
        request: Request<LinkUserKeyRequest>,
    ) -> Result<Response<LinkUserKeyResponse>, Status> {
        self.link_user_key(request).await
    }

    async fn create_delegation(
        &self,
        request: Request<CreateDelegationRequest>,
    ) -> Result<Response<CreateDelegationResponse>, Status> {
        self.create_delegation(request).await
    }

    async fn exchange_delegation(
        &self,
        request: Request<ExchangeDelegationRequest>,
    ) -> Result<Response<AuthenticateResponse>, Status> {
        self.exchange_delegation(request).await
    }

    async fn create_repository(
        &self,
        request: Request<CreateRepositoryRequest>,
    ) -> Result<Response<CreateRepositoryResponse>, Status> {
        self.create_repository(request).await
    }

    async fn list_repositories(
        &self,
        request: Request<ListRepositoriesRequest>,
    ) -> Result<Response<ListRepositoriesResponse>, Status> {
        self.list_repositories(request).await
    }

    async fn get_repository(
        &self,
        request: Request<GetRepositoryRequest>,
    ) -> Result<Response<GetRepositoryResponse>, Status> {
        self.get_repository(request).await
    }

    async fn update_repository(
        &self,
        request: Request<UpdateRepositoryRequest>,
    ) -> Result<Response<UpdateRepositoryResponse>, Status> {
        self.update_repository(request).await
    }

    async fn delete_repository(
        &self,
        request: Request<DeleteRepositoryRequest>,
    ) -> Result<Response<DeleteRepositoryResponse>, Status> {
        self.delete_repository(request).await
    }

    async fn list_refs(
        &self,
        request: Request<ListRefsRequest>,
    ) -> Result<Response<ListRefsResponse>, Status> {
        self.list_refs(request).await
    }

    async fn fetch(
        &self,
        request: Request<FetchRequest>,
    ) -> Result<Response<FetchResponse>, Status> {
        self.fetch(request).await
    }

    async fn push(&self, request: Request<PushRequest>) -> Result<Response<PushResponse>, Status> {
        self.push(request).await
    }

    async fn sync_access_log(
        &self,
        request: Request<SyncAccessLogRequest>,
    ) -> Result<Response<SyncAccessLogResponse>, Status> {
        self.sync_access_log(request).await
    }

    async fn view_tree(
        &self,
        request: Request<ViewTreeRequest>,
    ) -> Result<Response<ViewTreeResponse>, Status> {
        self.view_tree(request).await
    }

    async fn view_file(
        &self,
        request: Request<ViewFileRequest>,
    ) -> Result<Response<ViewFileResponse>, Status> {
        self.view_file(request).await
    }

    async fn view_log(
        &self,
        request: Request<ViewLogRequest>,
    ) -> Result<Response<ViewLogResponse>, Status> {
        self.view_log(request).await
    }

    async fn view_diff(
        &self,
        request: Request<ViewDiffRequest>,
    ) -> Result<Response<ViewDiffResponse>, Status> {
        self.view_diff(request).await
    }

    async fn view_blame(
        &self,
        request: Request<ViewBlameRequest>,
    ) -> Result<Response<ViewBlameResponse>, Status> {
        self.view_blame(request).await
    }

    async fn view_compare(
        &self,
        request: Request<ViewCompareRequest>,
    ) -> Result<Response<ViewCompareResponse>, Status> {
        self.view_compare(request).await
    }

    async fn list_scopes(
        &self,
        request: Request<ListScopesRequest>,
    ) -> Result<Response<ListScopesResponse>, Status> {
        self.list_scopes(request).await
    }

    async fn list_principals(
        &self,
        request: Request<ListPrincipalsRequest>,
    ) -> Result<Response<ListPrincipalsResponse>, Status> {
        self.list_principals(request).await
    }

    async fn list_groups(
        &self,
        request: Request<ListGroupsRequest>,
    ) -> Result<Response<ListGroupsResponse>, Status> {
        self.list_groups(request).await
    }

    async fn prepare_commit(
        &self,
        request: Request<PrepareCommitRequest>,
    ) -> Result<Response<PrepareCommitResponse>, Status> {
        self.prepare_commit(request).await
    }

    async fn submit_commit(
        &self,
        request: Request<SubmitCommitRequest>,
    ) -> Result<Response<SubmitCommitResponse>, Status> {
        self.submit_commit(request).await
    }

    async fn update_ref(
        &self,
        request: Request<UpdateRefRequest>,
    ) -> Result<Response<UpdateRefResponse>, Status> {
        self.update_ref(request).await
    }

    async fn create_tag(
        &self,
        request: Request<CreateTagRequest>,
    ) -> Result<Response<CreateTagResponse>, Status> {
        self.create_tag(request).await
    }

    async fn merge(
        &self,
        request: Request<MergeRequest>,
    ) -> Result<Response<MergeResponse>, Status> {
        self.merge(request).await
    }

    async fn revert(
        &self,
        request: Request<RevertRequest>,
    ) -> Result<Response<PrepareCommitResponse>, Status> {
        self.revert(request).await
    }

    async fn cherry_pick(
        &self,
        request: Request<CherryPickRequest>,
    ) -> Result<Response<PrepareCommitResponse>, Status> {
        self.cherry_pick(request).await
    }

    async fn publish(
        &self,
        request: Request<PublishRequest>,
    ) -> Result<Response<PublishResponse>, Status> {
        self.publish(request).await
    }

    async fn schedule_publish(
        &self,
        request: Request<SchedulePublishRequest>,
    ) -> Result<Response<SchedulePublishResponse>, Status> {
        self.schedule_publish(request).await
    }

    async fn list_secrets(
        &self,
        request: Request<ListSecretsRequest>,
    ) -> Result<Response<ListSecretsResponse>, Status> {
        self.list_secrets(request).await
    }

    async fn rotate_secret(
        &self,
        request: Request<RotateSecretRequest>,
    ) -> Result<Response<RotateSecretResponse>, Status> {
        self.rotate_secret(request).await
    }

    async fn render_secret(
        &self,
        request: Request<RenderSecretRequest>,
    ) -> Result<Response<RenderSecretResponse>, Status> {
        self.render_secret(request).await
    }

    async fn subscribe(
        &self,
        request: Request<SubscribeRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        self.subscribe(request).await
    }

    async fn register_webhook(
        &self,
        request: Request<RegisterWebhookRequest>,
    ) -> Result<Response<RegisterWebhookResponse>, Status> {
        self.register_webhook(request).await
    }

    async fn list_webhooks(
        &self,
        request: Request<ListWebhooksRequest>,
    ) -> Result<Response<ListWebhooksResponse>, Status> {
        self.list_webhooks(request).await
    }

    async fn post_status(
        &self,
        request: Request<PostStatusRequest>,
    ) -> Result<Response<PostStatusResponse>, Status> {
        self.post_status(request).await
    }

    async fn list_statuses(
        &self,
        request: Request<ListStatusesRequest>,
    ) -> Result<Response<ListStatusesResponse>, Status> {
        self.list_statuses(request).await
    }

    async fn audit_log(
        &self,
        request: Request<AuditLogRequest>,
    ) -> Result<Response<AuditLogResponse>, Status> {
        self.audit_log(request).await
    }

    async fn backup(
        &self,
        request: Request<BackupRequest>,
    ) -> Result<Response<BackupResponse>, Status> {
        self.backup(request).await
    }

    async fn create_pull_request(
        &self,
        request: Request<CreatePullRequestRequest>,
    ) -> Result<Response<CreatePullRequestResponse>, Status> {
        self.create_pull_request(request).await
    }

    async fn list_pull_requests(
        &self,
        request: Request<ListPullRequestsRequest>,
    ) -> Result<Response<ListPullRequestsResponse>, Status> {
        self.list_pull_requests(request).await
    }

    async fn get_pull_request(
        &self,
        request: Request<GetPullRequestRequest>,
    ) -> Result<Response<GetPullRequestResponse>, Status> {
        self.get_pull_request(request).await
    }

    async fn comment_pull_request(
        &self,
        request: Request<CommentPullRequestRequest>,
    ) -> Result<Response<CommentPullRequestResponse>, Status> {
        self.comment_pull_request(request).await
    }

    async fn review_pull_request(
        &self,
        request: Request<ReviewPullRequestRequest>,
    ) -> Result<Response<ReviewPullRequestResponse>, Status> {
        self.review_pull_request(request).await
    }

    async fn merge_pull_request(
        &self,
        request: Request<MergePullRequestRequest>,
    ) -> Result<Response<MergePullRequestResponse>, Status> {
        self.merge_pull_request(request).await
    }

    async fn put_extension(
        &self,
        request: Request<PutExtensionRequest>,
    ) -> Result<Response<PutExtensionResponse>, Status> {
        self.put_extension(request).await
    }

    async fn get_extension(
        &self,
        request: Request<GetExtensionRequest>,
    ) -> Result<Response<GetExtensionResponse>, Status> {
        self.get_extension(request).await
    }

    async fn list_extensions(
        &self,
        request: Request<ListExtensionsRequest>,
    ) -> Result<Response<ListExtensionsResponse>, Status> {
        self.list_extensions(request).await
    }
}
