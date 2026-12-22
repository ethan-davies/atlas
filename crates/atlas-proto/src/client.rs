use atlas_api::atlas_client::AtlasClient;
use atlas_api::{
    AuditLogRequest, AuthenticateRequest, BackupRequest, ChallengeRequest,
    CommentPullRequestRequest, CreatePullRequestRequest, ExchangeTokenRequest, FetchRequest,
    GetPullRequestRequest, ListPullRequestsRequest, ListRefsRequest, MergePullRequestRequest,
    PublishRequest, PushRequest, RefreshRequest, RegisterWebhookRequest, ReviewPullRequestRequest,
    SchedulePublishRequest, ServerPrincipalRequest, SyncAccessLogRequest,
};
use atlas_crypto::{Signature, SigningSecret, sign};
use tonic::transport::Channel;

use crate::error::Error;
use crate::url::ServerUrl;

pub struct Client {
    url: ServerUrl,
    inner: AtlasClient<Channel>,
    session: Vec<u8>,
    principal: atlas_core::PrincipalId,
}

impl Client {
    pub async fn connect(url: ServerUrl) -> Result<Self, Error> {
        let mut endpoint = Channel::from_shared(url.grpc_endpoint())
            .map_err(|err| Error::Message(err.to_string()))?;
        if url.tls {
            endpoint = endpoint
                .tls_config(tonic::transport::ClientTlsConfig::new().with_enabled_roots())
                .map_err(|err| Error::Message(err.to_string()))?;
        }
        let channel = endpoint.connect().await?;
        Ok(Self {
            url,
            inner: AtlasClient::new(channel),
            session: Vec::new(),
            principal: atlas_core::PrincipalId::from_bytes([0u8; 32]),
        })
    }

    pub fn repo(&self) -> &str {
        &self.url.repo
    }

    pub fn session(&self) -> &[u8] {
        &self.session
    }

    pub fn principal(&self) -> atlas_core::PrincipalId {
        self.principal
    }

    pub async fn authenticate(
        &mut self,
        principal: atlas_core::PrincipalId,
        secret: &SigningSecret,
    ) -> Result<(), Error> {
        let challenge = self
            .inner
            .challenge(ChallengeRequest {
                repo: self.url.repo.clone(),
                principal_id: principal.as_bytes().to_vec(),
            })
            .await?
            .into_inner();
        let signature = sign(secret, &challenge.nonce);
        let response = self
            .inner
            .authenticate(AuthenticateRequest {
                repo: self.url.repo.clone(),
                principal_id: principal.as_bytes().to_vec(),
                nonce: challenge.nonce,
                signature: signature.as_bytes().to_vec(),
                verifying_key: atlas_crypto::verifying_key(secret).as_bytes().to_vec(),
            })
            .await?
            .into_inner();
        self.session = response.session;
        self.principal = principal;
        Ok(())
    }

    pub async fn exchange_token(&mut self, token: Vec<u8>) -> Result<(), Error> {
        let response = self
            .inner
            .exchange_token(ExchangeTokenRequest {
                repo: self.url.repo.clone(),
                token,
            })
            .await?
            .into_inner();
        self.session = response.session;
        self.principal = atlas_core::PrincipalId::try_from_slice(&response.principal_id)
            .map_err(|err| Error::Message(err.to_string()))?;
        Ok(())
    }

    pub async fn refresh(&mut self) -> Result<(), Error> {
        let response = self
            .inner
            .refresh(RefreshRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
            })
            .await?
            .into_inner();
        self.session = response.session;
        Ok(())
    }

    pub async fn list_refs(&mut self) -> Result<atlas_api::ListRefsResponse, Error> {
        Ok(self
            .inner
            .list_refs(ListRefsRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
                on_behalf_of: Vec::new(),
            })
            .await?
            .into_inner())
    }

    pub async fn fetch(
        &mut self,
        wants: Vec<Vec<u8>>,
        haves: Vec<Vec<u8>>,
        blobs: Vec<Vec<u8>>,
    ) -> Result<atlas_api::FetchResponse, Error> {
        Ok(self
            .inner
            .fetch(FetchRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
                wants,
                haves,
                blobs,
            })
            .await?
            .into_inner())
    }

    pub async fn push(&mut self, request: PushRequest) -> Result<atlas_api::PushResponse, Error> {
        let mut request = request;
        request.repo = self.url.repo.clone();
        request.session = self.session.clone();
        Ok(self.inner.push(request).await?.into_inner())
    }

    pub async fn sync_access_log(&mut self) -> Result<atlas_api::SyncAccessLogResponse, Error> {
        Ok(self
            .inner
            .sync_access_log(SyncAccessLogRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
            })
            .await?
            .into_inner())
    }

    pub async fn publish(
        &mut self,
        scope_id: Vec<u8>,
        cut: String,
    ) -> Result<atlas_api::PublishResponse, Error> {
        Ok(self
            .inner
            .publish(PublishRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
                scope_id,
                cut,
            })
            .await?
            .into_inner())
    }

    pub async fn schedule_publish(
        &mut self,
        scope_id: Vec<u8>,
        time: i64,
        publisher: Vec<u8>,
    ) -> Result<atlas_api::SchedulePublishResponse, Error> {
        Ok(self
            .inner
            .schedule_publish(SchedulePublishRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
                scope_id,
                time,
                publisher,
            })
            .await?
            .into_inner())
    }

    pub async fn register_webhook(
        &mut self,
        url: String,
        secret: Vec<u8>,
    ) -> Result<atlas_api::RegisterWebhookResponse, Error> {
        Ok(self
            .inner
            .register_webhook(RegisterWebhookRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
                url,
                secret,
            })
            .await?
            .into_inner())
    }

    pub async fn audit_log(
        &mut self,
        cursor: String,
        limit: u32,
    ) -> Result<atlas_api::AuditLogResponse, Error> {
        Ok(self
            .inner
            .audit_log(AuditLogRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
                cursor,
                limit,
            })
            .await?
            .into_inner())
    }

    pub async fn backup(
        &mut self,
        destination: String,
    ) -> Result<atlas_api::BackupResponse, Error> {
        Ok(self
            .inner
            .backup(BackupRequest {
                session: self.session.clone(),
                destination,
            })
            .await?
            .into_inner())
    }

    pub async fn server_principal(&mut self) -> Result<atlas_api::ServerPrincipalResponse, Error> {
        Ok(self
            .inner
            .server_principal(ServerPrincipalRequest {})
            .await?
            .into_inner())
    }

    pub async fn create_pull_request(
        &mut self,
        pull: Vec<u8>,
    ) -> Result<atlas_api::CreatePullRequestResponse, Error> {
        Ok(self
            .inner
            .create_pull_request(CreatePullRequestRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
                pull,
            })
            .await?
            .into_inner())
    }

    pub async fn list_pull_requests(
        &mut self,
    ) -> Result<atlas_api::ListPullRequestsResponse, Error> {
        Ok(self
            .inner
            .list_pull_requests(ListPullRequestsRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
            })
            .await?
            .into_inner())
    }

    pub async fn get_pull_request(
        &mut self,
        id: Vec<u8>,
    ) -> Result<atlas_api::GetPullRequestResponse, Error> {
        Ok(self
            .inner
            .get_pull_request(GetPullRequestRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
                id,
            })
            .await?
            .into_inner())
    }

    pub async fn comment_pull_request(
        &mut self,
        comment: Vec<u8>,
    ) -> Result<atlas_api::CommentPullRequestResponse, Error> {
        Ok(self
            .inner
            .comment_pull_request(CommentPullRequestRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
                comment,
            })
            .await?
            .into_inner())
    }

    pub async fn review_pull_request(
        &mut self,
        comment: Vec<u8>,
    ) -> Result<atlas_api::ReviewPullRequestResponse, Error> {
        Ok(self
            .inner
            .review_pull_request(ReviewPullRequestRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
                comment,
            })
            .await?
            .into_inner())
    }

    pub async fn merge_pull_request(
        &mut self,
        pull: Vec<u8>,
        publish: bool,
    ) -> Result<atlas_api::MergePullRequestResponse, Error> {
        Ok(self
            .inner
            .merge_pull_request(MergePullRequestRequest {
                repo: self.url.repo.clone(),
                session: self.session.clone(),
                pull,
                publish,
            })
            .await?
            .into_inner())
    }
}

pub fn verify_challenge(
    key: &atlas_crypto::VerifyingKey,
    nonce: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let signature =
        Signature::try_from_slice(signature).map_err(|err| Error::Message(err.to_string()))?;
    atlas_crypto::verify(key, nonce, &signature).map_err(|_| Error::Unauthorized)
}
