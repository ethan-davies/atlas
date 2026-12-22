use atlas_api::*;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::Error;
use crate::identity::Identity;

#[derive(Clone)]
pub struct Client {
    http: reqwest::Client,
    base: String,
    session: Vec<u8>,
    principal: Vec<u8>,
}

impl Client {
    pub fn new(base: impl Into<String>) -> Self {
        Self {
            http: reqwest::Client::new(),
            base: base.into().trim_end_matches('/').to_string(),
            session: Vec::new(),
            principal: Vec::new(),
        }
    }

    pub fn session(&self) -> &[u8] {
        &self.session
    }

    pub fn principal(&self) -> &[u8] {
        &self.principal
    }

    pub fn set_session(&mut self, session: Vec<u8>, principal: Vec<u8>) {
        self.session = session;
        self.principal = principal;
    }

    pub async fn health(&self) -> Result<HealthResponse, Error> {
        self.post("/v1/health", &HealthRequest {}).await
    }

    pub async fn authenticate(&mut self, identity: &Identity, repo: &str) -> Result<(), Error> {
        let challenge: ChallengeResponse = self
            .post(
                "/v1/challenge",
                &ChallengeRequest {
                    repo: repo.into(),
                    principal_id: identity.principal_bytes(),
                },
            )
            .await?;
        let response: AuthenticateResponse = self
            .post(
                "/v1/authenticate",
                &AuthenticateRequest {
                    repo: repo.into(),
                    principal_id: identity.principal_bytes(),
                    nonce: challenge.nonce.clone(),
                    signature: identity.sign(&challenge.nonce),
                    verifying_key: identity.verifying_key(),
                },
            )
            .await?;
        self.session = response.session;
        self.principal = response.principal_id;
        Ok(())
    }

    pub async fn create_repository(
        &self,
        name: &str,
        access_log: Vec<u8>,
        policy: Vec<u8>,
    ) -> Result<CreateRepositoryResponse, Error> {
        self.post(
            "/v1/create_repository",
            &CreateRepositoryRequest {
                session: self.session.clone(),
                name: name.into(),
                access_log,
                policy,
                idempotency_key: String::new(),
            },
        )
        .await
    }

    pub async fn view_tree(&self, repo: &str, reference: &str) -> Result<ViewTreeResponse, Error> {
        self.post(
            "/v1/view_tree",
            &ViewTreeRequest {
                repo: repo.into(),
                session: self.session.clone(),
                reference: reference.into(),
                commit: Vec::new(),
                on_behalf_of: Vec::new(),
            },
        )
        .await
    }

    pub async fn view_file(
        &self,
        repo: &str,
        reference: &str,
        path: &str,
    ) -> Result<ViewFileResponse, Error> {
        self.post(
            "/v1/view_file",
            &ViewFileRequest {
                repo: repo.into(),
                session: self.session.clone(),
                reference: reference.into(),
                commit: Vec::new(),
                path: path.into(),
                on_behalf_of: Vec::new(),
            },
        )
        .await
    }

    pub async fn view_log(&self, repo: &str, reference: &str) -> Result<ViewLogResponse, Error> {
        self.post(
            "/v1/view_log",
            &ViewLogRequest {
                repo: repo.into(),
                session: self.session.clone(),
                reference: reference.into(),
                path: String::new(),
                cursor: String::new(),
                limit: 50,
                on_behalf_of: Vec::new(),
            },
        )
        .await
    }

    pub async fn prepare_commit(
        &self,
        request: PrepareCommitRequest,
    ) -> Result<PrepareCommitResponse, Error> {
        let mut request = request;
        request.session = self.session.clone();
        self.post("/v1/prepare_commit", &request).await
    }

    pub async fn submit_commit(
        &self,
        request: SubmitCommitRequest,
    ) -> Result<SubmitCommitResponse, Error> {
        let mut request = request;
        request.session = self.session.clone();
        self.post("/v1/submit_commit", &request).await
    }

    pub async fn link_user_key(
        &self,
        request: LinkUserKeyRequest,
    ) -> Result<LinkUserKeyResponse, Error> {
        let mut request = request;
        request.session = self.session.clone();
        self.post("/v1/link_user_key", &request).await
    }

    pub async fn create_delegation(
        &self,
        request: CreateDelegationRequest,
    ) -> Result<CreateDelegationResponse, Error> {
        let mut request = request;
        request.session = self.session.clone();
        self.post("/v1/create_delegation", &request).await
    }

    pub async fn exchange_delegation(
        &mut self,
        repo: &str,
        delegation: Vec<u8>,
    ) -> Result<AuthenticateResponse, Error> {
        let response: AuthenticateResponse = self
            .post(
                "/v1/exchange_delegation",
                &ExchangeDelegationRequest {
                    repo: repo.into(),
                    session: self.session.clone(),
                    delegation,
                },
            )
            .await?;
        self.session = response.session.clone();
        self.principal = response.principal_id.clone();
        Ok(response)
    }

    pub async fn introspect(&self, repo: &str) -> Result<IntrospectResponse, Error> {
        self.post(
            "/v1/introspect",
            &IntrospectRequest {
                repo: repo.into(),
                session: self.session.clone(),
            },
        )
        .await
    }

    pub async fn list_refs(&self, repo: &str) -> Result<ListRefsResponse, Error> {
        self.post(
            "/v1/list_refs",
            &ListRefsRequest {
                repo: repo.into(),
                session: self.session.clone(),
                on_behalf_of: Vec::new(),
            },
        )
        .await
    }

    pub async fn list_scopes(&self, repo: &str) -> Result<ListScopesResponse, Error> {
        self.post(
            "/v1/list_scopes",
            &ListScopesRequest {
                repo: repo.into(),
                session: self.session.clone(),
                on_behalf_of: Vec::new(),
            },
        )
        .await
    }

    pub async fn post_status(
        &self,
        repo: &str,
        context: &str,
        state: &str,
        description: &str,
    ) -> Result<PostStatusResponse, Error> {
        self.post(
            "/v1/post_status",
            &PostStatusRequest {
                repo: repo.into(),
                session: self.session.clone(),
                change_id: Vec::new(),
                commit: Vec::new(),
                context: context.into(),
                state: state.into(),
                description: description.into(),
                idempotency_key: String::new(),
            },
        )
        .await
    }

    pub async fn register_webhook(
        &self,
        repo: &str,
        url: &str,
        secret: Vec<u8>,
    ) -> Result<RegisterWebhookResponse, Error> {
        self.post(
            "/v1/register_webhook",
            &RegisterWebhookRequest {
                repo: repo.into(),
                session: self.session.clone(),
                url: url.into(),
                secret,
            },
        )
        .await
    }

    pub async fn collect_events(
        &self,
        repo: &str,
        wait: std::time::Duration,
    ) -> Result<Vec<Event>, Error> {
        let response = self
            .http
            .post(format!("{}/v1/subscribe", self.base))
            .json(&SubscribeRequest {
                repo: repo.into(),
                session: self.session.clone(),
                on_behalf_of: Vec::new(),
            })
            .send()
            .await?;
        if response.status().as_u16() == 404 {
            return Err(Error::NotFound);
        }
        if !response.status().is_success() {
            return Err(Error::Message(format!(
                "request failed with {}",
                response.status()
            )));
        }
        let mut events = Vec::new();
        let mut stream = response.bytes_stream();
        let deadline = tokio::time::Instant::now() + wait;
        let mut buffer = String::new();
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, futures_util::StreamExt::next(&mut stream)).await
            {
                Ok(Some(Ok(chunk))) => {
                    buffer.push_str(&String::from_utf8_lossy(&chunk));
                    while let Some(index) = buffer.find("\n\n") {
                        let frame = buffer[..index].to_string();
                        buffer = buffer[index + 2..].to_string();
                        for line in frame.lines() {
                            if let Some(data) = line.strip_prefix("data:")
                                && let Ok(event) = serde_json::from_str::<Event>(data.trim())
                            {
                                events.push(event);
                            }
                        }
                    }
                }
                Ok(Some(Err(err))) => return Err(Error::Http(err)),
                Ok(None) | Err(_) => break,
            }
        }
        Ok(events)
    }

    pub async fn challenge(
        &self,
        repo: &str,
        principal: Vec<u8>,
    ) -> Result<ChallengeResponse, Error> {
        self.post(
            "/v1/challenge",
            &ChallengeRequest {
                repo: repo.into(),
                principal_id: principal,
            },
        )
        .await
    }

    pub async fn raw_post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, Error> {
        self.post(path, body).await
    }

    pub async fn raw_status(&self, path: &str, body: &impl Serialize) -> Result<u16, Error> {
        let response = self
            .http
            .post(format!("{}{path}", self.base))
            .json(body)
            .send()
            .await?;
        Ok(response.status().as_u16())
    }

    async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, Error> {
        let response = self
            .http
            .post(format!("{}{path}", self.base))
            .json(body)
            .send()
            .await?;
        if response.status().as_u16() == 404 {
            return Err(Error::NotFound);
        }
        if !response.status().is_success() {
            return Err(Error::Message(format!(
                "request failed with {}",
                response.status()
            )));
        }
        Ok(response.json().await?)
    }
}
