use atlas_api::*;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tonic::{Request, Response, Status};

use crate::events::visible_to;

use crate::service::AtlasService;

impl AtlasService {
    pub(crate) async fn subscribe(
        &self,
        request: Request<SubscribeRequest>,
    ) -> Result<Response<<AtlasService as atlas_api::atlas_server::Atlas>::SubscribeStream>, Status>
    {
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

    pub(crate) async fn register_webhook(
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

    pub(crate) async fn list_webhooks(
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

    pub(crate) async fn post_status(
        &self,
        request: Request<PostStatusRequest>,
    ) -> Result<Response<PostStatusResponse>, Status> {
        let request = request.into_inner();
        if let Some(cached) = self.replay_write(&request.idempotency_key)? {
            return Ok(Response::new(cached));
        }
        let session = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let status = self
            .statuses
            .post(crate::status::Status {
                id: String::new(),
                repo: request.repo.clone(),
                change_id: hex::encode(&request.change_id),
                commit: hex::encode(&request.commit),
                context: request.context,
                state: request.state,
                description: request.description,
                principal: session.principal.to_string(),
                time: 0,
            })
            .map_err(Self::map)?;
        self.events.emit(
            &request.repo,
            "status.posted",
            status.id.as_bytes().to_vec(),
        );
        let response = PostStatusResponse { id: status.id };
        self.remember_write(&request.idempotency_key, &response)?;
        Ok(Response::new(response))
    }

    pub(crate) async fn list_statuses(
        &self,
        request: Request<ListStatusesRequest>,
    ) -> Result<Response<ListStatusesResponse>, Status> {
        let request = request.into_inner();
        let _ = self
            .session(&request.repo, &request.session)
            .map_err(Self::map)?;
        let statuses = self
            .statuses
            .list(
                &request.repo,
                &hex::encode(&request.change_id),
                &hex::encode(&request.commit),
            )
            .map_err(Self::map)?;
        Ok(Response::new(ListStatusesResponse {
            statuses: statuses
                .into_iter()
                .map(|item| StatusRecord {
                    id: item.id,
                    context: item.context,
                    state: item.state,
                    description: item.description,
                    principal_id: hex::decode(item.principal).unwrap_or_default(),
                    time: item.time,
                })
                .collect(),
        }))
    }
}
