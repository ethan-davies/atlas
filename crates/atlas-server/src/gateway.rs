use std::sync::Arc;

use atlas_api::atlas_server::Atlas;
use atlas_api::*;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use serde::Serialize;
use tonic::Request;

use crate::service::AtlasService;

pub fn router(service: Arc<AtlasService>) -> Router {
    Router::new()
        .route("/v1/health", post(health))
        .route("/v1/challenge", post(challenge))
        .route("/v1/authenticate", post(authenticate))
        .route("/v1/exchange_token", post(exchange_token))
        .route("/v1/refresh", post(refresh))
        .route("/v1/revoke_session", post(revoke_session))
        .route("/v1/list_refs", post(list_refs))
        .route("/v1/fetch", post(fetch))
        .route("/v1/push", post(push))
        .route("/v1/sync_access_log", post(sync_access_log))
        .route("/v1/publish", post(publish))
        .route("/v1/schedule_publish", post(schedule_publish))
        .route("/v1/register_webhook", post(register_webhook))
        .route("/v1/list_webhooks", post(list_webhooks))
        .route("/v1/audit_log", post(audit_log))
        .route("/v1/backup", post(backup))
        .route("/v1/server_principal", post(server_principal))
        .route("/v1/create_pull_request", post(create_pull_request))
        .route("/v1/list_pull_requests", post(list_pull_requests))
        .route("/v1/get_pull_request", post(get_pull_request))
        .route("/v1/comment_pull_request", post(comment_pull_request))
        .route("/v1/review_pull_request", post(review_pull_request))
        .route("/v1/merge_pull_request", post(merge_pull_request))
        .with_state(service)
}

async fn dispatch<Req, Resp, F, Fut>(
    service: Arc<AtlasService>,
    request: Req,
    call: F,
) -> Result<Json<Resp>, StatusCode>
where
    Req: Send + 'static,
    Resp: Serialize,
    F: FnOnce(Arc<AtlasService>, Request<Req>) -> Fut,
    Fut: std::future::Future<Output = Result<tonic::Response<Resp>, tonic::Status>>,
{
    match call(service, Request::new(request)).await {
        Ok(response) => Ok(Json(response.into_inner())),
        Err(status) if status.code() == tonic::Code::NotFound => Err(StatusCode::NOT_FOUND),
        Err(_) => Err(StatusCode::BAD_REQUEST),
    }
}

macro_rules! json_rpc {
    ($name:ident, $req:ty, $method:ident) => {
        async fn $name(
            State(service): State<Arc<AtlasService>>,
            Json(request): Json<$req>,
        ) -> Result<Json<impl Serialize>, StatusCode> {
            dispatch(service, request, |service, request| async move {
                service.$method(request).await
            })
            .await
        }
    };
}

json_rpc!(health, HealthRequest, health);
json_rpc!(challenge, ChallengeRequest, challenge);
json_rpc!(authenticate, AuthenticateRequest, authenticate);
json_rpc!(exchange_token, ExchangeTokenRequest, exchange_token);
json_rpc!(refresh, RefreshRequest, refresh);
json_rpc!(revoke_session, RevokeSessionRequest, revoke_session);
json_rpc!(list_refs, ListRefsRequest, list_refs);
json_rpc!(fetch, FetchRequest, fetch);
json_rpc!(push, PushRequest, push);
json_rpc!(sync_access_log, SyncAccessLogRequest, sync_access_log);
json_rpc!(publish, PublishRequest, publish);
json_rpc!(schedule_publish, SchedulePublishRequest, schedule_publish);
json_rpc!(register_webhook, RegisterWebhookRequest, register_webhook);
json_rpc!(list_webhooks, ListWebhooksRequest, list_webhooks);
json_rpc!(audit_log, AuditLogRequest, audit_log);
json_rpc!(backup, BackupRequest, backup);
json_rpc!(server_principal, ServerPrincipalRequest, server_principal);
json_rpc!(
    create_pull_request,
    CreatePullRequestRequest,
    create_pull_request
);
json_rpc!(
    list_pull_requests,
    ListPullRequestsRequest,
    list_pull_requests
);
json_rpc!(get_pull_request, GetPullRequestRequest, get_pull_request);
json_rpc!(
    comment_pull_request,
    CommentPullRequestRequest,
    comment_pull_request
);
json_rpc!(
    review_pull_request,
    ReviewPullRequestRequest,
    review_pull_request
);
json_rpc!(
    merge_pull_request,
    MergePullRequestRequest,
    merge_pull_request
);
