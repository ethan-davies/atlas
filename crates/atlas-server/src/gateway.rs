use std::convert::Infallible;
use std::sync::Arc;

use atlas_api::schema::{http_path, rpc_names, streaming_rpcs};
use atlas_api::*;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::Stream;
use tonic::Request;

use crate::service::AtlasService;

pub fn router(service: Arc<AtlasService>) -> Router {
    let mut router = Router::new()
        .route("/v1/openapi.json", get(openapi))
        .route("/v1/subscribe", post(subscribe));
    for rpc in rpc_names(atlas_api::SCHEMA_PROTO) {
        if streaming_rpcs().contains(&rpc.as_str()) {
            continue;
        }
        let path = http_path(&rpc);
        router = router.route(&path, post(dispatch_named));
    }
    router.with_state(service)
}

async fn openapi() -> Json<serde_json::Value> {
    Json(serde_json::from_str(&atlas_api::openapi_document()).unwrap_or(serde_json::json!({})))
}

async fn dispatch_named(
    State(service): State<Arc<AtlasService>>,
    uri: axum::http::Uri,
    Json(body): Json<serde_json::Value>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let path = uri.path();
    macro_rules! call {
        ($req:ty, $method:ident) => {{
            let request: $req =
                serde_json::from_value(body).map_err(|_| StatusCode::BAD_REQUEST)?;
            match service.$method(Request::new(request)).await {
                Ok(response) => {
                    return Ok(Json(
                        serde_json::to_value(response.into_inner())
                            .map_err(|_| StatusCode::BAD_REQUEST)?,
                    ));
                }
                Err(status) if status.code() == tonic::Code::NotFound => {
                    return Err(StatusCode::NOT_FOUND);
                }
                Err(_) => return Err(StatusCode::BAD_REQUEST),
            }
        }};
    }
    match path {
        "/v1/health" => call!(HealthRequest, health),
        "/v1/metrics" => call!(MetricsRequest, metrics),
        "/v1/challenge" => call!(ChallengeRequest, challenge),
        "/v1/authenticate" => call!(AuthenticateRequest, authenticate),
        "/v1/exchange_token" => call!(ExchangeTokenRequest, exchange_token),
        "/v1/refresh" => call!(RefreshRequest, refresh),
        "/v1/revoke_session" => call!(RevokeSessionRequest, revoke_session),
        "/v1/introspect" => call!(IntrospectRequest, introspect),
        "/v1/link_user_key" => call!(LinkUserKeyRequest, link_user_key),
        "/v1/create_delegation" => call!(CreateDelegationRequest, create_delegation),
        "/v1/exchange_delegation" => call!(ExchangeDelegationRequest, exchange_delegation),
        "/v1/create_repository" => call!(CreateRepositoryRequest, create_repository),
        "/v1/list_repositories" => call!(ListRepositoriesRequest, list_repositories),
        "/v1/get_repository" => call!(GetRepositoryRequest, get_repository),
        "/v1/update_repository" => call!(UpdateRepositoryRequest, update_repository),
        "/v1/delete_repository" => call!(DeleteRepositoryRequest, delete_repository),
        "/v1/list_refs" => call!(ListRefsRequest, list_refs),
        "/v1/view_tree" => call!(ViewTreeRequest, view_tree),
        "/v1/view_file" => call!(ViewFileRequest, view_file),
        "/v1/view_log" => call!(ViewLogRequest, view_log),
        "/v1/view_diff" => call!(ViewDiffRequest, view_diff),
        "/v1/view_blame" => call!(ViewBlameRequest, view_blame),
        "/v1/view_compare" => call!(ViewCompareRequest, view_compare),
        "/v1/fetch" => call!(FetchRequest, fetch),
        "/v1/push" => call!(PushRequest, push),
        "/v1/prepare_commit" => call!(PrepareCommitRequest, prepare_commit),
        "/v1/submit_commit" => call!(SubmitCommitRequest, submit_commit),
        "/v1/update_ref" => call!(UpdateRefRequest, update_ref),
        "/v1/create_tag" => call!(CreateTagRequest, create_tag),
        "/v1/merge" => call!(MergeRequest, merge),
        "/v1/revert" => call!(RevertRequest, revert),
        "/v1/cherry_pick" => call!(CherryPickRequest, cherry_pick),
        "/v1/sync_access_log" => call!(SyncAccessLogRequest, sync_access_log),
        "/v1/list_scopes" => call!(ListScopesRequest, list_scopes),
        "/v1/list_principals" => call!(ListPrincipalsRequest, list_principals),
        "/v1/list_groups" => call!(ListGroupsRequest, list_groups),
        "/v1/publish" => call!(PublishRequest, publish),
        "/v1/schedule_publish" => call!(SchedulePublishRequest, schedule_publish),
        "/v1/list_secrets" => call!(ListSecretsRequest, list_secrets),
        "/v1/rotate_secret" => call!(RotateSecretRequest, rotate_secret),
        "/v1/render_secret" => call!(RenderSecretRequest, render_secret),
        "/v1/post_status" => call!(PostStatusRequest, post_status),
        "/v1/list_statuses" => call!(ListStatusesRequest, list_statuses),
        "/v1/put_extension" => call!(PutExtensionRequest, put_extension),
        "/v1/get_extension" => call!(GetExtensionRequest, get_extension),
        "/v1/list_extensions" => call!(ListExtensionsRequest, list_extensions),
        "/v1/register_webhook" => call!(RegisterWebhookRequest, register_webhook),
        "/v1/list_webhooks" => call!(ListWebhooksRequest, list_webhooks),
        "/v1/audit_log" => call!(AuditLogRequest, audit_log),
        "/v1/backup" => call!(BackupRequest, backup),
        "/v1/server_principal" => call!(ServerPrincipalRequest, server_principal),
        "/v1/create_pull_request" => call!(CreatePullRequestRequest, create_pull_request),
        "/v1/list_pull_requests" => call!(ListPullRequestsRequest, list_pull_requests),
        "/v1/get_pull_request" => call!(GetPullRequestRequest, get_pull_request),
        "/v1/comment_pull_request" => call!(CommentPullRequestRequest, comment_pull_request),
        "/v1/review_pull_request" => call!(ReviewPullRequestRequest, review_pull_request),
        "/v1/merge_pull_request" => call!(MergePullRequestRequest, merge_pull_request),
        _ => Err(StatusCode::NOT_FOUND),
    }
}

async fn subscribe(
    State(service): State<Arc<AtlasService>>,
    Json(request): Json<SubscribeRequest>,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, StatusCode> {
    let response = service
        .subscribe(Request::new(request))
        .await
        .map_err(|status| {
            if status.code() == tonic::Code::NotFound {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::BAD_REQUEST
            }
        })?;
    let mut inner = response.into_inner();
    let stream = async_stream::stream! {
        while let Some(item) = tokio_stream::StreamExt::next(&mut inner).await {
            if let Ok(event) = item
                && let Ok(data) = serde_json::to_string(&event)
            {
                yield Ok(SseEvent::default().data(data));
            }
        }
    };
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}
