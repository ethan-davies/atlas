use atlas_api::{
    CreateDelegationRequest, FileEdit, LinkUserKeyRequest, PrepareCommitRequest,
    SubmitCommitRequest,
};
use atlas_sdk::Client;
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;

use crate::Platform;

type HmacSha256 = Hmac<Sha256>;

#[derive(Deserialize)]
pub struct CreateAccount {
    id: String,
    kind: Option<String>,
}

pub async fn create_account(
    State(platform): State<Platform>,
    Json(body): Json<CreateAccount>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    platform
        .accounts
        .create(&body.id, body.kind.as_deref().unwrap_or("custodial"))
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok(Json(serde_json::json!({ "id": body.id })))
}

pub async fn link_account(
    State(platform): State<Platform>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let mut client = Client::new(&platform.atlas);
    client
        .authenticate(&platform.platform, &platform.repo)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let account = platform
        .accounts
        .with(&id, |account| {
            (
                account.identity.principal_bytes(),
                account.identity.verifying_key(),
                account.identity.wrapping_key(),
                account.kind.clone(),
                account.identity.keys.secret.as_bytes().to_vec(),
            )
        })
        .ok_or(StatusCode::NOT_FOUND)?;
    let challenge = client
        .challenge(&platform.repo, account.0.clone())
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let signature = platform
        .accounts
        .with(&id, |account| account.identity.sign(&challenge.nonce))
        .ok_or(StatusCode::NOT_FOUND)?;
    client
        .link_user_key(LinkUserKeyRequest {
            repo: platform.repo.clone(),
            session: Vec::new(),
            account: id,
            principal_id: account.0,
            verifying_key: account.1,
            wrapping_key: account.2,
            kind: if account.3 == "self" {
                "self".into()
            } else {
                "custodial".into()
            },
            nonce: challenge.nonce,
            signature,
            custodial_secret: if account.3 == "self" {
                Vec::new()
            } else {
                account.4
            },
            idempotency_key: String::new(),
        })
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn attach_events(platform: &Platform) -> Result<(), atlas_sdk::Error> {
    let mut client = Client::new(&platform.atlas);
    client
        .authenticate(&platform.platform, &platform.repo)
        .await?;
    client
        .register_webhook(
            &platform.repo,
            &platform.hook_url,
            platform.hook_secret.clone(),
        )
        .await?;
    Ok(())
}

async fn delegated(platform: &Platform, account: &str) -> Result<Client, StatusCode> {
    let mut client = Client::new(&platform.atlas);
    client
        .authenticate(&platform.platform, &platform.repo)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let user = platform
        .accounts
        .get_principal(account)
        .ok_or(StatusCode::NOT_FOUND)?;
    let challenge = client
        .challenge(&platform.repo, user.clone())
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let signature = platform
        .accounts
        .with(account, |item| item.identity.sign(&challenge.nonce))
        .ok_or(StatusCode::NOT_FOUND)?;
    let created = client
        .create_delegation(CreateDelegationRequest {
            repo: platform.repo.clone(),
            session: Vec::new(),
            user,
            scopes: Vec::new(),
            ref_patterns: Vec::new(),
            read: true,
            write: true,
            expiry: 0,
            consent_nonce: challenge.nonce,
            consent_signature: signature,
            idempotency_key: String::new(),
        })
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    client
        .exchange_delegation(&platform.repo, created.delegation)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    Ok(client)
}

#[derive(Deserialize)]
pub struct AccountQuery {
    account: String,
}

pub async fn tree(
    State(platform): State<Platform>,
    Path(repo): Path<String>,
    Query(query): Query<AccountQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let client = delegated(&platform, &query.account).await?;
    let tree = client
        .view_tree(&repo, "main")
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    Ok(Json(serde_json::json!({
        "account": query.account,
        "entries": tree.entries.iter().map(|entry| entry.path.clone()).collect::<Vec<_>>(),
        "etag": tree.etag,
    })))
}

#[derive(Deserialize)]
pub struct FileQuery {
    account: String,
    path: String,
}

pub async fn file(
    State(platform): State<Platform>,
    Path(repo): Path<String>,
    Query(query): Query<FileQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let client = delegated(&platform, &query.account).await?;
    let file = client
        .view_file(&repo, "main", &query.path)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    Ok(Json(serde_json::json!({
        "path": file.path,
        "contents": String::from_utf8_lossy(&file.contents),
        "etag": file.etag,
    })))
}

#[derive(Deserialize)]
pub struct CommitBody {
    account: String,
    path: String,
    contents: String,
    message: String,
}

pub async fn commit(
    State(platform): State<Platform>,
    Path(repo): Path<String>,
    Json(body): Json<CommitBody>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let client = delegated(&platform, &body.account).await?;
    let prepared = client
        .prepare_commit(PrepareCommitRequest {
            repo: repo.clone(),
            session: Vec::new(),
            reference: "main".into(),
            message: body.message,
            edits: vec![FileEdit {
                path: body.path,
                contents: body.contents.into_bytes(),
                delete: false,
                mode: 0o100644,
            }],
            on_behalf_of: Vec::new(),
            scope: String::new(),
            idempotency_key: String::new(),
            agent: "atlas-platform".into(),
            model: String::new(),
            platform_session: body.account.clone(),
        })
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let signature = platform
        .accounts
        .with(&body.account, |account| {
            account.identity.sign(&prepared.commit_id)
        })
        .ok_or(StatusCode::NOT_FOUND)?;
    let ref_signature = platform
        .accounts
        .with(&body.account, |account| {
            account.identity.sign(&prepared.ref_hash)
        })
        .ok_or(StatusCode::NOT_FOUND)?;
    client
        .submit_commit(SubmitCommitRequest {
            repo,
            session: Vec::new(),
            commit_id: prepared.commit_id,
            signature,
            reference: "main".into(),
            idempotency_key: String::new(),
            ref_signature,
        })
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

pub async fn hook(
    State(platform): State<Platform>,
    headers: HeaderMap,
    body: String,
) -> StatusCode {
    if !valid_signature(&platform.hook_secret, &headers, body.as_bytes()) {
        return StatusCode::NOT_FOUND;
    }
    let event: atlas_api::Event = match serde_json::from_str(&body) {
        Ok(event) => event,
        Err(_) => return StatusCode::NOT_FOUND,
    };
    platform
        .notifications
        .push("events", format!("event {}", event.kind));
    for account in platform.accounts.ids() {
        if let Ok(client) = delegated(&platform, &account).await
            && event_visible(&client, &platform.repo, &event).await
        {
            platform
                .notifications
                .push(&account, format!("event {}", event.kind));
        }
    }
    StatusCode::OK
}

async fn event_visible(client: &Client, repo: &str, event: &atlas_api::Event) -> bool {
    if event.kind.starts_with("ref.")
        && let Ok(name) = std::str::from_utf8(&event.payload)
        && !name.is_empty()
    {
        return client
            .list_refs(repo)
            .await
            .map(|response| response.refs.iter().any(|item| item.name == name))
            .unwrap_or(false);
    }
    if (event.kind.starts_with("scope.")
        || event.kind.starts_with("publish.")
        || event.kind.starts_with("pr."))
        && event.payload.len() == 16
    {
        return client
            .list_scopes(repo)
            .await
            .map(|response| {
                response
                    .scopes
                    .iter()
                    .any(|scope| scope.id == event.payload)
            })
            .unwrap_or(false);
    }
    client.view_tree(repo, "main").await.is_ok()
}

pub async fn notifications(
    State(platform): State<Platform>,
    Path(id): Path<String>,
) -> Json<Vec<String>> {
    Json(platform.notifications.list(&id))
}

fn valid_signature(secret: &[u8], headers: &HeaderMap, body: &[u8]) -> bool {
    let Some(provided) = headers
        .get("X-Atlas-Signature")
        .and_then(|value| value.to_str().ok())
    else {
        return secret.is_empty();
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(body);
    hex::encode(mac.finalize().into_bytes()) == provided
}
