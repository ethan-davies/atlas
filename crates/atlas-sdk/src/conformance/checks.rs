use std::time::Duration;

use atlas_api::{CreateDelegationRequest, ListRefsRequest, PrepareCommitRequest, ViewFileRequest};

use crate::client::Client;
use crate::error::Error;
use crate::identity::Identity;

#[derive(Clone, Debug)]
pub struct CheckResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

pub async fn run(
    base: &str,
    repo: &str,
    allowed: &Client,
    denied: &Client,
    platform: Option<&Identity>,
) -> Vec<CheckResult> {
    let mut results = Vec::new();
    results.push(check_health(base).await);
    results.push(check_denial_is_not_found(denied, repo).await);
    results.push(check_etags_differ(allowed, denied, repo).await);
    results.push(check_hidden_file(allowed, denied, repo).await);
    results.push(check_hidden_refs(denied, repo).await);
    results.push(check_token_scope(allowed, repo).await);
    results.push(check_view_filtered_events(allowed, denied, repo).await);
    if let Some(platform) = platform {
        results.push(check_delegation_limits(base, repo, platform, allowed).await);
        results.push(check_read_only_delegation(base, repo, platform, allowed).await);
    }
    results
}

async fn check_health(base: &str) -> CheckResult {
    let client = Client::new(base);
    match client.health().await {
        Ok(response) if response.status == "ok" => pass("health"),
        Ok(_) => fail("health", "unexpected status"),
        Err(err) => fail("health", &err.to_string()),
    }
}

async fn check_denial_is_not_found(denied: &Client, repo: &str) -> CheckResult {
    match denied
        .raw_status(
            "/v1/view_file",
            &ViewFileRequest {
                repo: repo.into(),
                session: denied.session().to_vec(),
                reference: "main".into(),
                commit: Vec::new(),
                path: "secret/token.txt".into(),
                on_behalf_of: Vec::new(),
            },
        )
        .await
    {
        Ok(404) => pass("denial_is_not_found"),
        Ok(status) => fail("denial_is_not_found", &format!("status {status}")),
        Err(err) => fail("denial_is_not_found", &err.to_string()),
    }
}

async fn check_etags_differ(allowed: &Client, denied: &Client, repo: &str) -> CheckResult {
    let left = allowed.view_tree(repo, "main").await;
    let right = denied.view_tree(repo, "main").await;
    match (left, right) {
        (Ok(left), Ok(right)) if left.etag != right.etag => pass("per_principal_etags"),
        (Ok(_), Err(Error::NotFound)) => pass("per_principal_etags"),
        (Ok(left), Ok(right)) => fail(
            "per_principal_etags",
            &format!("shared etag {}", left.etag == right.etag),
        ),
        (Err(err), _) | (_, Err(err)) => fail("per_principal_etags", &err.to_string()),
    }
}

async fn check_hidden_file(allowed: &Client, denied: &Client, repo: &str) -> CheckResult {
    let hidden = denied.view_file(repo, "main", "secret/token.txt").await;
    let visible = allowed.view_file(repo, "main", "README.md").await;
    match (hidden, visible) {
        (Err(Error::NotFound), Ok(_)) => pass("view_filtered_files"),
        (Ok(_), _) => fail("view_filtered_files", "hidden file was visible"),
        (_, Err(err)) => fail("view_filtered_files", &err.to_string()),
        (Err(err), _) => fail("view_filtered_files", &err.to_string()),
    }
}

async fn check_hidden_refs(denied: &Client, repo: &str) -> CheckResult {
    match denied.list_refs(repo).await {
        Ok(response) => {
            if response.refs.iter().any(|item| item.name == "secret-work") {
                fail("hidden_refs", "restricted ref was listed")
            } else {
                pass("hidden_refs")
            }
        }
        Err(err) => fail("hidden_refs", &err.to_string()),
    }
}

async fn check_token_scope(allowed: &Client, repo: &str) -> CheckResult {
    match allowed
        .raw_status(
            "/v1/list_refs",
            &ListRefsRequest {
                repo: repo.into(),
                session: Vec::new(),
                on_behalf_of: Vec::new(),
            },
        )
        .await
    {
        Ok(404) => pass("token_scoping"),
        Ok(status) => fail("token_scoping", &format!("status {status}")),
        Err(err) => fail("token_scoping", &err.to_string()),
    }
}

async fn check_view_filtered_events(allowed: &Client, denied: &Client, repo: &str) -> CheckResult {
    let mut allowed_sub = match allowed.subscribe_events(repo).await {
        Ok(subscription) => subscription,
        Err(err) => return fail("view_filtered_events", &err.to_string()),
    };
    let mut denied_sub = match denied.subscribe_events(repo).await {
        Ok(subscription) => subscription,
        Err(err) => return fail("view_filtered_events", &err.to_string()),
    };
    let allowed_task =
        tokio::spawn(async move { allowed_sub.collect_for(Duration::from_millis(1200)).await });
    let denied_task =
        tokio::spawn(async move { denied_sub.collect_for(Duration::from_millis(1200)).await });
    let posted = allowed
        .post_status(repo, "conformance", "success", "view filter")
        .await;
    let allowed_events = allowed_task
        .await
        .unwrap_or_else(|err| Err(Error::Message(err.to_string())));
    let denied_events = denied_task
        .await
        .unwrap_or_else(|err| Err(Error::Message(err.to_string())));
    if let Err(err) = posted {
        return fail("view_filtered_events", &err.to_string());
    }
    match (allowed_events, denied_events) {
        (Ok(left), Ok(right)) => {
            let allowed_saw = left.iter().any(|event| event.kind == "status.posted");
            let denied_saw_hidden = right
                .iter()
                .any(|event| event.kind == "ref.updated" && event.payload == b"secret-work");
            if allowed_saw && !denied_saw_hidden {
                pass("view_filtered_events")
            } else if !allowed_saw {
                fail("view_filtered_events", "subscriber missed status.posted")
            } else {
                fail("view_filtered_events", "hidden ref event was delivered")
            }
        }
        (Err(err), _) | (_, Err(err)) => fail("view_filtered_events", &err.to_string()),
    }
}

async fn check_delegation_limits(
    base: &str,
    repo: &str,
    platform: &Identity,
    user: &Client,
) -> CheckResult {
    let mut client = Client::new(base);
    if let Err(err) = client.authenticate(platform, repo).await {
        return fail("delegation_limits", &err.to_string());
    }
    let scopes = match user.list_scopes(repo).await {
        Ok(response) => response
            .scopes
            .into_iter()
            .find(|scope| scope.label == "public")
            .map(|scope| vec![scope.id])
            .unwrap_or_default(),
        Err(err) => return fail("delegation_limits", &err.to_string()),
    };
    if scopes.is_empty() {
        return fail("delegation_limits", "public scope missing");
    }
    let created = client
        .create_delegation(CreateDelegationRequest {
            repo: repo.into(),
            session: Vec::new(),
            user: user.principal().to_vec(),
            scopes,
            ref_patterns: Vec::new(),
            read: true,
            write: true,
            expiry: 0,
            consent_nonce: Vec::new(),
            consent_signature: Vec::new(),
            idempotency_key: String::new(),
        })
        .await;
    let created = match created {
        Ok(response) => response,
        Err(err) => return fail("delegation_limits", &err.to_string()),
    };
    if let Err(err) = client.exchange_delegation(repo, created.delegation).await {
        return fail("delegation_limits", &err.to_string());
    }
    match client.view_file(repo, "main", "secret/token.txt").await {
        Err(Error::NotFound) => pass("delegation_limits"),
        Ok(_) => fail("delegation_limits", "delegated session saw a hidden file"),
        Err(err) => fail("delegation_limits", &err.to_string()),
    }
}

async fn check_read_only_delegation(
    base: &str,
    repo: &str,
    platform: &Identity,
    user: &Client,
) -> CheckResult {
    let mut client = Client::new(base);
    if let Err(err) = client.authenticate(platform, repo).await {
        return fail("token_scoping", &err.to_string());
    }
    let created = client
        .create_delegation(CreateDelegationRequest {
            repo: repo.into(),
            session: Vec::new(),
            user: user.principal().to_vec(),
            scopes: Vec::new(),
            ref_patterns: Vec::new(),
            read: true,
            write: false,
            expiry: 0,
            consent_nonce: Vec::new(),
            consent_signature: Vec::new(),
            idempotency_key: String::new(),
        })
        .await;
    let created = match created {
        Ok(response) => response,
        Err(err) => return fail("token_scoping", &err.to_string()),
    };
    if let Err(err) = client.exchange_delegation(repo, created.delegation).await {
        return fail("token_scoping", &err.to_string());
    }
    match client
        .raw_status(
            "/v1/prepare_commit",
            &PrepareCommitRequest {
                repo: repo.into(),
                session: client.session().to_vec(),
                reference: "main".into(),
                message: "denied".into(),
                edits: Vec::new(),
                on_behalf_of: Vec::new(),
                scope: String::new(),
                idempotency_key: String::new(),
                agent: String::new(),
                model: String::new(),
                platform_session: String::new(),
            },
        )
        .await
    {
        Ok(404) => pass("token_scoping"),
        Ok(status) => fail("token_scoping", &format!("status {status}")),
        Err(err) => fail("token_scoping", &err.to_string()),
    }
}

fn pass(name: &str) -> CheckResult {
    CheckResult {
        name: name.into(),
        passed: true,
        detail: String::new(),
    }
}

fn fail(name: &str, detail: &str) -> CheckResult {
    CheckResult {
        name: name.into(),
        passed: false,
        detail: detail.into(),
    }
}
