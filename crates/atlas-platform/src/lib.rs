pub mod accounts;
pub mod http;
pub mod notify;

use std::sync::Arc;

use axum::Router;
use axum::routing::{get, post};

use crate::accounts::AccountStore;
use crate::notify::Notifications;

#[derive(Clone)]
pub struct Platform {
    pub atlas: String,
    pub repo: String,
    pub platform: Arc<atlas_sdk::Identity>,
    pub accounts: Arc<AccountStore>,
    pub notifications: Arc<Notifications>,
    pub hook_url: String,
    pub hook_secret: Vec<u8>,
}

pub fn router(platform: Platform) -> Router {
    Router::new()
        .route("/accounts", post(http::create_account))
        .route("/accounts/{id}/link", post(http::link_account))
        .route("/repos/{repo}/tree", get(http::tree))
        .route("/repos/{repo}/file", get(http::file))
        .route("/repos/{repo}/commit", post(http::commit))
        .route("/hooks/atlas", post(http::hook))
        .route("/accounts/{id}/notifications", get(http::notifications))
        .with_state(platform)
}

pub use http::attach_events;
