use std::sync::Arc;

use atlas_platform::accounts::AccountStore;
use atlas_platform::notify::Notifications;
use atlas_platform::{Platform, attach_events, router};
use atlas_sdk::Identity;

#[tokio::main]
async fn main() {
    let atlas = std::env::var("ATLAS_HTTP").unwrap_or_else(|_| "http://127.0.0.1:7421".into());
    let repo = std::env::var("ATLAS_REPO").unwrap_or_else(|_| "demo".into());
    let listen = std::env::var("ATLAS_PLATFORM_LISTEN").unwrap_or_else(|_| "127.0.0.1:7430".into());
    let hook_secret = std::env::var("ATLAS_PLATFORM_HOOK_SECRET")
        .unwrap_or_else(|_| "platform-hook".into())
        .into_bytes();
    let platform = Platform {
        atlas,
        repo,
        platform: Arc::new(Identity::generate().expect("platform identity")),
        accounts: Arc::new(AccountStore::new()),
        notifications: Arc::new(Notifications::new()),
        hook_url: format!("http://{listen}/hooks/atlas"),
        hook_secret,
    };
    attach_events(&platform).await.expect("register webhook");
    let listener = tokio::net::TcpListener::bind(listen).await.expect("listen");
    axum::serve(listener, router(platform))
        .await
        .expect("serve");
}
