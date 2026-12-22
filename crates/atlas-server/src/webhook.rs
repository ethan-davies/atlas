use std::fs;
use std::path::{Path, PathBuf};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::config::random_bytes;
use crate::error::Error;
use crate::session::Session;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Webhook {
    pub id: String,
    pub repo: String,
    pub url: String,
    pub secret: String,
    pub principal: String,
}

pub struct WebhookStore {
    path: PathBuf,
}

impl WebhookStore {
    pub fn open(dir: &Path) -> Result<Self, Error> {
        fs::create_dir_all(dir)?;
        Ok(Self {
            path: dir.join("webhooks.json"),
        })
    }

    pub fn register(
        &self,
        repo: &str,
        url: &str,
        secret: &[u8],
        session: &Session,
    ) -> Result<Webhook, Error> {
        let mut hooks = self.load()?;
        let hook = Webhook {
            id: hex::encode(random_bytes::<8>()?),
            repo: repo.into(),
            url: url.into(),
            secret: hex::encode(secret),
            principal: session.principal.to_string(),
        };
        hooks.push(hook.clone());
        self.save(&hooks)?;
        Ok(hook)
    }

    pub fn list(&self, repo: &str, session: &Session) -> Result<Vec<Webhook>, Error> {
        Ok(self
            .load()?
            .into_iter()
            .filter(|hook| hook.repo == repo && hook.principal == session.principal.to_string())
            .collect())
    }

    pub fn all_for_repo(&self, repo: &str) -> Result<Vec<Webhook>, Error> {
        Ok(self
            .load()?
            .into_iter()
            .filter(|hook| hook.repo == repo)
            .collect())
    }

    fn load(&self) -> Result<Vec<Webhook>, Error> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        Ok(serde_json::from_slice(&fs::read(&self.path)?)?)
    }

    fn save(&self, hooks: &[Webhook]) -> Result<(), Error> {
        fs::write(&self.path, serde_json::to_vec_pretty(hooks)?)?;
        Ok(())
    }
}

pub fn subscriber_can_receive(
    repo: &crate::repo::HostedRepo,
    state: &atlas_accesslog::AccessState,
    principal: atlas_core::PrincipalId,
) -> bool {
    if let Ok(names) = repo.list_ref_names() {
        for name in names {
            if let Ok(reference) = repo.read_ref(&name)
                && state.can_read_scope(reference.visibility, principal)
            {
                return true;
            }
        }
    }
    false
}

pub fn sign_payload(secret_hex: &str, body: &[u8]) -> Result<String, Error> {
    let secret =
        hex::decode(secret_hex).map_err(|_| Error::Message("invalid webhook secret".into()))?;
    let mut mac = HmacSha256::new_from_slice(&secret)
        .map_err(|_| Error::Message("invalid webhook secret".into()))?;
    mac.update(body);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub fn spawn_delivery(service: std::sync::Arc<crate::service::AtlasService>) {
    let mut rx = service.events.subscribe();
    tokio::spawn(async move {
        loop {
            match rx.recv().await {
                Ok(event) => deliver_event(&service, &event).await,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    });
}

pub async fn deliver_event(service: &crate::service::AtlasService, event: &atlas_api::Event) {
    let Ok(hosted) = service.objects.open_repo(&event.repo) else {
        return;
    };
    let Ok(state) = hosted.access_state() else {
        return;
    };
    let Ok(body) = serde_json::to_vec(event) else {
        return;
    };
    if let Ok(hooks) = service.webhooks.all_for_repo(&event.repo) {
        for hook in hooks {
            let Ok(principal) = atlas_core::PrincipalId::try_from_slice(
                &hex::decode(&hook.principal).unwrap_or_default(),
            ) else {
                continue;
            };
            let session = Session {
                id: Vec::new(),
                principal,
                actor: principal,
                expiry: i64::MAX,
                token: None,
                key_link: String::new(),
            };
            if !crate::events::visible_to(event, &state, &session) {
                continue;
            }
            let _ = deliver(&hook, &body).await;
        }
    }
}

pub async fn deliver(hook: &Webhook, body: &[u8]) -> Result<(), Error> {
    let signature = sign_payload(&hook.secret, body)?;
    let client = reqwest::Client::new();
    client
        .post(&hook.url)
        .header("X-Atlas-Signature", signature)
        .header("Content-Type", "application/json")
        .body(body.to_vec())
        .send()
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    Ok(())
}
