use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use atlas_core::{PrincipalId, ScopeId};
use atlas_proto::CapabilityToken;
use serde::{Deserialize, Serialize};

use crate::config::{random_bytes, unix_time};
use crate::defaults::FileMetadata;
use crate::error::Error;
use crate::ext::MetadataStore;

#[derive(Clone, Debug)]
pub struct Session {
    pub id: Vec<u8>,
    pub principal: PrincipalId,
    pub actor: PrincipalId,
    pub expiry: i64,
    pub token: Option<CapabilityToken>,
    pub key_link: String,
}

impl Session {
    pub fn can_read(&self) -> bool {
        self.token.as_ref().map(|token| token.read).unwrap_or(true)
    }

    pub fn can_write(&self) -> bool {
        self.token.as_ref().map(|token| token.write).unwrap_or(true)
    }

    pub fn allows_scope(&self, scope: ScopeId) -> bool {
        match &self.token {
            Some(token) if !token.scopes.is_empty() => token.scopes.contains(&scope),
            _ => true,
        }
    }

    pub fn allows_ref(&self, name: &str) -> bool {
        self.token
            .as_ref()
            .map(|token| token.allows_ref(name))
            .unwrap_or(true)
    }
}

#[derive(Serialize, Deserialize, Default)]
struct RevokedFile {
    tokens: Vec<String>,
}

pub struct SessionStore {
    ttl: i64,
    revoked_path: PathBuf,
    challenges: Mutex<HashMap<Vec<u8>, (String, PrincipalId, i64)>>,
    metadata: Arc<dyn MetadataStore>,
    revoked_tokens: Mutex<Vec<Vec<u8>>>,
}

impl SessionStore {
    pub fn open(dir: &Path, ttl: i64) -> Result<Self, Error> {
        Self::open_with(dir, ttl, Arc::new(FileMetadata::open(dir)?))
    }

    pub fn open_with(
        dir: &Path,
        ttl: i64,
        metadata: Arc<dyn MetadataStore>,
    ) -> Result<Self, Error> {
        fs::create_dir_all(dir)?;
        let revoked_path = dir.join("revoked_tokens.json");
        let revoked = if revoked_path.exists() {
            let file: RevokedFile = serde_json::from_slice(&fs::read(&revoked_path)?)?;
            file.tokens
                .into_iter()
                .filter_map(|item| hex::decode(item).ok())
                .collect()
        } else {
            Vec::new()
        };
        Ok(Self {
            ttl,
            revoked_path,
            challenges: Mutex::new(HashMap::new()),
            metadata,
            revoked_tokens: Mutex::new(revoked),
        })
    }

    pub fn set_metadata(&mut self, metadata: Arc<dyn MetadataStore>) {
        self.metadata = metadata;
    }

    pub fn issue_challenge(&self, repo: &str, principal: PrincipalId) -> Result<Vec<u8>, Error> {
        let nonce = random_bytes::<32>()?.to_vec();
        self.challenges
            .lock()
            .expect("challenges")
            .insert(nonce.clone(), (repo.into(), principal, unix_time() + 120));
        Ok(nonce)
    }

    pub fn take_challenge(
        &self,
        repo: &str,
        principal: PrincipalId,
        nonce: &[u8],
    ) -> Result<(), Error> {
        let mut challenges = self.challenges.lock().expect("challenges");
        let Some((stored_repo, stored_principal, expiry)) = challenges.remove(nonce) else {
            return Err(Error::Unauthorized);
        };
        if stored_repo != repo || stored_principal != principal || unix_time() > expiry {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    pub fn create(
        &self,
        principal: PrincipalId,
        token: Option<CapabilityToken>,
    ) -> Result<Session, Error> {
        if let Some(token) = &token
            && self.is_revoked(&token.id)
        {
            return Err(Error::Unauthorized);
        }
        self.create_as(principal, principal, token, String::new())
    }

    pub fn create_as(
        &self,
        principal: PrincipalId,
        actor: PrincipalId,
        token: Option<CapabilityToken>,
        key_link: String,
    ) -> Result<Session, Error> {
        if let Some(token) = &token
            && self.is_revoked(&token.id)
        {
            return Err(Error::Unauthorized);
        }
        let session = Session {
            id: random_bytes::<32>()?.to_vec(),
            principal,
            actor,
            expiry: unix_time() + self.ttl,
            token,
            key_link,
        };
        self.metadata.put_session(&session)?;
        Ok(session)
    }

    pub fn get(&self, id: &[u8]) -> Result<Session, Error> {
        let session = self
            .metadata
            .get_session(id)
            .map_err(|_| Error::Unauthorized)?;
        if unix_time() >= session.expiry {
            return Err(Error::Unauthorized);
        }
        if let Some(token) = &session.token
            && (unix_time() >= token.expiry || self.is_revoked(&token.id))
        {
            return Err(Error::Unauthorized);
        }
        Ok(session)
    }

    pub fn refresh(&self, id: &[u8]) -> Result<Session, Error> {
        let mut session = self
            .metadata
            .get_session(id)
            .map_err(|_| Error::Unauthorized)?;
        if unix_time() >= session.expiry {
            return Err(Error::Unauthorized);
        }
        if let Some(token) = &session.token
            && (unix_time() >= token.expiry || self.is_revoked(&token.id))
        {
            return Err(Error::Unauthorized);
        }
        session.expiry = unix_time() + self.ttl;
        self.metadata.put_session(&session)?;
        Ok(session)
    }

    pub fn revoke(&self, id: &[u8]) {
        if let Ok(session) = self.metadata.get_session(id) {
            let _ = self.metadata.delete_session(id);
            if let Some(token) = session.token {
                let _ = self.revoke_token(token.id);
            }
        }
    }

    pub fn revoke_token(&self, id: Vec<u8>) -> Result<(), Error> {
        let mut revoked = self.revoked_tokens.lock().expect("tokens");
        if !revoked.iter().any(|item| item == &id) {
            revoked.push(id);
        }
        let file = RevokedFile {
            tokens: revoked.iter().map(hex::encode).collect(),
        };
        fs::write(&self.revoked_path, serde_json::to_vec_pretty(&file)?)?;
        Ok(())
    }

    pub fn is_revoked(&self, id: &[u8]) -> bool {
        self.revoked_tokens
            .lock()
            .expect("tokens")
            .iter()
            .any(|item| item == id)
    }
}
