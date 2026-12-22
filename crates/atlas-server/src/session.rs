use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use atlas_core::{PrincipalId, ScopeId};
use atlas_proto::CapabilityToken;
use serde::{Deserialize, Serialize};

use crate::config::{random_bytes, unix_time};
use crate::error::Error;

#[derive(Clone, Debug)]
pub struct Session {
    pub id: Vec<u8>,
    pub principal: PrincipalId,
    pub expiry: i64,
    pub token: Option<CapabilityToken>,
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
    sessions: Mutex<HashMap<Vec<u8>, Session>>,
    revoked_tokens: Mutex<Vec<Vec<u8>>>,
}

impl SessionStore {
    pub fn open(dir: &Path, ttl: i64) -> Result<Self, Error> {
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
            sessions: Mutex::new(HashMap::new()),
            revoked_tokens: Mutex::new(revoked),
        })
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
        let session = Session {
            id: random_bytes::<32>()?.to_vec(),
            principal,
            expiry: unix_time() + self.ttl,
            token,
        };
        self.sessions
            .lock()
            .expect("sessions")
            .insert(session.id.clone(), session.clone());
        Ok(session)
    }

    pub fn get(&self, id: &[u8]) -> Result<Session, Error> {
        let sessions = self.sessions.lock().expect("sessions");
        let session = sessions.get(id).cloned().ok_or(Error::Unauthorized)?;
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
        let mut sessions = self.sessions.lock().expect("sessions");
        let session = sessions.get_mut(id).ok_or(Error::Unauthorized)?;
        if unix_time() >= session.expiry {
            return Err(Error::Unauthorized);
        }
        if let Some(token) = &session.token
            && (unix_time() >= token.expiry || self.is_revoked(&token.id))
        {
            return Err(Error::Unauthorized);
        }
        session.expiry = unix_time() + self.ttl;
        Ok(session.clone())
    }

    pub fn revoke(&self, id: &[u8]) {
        let mut sessions = self.sessions.lock().expect("sessions");
        if let Some(session) = sessions.remove(id)
            && let Some(token) = session.token
        {
            drop(sessions);
            let _ = self.revoke_token(token.id);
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
