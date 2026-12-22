use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use atlas_core::PrincipalId;
use atlas_proto::CapabilityToken;
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::ext::MetadataStore;
use crate::session::Session;

pub struct MemoryMetadata {
    sessions: Mutex<HashMap<Vec<u8>, Session>>,
}

impl MemoryMetadata {
    pub fn new() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
        }
    }
}

impl Default for MemoryMetadata {
    fn default() -> Self {
        Self::new()
    }
}

impl MetadataStore for MemoryMetadata {
    fn put_session(&self, session: &Session) -> Result<(), Error> {
        self.sessions
            .lock()
            .expect("sessions")
            .insert(session.id.clone(), session.clone());
        Ok(())
    }

    fn get_session(&self, id: &[u8]) -> Result<Session, Error> {
        self.sessions
            .lock()
            .expect("sessions")
            .get(id)
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn delete_session(&self, id: &[u8]) -> Result<(), Error> {
        self.sessions.lock().expect("sessions").remove(id);
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct StoredSession {
    id: String,
    principal: String,
    actor: String,
    expiry: i64,
    token: String,
    key_link: String,
}

#[derive(Serialize, Deserialize, Default)]
struct SessionFile {
    sessions: Vec<StoredSession>,
}

pub struct FileMetadata {
    path: PathBuf,
    sessions: Mutex<HashMap<Vec<u8>, Session>>,
}

impl FileMetadata {
    pub fn open(dir: &Path) -> Result<Self, Error> {
        fs::create_dir_all(dir)?;
        let path = dir.join("sessions.json");
        let mut sessions = HashMap::new();
        if path.exists() {
            let file: SessionFile = serde_json::from_slice(&fs::read(&path)?)?;
            for stored in file.sessions {
                let session = decode_session(stored)?;
                sessions.insert(session.id.clone(), session);
            }
        }
        Ok(Self {
            path,
            sessions: Mutex::new(sessions),
        })
    }

    fn save(&self, sessions: &HashMap<Vec<u8>, Session>) -> Result<(), Error> {
        let mut stored = Vec::new();
        for session in sessions.values() {
            stored.push(encode_session(session)?);
        }
        let file = SessionFile { sessions: stored };
        fs::write(&self.path, serde_json::to_vec_pretty(&file)?)?;
        Ok(())
    }
}

impl MetadataStore for FileMetadata {
    fn put_session(&self, session: &Session) -> Result<(), Error> {
        let mut sessions = self.sessions.lock().expect("sessions");
        sessions.insert(session.id.clone(), session.clone());
        self.save(&sessions)
    }

    fn get_session(&self, id: &[u8]) -> Result<Session, Error> {
        self.sessions
            .lock()
            .expect("sessions")
            .get(id)
            .cloned()
            .ok_or(Error::NotFound)
    }

    fn delete_session(&self, id: &[u8]) -> Result<(), Error> {
        let mut sessions = self.sessions.lock().expect("sessions");
        sessions.remove(id);
        self.save(&sessions)
    }
}

fn encode_session(session: &Session) -> Result<StoredSession, Error> {
    Ok(StoredSession {
        id: hex::encode(&session.id),
        principal: session.principal.to_string(),
        actor: session.actor.to_string(),
        expiry: session.expiry,
        token: match &session.token {
            Some(token) => hex::encode(
                token
                    .encode()
                    .map_err(|err| Error::Message(err.to_string()))?,
            ),
            None => String::new(),
        },
        key_link: session.key_link.clone(),
    })
}

fn decode_session(stored: StoredSession) -> Result<Session, Error> {
    let principal = PrincipalId::try_from_slice(
        &hex::decode(&stored.principal).map_err(|_| Error::Message("invalid session".into()))?,
    )
    .map_err(|_| Error::Message("invalid session".into()))?;
    let actor = PrincipalId::try_from_slice(
        &hex::decode(&stored.actor).map_err(|_| Error::Message("invalid session".into()))?,
    )
    .map_err(|_| Error::Message("invalid session".into()))?;
    let token = if stored.token.is_empty() {
        None
    } else {
        Some(
            CapabilityToken::decode(
                &hex::decode(&stored.token)
                    .map_err(|_| Error::Message("invalid session".into()))?,
            )
            .map_err(|err| Error::Message(err.to_string()))?,
        )
    };
    Ok(Session {
        id: hex::decode(&stored.id).map_err(|_| Error::Message("invalid session".into()))?,
        principal,
        actor,
        expiry: stored.expiry,
        token,
        key_link: stored.key_link,
    })
}
