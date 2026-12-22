use std::fs;
use std::path::PathBuf;

use atlas_accesslog::AccessState;
use atlas_api::ExtensionRecord;
use atlas_core::ScopeId;
use atlas_crypto::{Signature, verify};
use serde::{Deserialize, Serialize};

use crate::access::can_read_scope;
use crate::error::Error;
use crate::repo::HostedRepo;
use crate::session::Session;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredExtension {
    namespace: String,
    kind: String,
    id: String,
    scope_id: String,
    payload: String,
    author: String,
    signature: String,
}

pub struct PutRequest<'a> {
    pub namespace: &'a str,
    pub kind: &'a str,
    pub id: &'a str,
    pub scope_id: &'a [u8],
    pub payload: &'a [u8],
    pub signature: &'a [u8],
}

pub fn put(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    request: PutRequest<'_>,
) -> Result<String, Error> {
    if !session.can_write() {
        return Err(Error::NotFound);
    }
    if !request.namespace.starts_with("ext/") {
        return Err(Error::Message(
            "extension namespace must start with ext/".into(),
        ));
    }
    let scope = ScopeId::try_from_slice(request.scope_id).map_err(|_| Error::NotFound)?;
    if !can_read_scope(state, session, scope) {
        return Err(Error::NotFound);
    }
    let key = state
        .verifying_key(session.principal)
        .map_err(|_| Error::NotFound)?;
    let sig = Signature::try_from_slice(request.signature).map_err(|_| Error::NotFound)?;
    verify(&key, request.payload, &sig).map_err(|_| Error::NotFound)?;
    let record = StoredExtension {
        namespace: request.namespace.into(),
        kind: request.kind.into(),
        id: request.id.into(),
        scope_id: hex::encode(scope.as_bytes()),
        payload: hex::encode(request.payload),
        author: session.principal.to_string(),
        signature: hex::encode(request.signature),
    };
    let path = object_path(repo, request.namespace, request.kind, request.id);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_vec_pretty(&record)?)?;
    Ok(request.id.into())
}

pub fn get(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    namespace: &str,
    kind: &str,
    id: &str,
) -> Result<ExtensionRecord, Error> {
    let path = object_path(repo, namespace, kind, id);
    if !path.exists() {
        return Err(Error::NotFound);
    }
    let stored: StoredExtension = serde_json::from_slice(&fs::read(path)?)?;
    decode_visible(state, session, stored)
}

pub fn list(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    namespace: &str,
    kind: &str,
) -> Result<Vec<ExtensionRecord>, Error> {
    let dir = repo
        .root
        .join("ext")
        .join(namespace.trim_start_matches("ext/"))
        .join(kind);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let stored: StoredExtension = serde_json::from_slice(&fs::read(entry.path())?)?;
        if let Ok(record) = decode_visible(state, session, stored) {
            out.push(record);
        }
    }
    Ok(out)
}

fn decode_visible(
    state: &AccessState,
    session: &Session,
    stored: StoredExtension,
) -> Result<ExtensionRecord, Error> {
    let scope_bytes = hex::decode(&stored.scope_id).map_err(|_| Error::NotFound)?;
    let scope = ScopeId::try_from_slice(&scope_bytes).map_err(|_| Error::NotFound)?;
    if !can_read_scope(state, session, scope) {
        return Err(Error::NotFound);
    }
    Ok(ExtensionRecord {
        namespace: stored.namespace,
        kind: stored.kind,
        id: stored.id,
        scope_id: scope.as_bytes().to_vec(),
        payload: hex::decode(stored.payload).unwrap_or_default(),
        author: hex::decode(stored.author).unwrap_or_default(),
        signature: hex::decode(stored.signature).unwrap_or_default(),
    })
}

fn object_path(repo: &HostedRepo, namespace: &str, kind: &str, id: &str) -> PathBuf {
    repo.root
        .join("ext")
        .join(namespace.trim_start_matches("ext/"))
        .join(kind)
        .join(id)
}
