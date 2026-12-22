use atlas_accesslog::AccessState;
use atlas_repo::seal::{get_blob, put_blob};
use atlas_repo::secrets::{SecretRecord, load_catalog, parse_blob, parse_scope, save_catalog};

use crate::access::can_read_scope;
use crate::error::Error;
use crate::keys::view_keys;
use crate::repo::HostedRepo;
use crate::session::Session;

pub fn list(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &crate::identity::ServerIdentity,
) -> Result<Vec<String>, Error> {
    if !allows_secrets(session) {
        return Ok(Vec::new());
    }
    let keys = view_keys(state, session, identity)?;
    let meta = state
        .scope_by_label("meta")
        .map_err(|_| Error::NotFound)?
        .id;
    let Some(meta_keys) = keys.get(&meta) else {
        return Ok(Vec::new());
    };
    let catalog = load_catalog(&repo.root.join("secrets.sealed"), meta_keys)?;
    Ok(catalog
        .secrets
        .into_iter()
        .filter(|secret| {
            parse_scope(&secret.scope).ok().is_some_and(|scope| {
                can_read_scope(state, session, scope) && keys.contains_key(&scope)
            })
        })
        .map(|secret| secret.name)
        .collect())
}

pub fn rotate(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &crate::identity::ServerIdentity,
    name: &str,
    value: &[u8],
) -> Result<(), Error> {
    if !session.can_write() || !allows_secrets(session) {
        return Err(Error::NotFound);
    }
    let keys = view_keys(state, session, identity)?;
    let meta = state
        .scope_by_label("meta")
        .map_err(|_| Error::NotFound)?
        .id;
    let meta_keys = keys.get(&meta).ok_or(Error::NotFound)?;
    let path = repo.root.join("secrets.sealed");
    let mut catalog = load_catalog(&path, meta_keys)?;
    let record = catalog.get(name).ok_or(Error::NotFound)?.clone();
    let scope = parse_scope(&record.scope)?;
    if !can_read_scope(state, session, scope) {
        return Err(Error::NotFound);
    }
    let scope_keys = keys.get(&scope).ok_or(Error::NotFound)?;
    let blob = put_blob(&repo.store, scope, scope_keys, value)?;
    catalog.upsert(SecretRecord {
        name: name.into(),
        scope: record.scope,
        blob: blob.to_string(),
    });
    save_catalog(&path, meta_keys, &catalog)?;
    Ok(())
}

pub fn render(
    repo: &HostedRepo,
    state: &AccessState,
    session: &Session,
    identity: &crate::identity::ServerIdentity,
    name: &str,
) -> Result<Vec<u8>, Error> {
    if !allows_secrets(session) {
        return Err(Error::NotFound);
    }
    let keys = view_keys(state, session, identity)?;
    let meta = state
        .scope_by_label("meta")
        .map_err(|_| Error::NotFound)?
        .id;
    let meta_keys = keys.get(&meta).ok_or(Error::NotFound)?;
    let catalog = load_catalog(&repo.root.join("secrets.sealed"), meta_keys)?;
    let record = catalog.get(name).ok_or(Error::NotFound)?;
    let scope = parse_scope(&record.scope)?;
    if !can_read_scope(state, session, scope) {
        return Err(Error::NotFound);
    }
    let scope_keys = keys.get(&scope).ok_or(Error::NotFound)?;
    get_blob(&repo.store, scope, scope_keys, parse_blob(&record.blob)?).map_err(|_| Error::NotFound)
}

fn allows_secrets(session: &Session) -> bool {
    session
        .token
        .as_ref()
        .map(|token| token.secrets)
        .unwrap_or(true)
}
