use std::fs;
use std::path::{Path, PathBuf};

use atlas_core::ScopeId;
use atlas_proto::CapabilityToken;
use serde::{Deserialize, Serialize};

use super::{Repository, TokenCreate};
use crate::access::{resolve_scope, unwrap_scope_keys};
use crate::error::Error;
use crate::rand::{random_bytes, unix_time};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenInfo {
    pub id: String,
    pub scopes: Vec<String>,
    pub ref_patterns: Vec<String>,
    pub read: bool,
    pub write: bool,
    pub secrets: bool,
    pub expiry: i64,
    pub session: String,
    pub revoked: bool,
}

#[derive(Default, Serialize, Deserialize)]
struct RevokedTokens {
    ids: Vec<String>,
}

impl Repository {
    pub fn token_create(&self, request: TokenCreate<'_>) -> Result<Vec<u8>, Error> {
        if self.token.is_some() {
            return Err(Error::Unauthorized(
                "capability tokens cannot issue tokens".into(),
            ));
        }
        let mut scope_ids = Vec::new();
        for scope in request.scopes {
            scope_ids.push(resolve_scope(&self.access.state, scope)?);
        }
        let mut token = CapabilityToken::unsigned(
            random_bytes::<16>()?.to_vec(),
            self.keys_principal.id,
            if request.expiry == 0 {
                unix_time() + 3600
            } else {
                request.expiry
            },
        );
        token.scopes = scope_ids;
        token.ref_patterns = request.ref_patterns.to_vec();
        token.read = request.read;
        token.write = request.write;
        token.secrets = request.secrets;
        token.session = request.session.unwrap_or("").to_string();
        token
            .sign(&self.keys_principal.secret)
            .map_err(|err| Error::Message(err.to_string()))?;
        let bytes = token
            .encode()
            .map_err(|err| Error::Message(err.to_string()))?;
        let dir = self.tokens_dir();
        fs::create_dir_all(&dir)?;
        fs::write(dir.join(hex::encode(&token.id)), &bytes)?;
        Ok(bytes)
    }

    pub fn token_revoke(&self, id: &str) -> Result<(), Error> {
        if self.token.is_some() {
            return Err(Error::Unauthorized(
                "capability tokens cannot revoke tokens".into(),
            ));
        }
        let path = self.tokens_dir().join(id);
        if path.exists() {
            fs::remove_file(path)?;
        }
        let mut revoked = load_revoked(&self.revoked_path())?;
        if !revoked.ids.iter().any(|item| item == id) {
            revoked.ids.push(id.to_string());
            save_revoked(&self.revoked_path(), &revoked)?;
        }
        Ok(())
    }

    pub fn token_list(&self) -> Result<Vec<TokenInfo>, Error> {
        let revoked = load_revoked(&self.revoked_path())?;
        let mut tokens = Vec::new();
        let dir = self.tokens_dir();
        if dir.is_dir() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if name == "revoked.json" {
                    continue;
                }
                let bytes = fs::read(&path)?;
                let token = CapabilityToken::decode(&bytes)
                    .map_err(|err| Error::Message(err.to_string()))?;
                tokens.push(self.token_info(&token, revoked.ids.contains(&name)));
            }
        }
        for id in revoked.ids {
            if tokens.iter().any(|token| token.id == id) {
                continue;
            }
            tokens.push(TokenInfo {
                id,
                scopes: Vec::new(),
                ref_patterns: Vec::new(),
                read: false,
                write: false,
                secrets: false,
                expiry: 0,
                session: String::new(),
                revoked: true,
            });
        }
        tokens.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(tokens)
    }

    pub fn token_id(bytes: &[u8]) -> Result<String, Error> {
        let token =
            CapabilityToken::decode(bytes).map_err(|err| Error::Message(err.to_string()))?;
        Ok(hex::encode(token.id))
    }

    pub fn apply_token_bytes(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let token =
            CapabilityToken::decode(bytes).map_err(|err| Error::Message(err.to_string()))?;
        self.apply_token(token)
    }

    pub(crate) fn apply_token(&mut self, token: CapabilityToken) -> Result<(), Error> {
        if token.delegator != self.keys_principal.id {
            return Err(Error::Unauthorized(
                "token delegator does not match the active principal".into(),
            ));
        }
        let id = hex::encode(&token.id);
        if load_revoked(&self.revoked_path())?
            .ids
            .iter()
            .any(|item| item == &id)
        {
            return Err(Error::Unauthorized("token is revoked".into()));
        }
        let key = atlas_crypto::verifying_key(&self.keys_principal.secret);
        token
            .verify(&key, unix_time())
            .map_err(|_| Error::Unauthorized("token is invalid or expired".into()))?;
        self.token = Some(token);
        self.reload_scope_keys()?;
        Ok(())
    }

    pub(crate) fn reload_scope_keys(&mut self) -> Result<(), Error> {
        let mut keys = unwrap_scope_keys(
            &self.access.state,
            self.keys_principal.id,
            &self.keys_principal.wrapping_secret,
        )?;
        if let Some(token) = &self.token
            && !token.scopes.is_empty()
        {
            keys.retain(|scope, _| {
                token.scopes.contains(scope) || is_meta(&self.access.state, *scope)
            });
        }
        self.scope_keys = keys;
        Ok(())
    }

    pub(crate) fn require_read(&self) -> Result<(), Error> {
        if self.token.as_ref().is_some_and(|token| !token.read) {
            return Err(Error::Unauthorized("token does not allow read".into()));
        }
        Ok(())
    }

    pub(crate) fn require_write(&self) -> Result<(), Error> {
        if self.token.as_ref().is_some_and(|token| !token.write) {
            return Err(Error::Unauthorized("token does not allow write".into()));
        }
        Ok(())
    }

    pub(crate) fn require_secrets(&self) -> Result<(), Error> {
        if self.token.as_ref().is_some_and(|token| !token.secrets) {
            return Err(Error::Unauthorized(
                "token does not allow secret access".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn require_ref(&self, name: &str) -> Result<(), Error> {
        if self
            .token
            .as_ref()
            .is_some_and(|token| !token.allows_ref(name))
        {
            return Err(Error::Unauthorized(format!(
                "token does not allow ref {name}"
            )));
        }
        Ok(())
    }

    pub(crate) fn require_scope(&self, scope: ScopeId) -> Result<(), Error> {
        if let Some(token) = &self.token
            && !token.scopes.is_empty()
            && !token.scopes.contains(&scope)
            && !is_meta(&self.access.state, scope)
        {
            return Err(Error::Unauthorized(
                "token does not allow this scope".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn bound_token_bytes(&self) -> Result<Option<Vec<u8>>, Error> {
        let Some(id) = self.index.get_meta("token_id")? else {
            return Ok(None);
        };
        let path = self.tokens_dir().join(id);
        if !path.exists() {
            return Err(Error::Unauthorized("workspace token is missing".into()));
        }
        Ok(Some(fs::read(path)?))
    }

    fn tokens_dir(&self) -> PathBuf {
        self.atlas_dir().join("tokens")
    }

    fn revoked_path(&self) -> PathBuf {
        self.tokens_dir().join("revoked.json")
    }

    fn token_info(&self, token: &CapabilityToken, revoked: bool) -> TokenInfo {
        TokenInfo {
            id: hex::encode(&token.id),
            scopes: token.scopes.iter().map(ToString::to_string).collect(),
            ref_patterns: token.ref_patterns.clone(),
            read: token.read,
            write: token.write,
            secrets: token.secrets,
            expiry: token.expiry,
            session: token.session.clone(),
            revoked,
        }
    }
}

fn is_meta(state: &atlas_accesslog::AccessState, scope: ScopeId) -> bool {
    state
        .scope_by_label("meta")
        .map(|item| item.id == scope)
        .unwrap_or(false)
}

fn load_revoked(path: &Path) -> Result<RevokedTokens, Error> {
    if !path.exists() {
        return Ok(RevokedTokens::default());
    }
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn save_revoked(path: &Path, revoked: &RevokedTokens) -> Result<(), Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_vec_pretty(revoked)?)?;
    Ok(())
}
