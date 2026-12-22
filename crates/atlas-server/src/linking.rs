use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use atlas_core::PrincipalId;
use atlas_crypto::{Signature, SigningSecret, verify};
use serde::{Deserialize, Serialize};

use crate::auth::verifying_key_from_request;
use crate::error::Error;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyLink {
    pub account: String,
    pub principal: String,
    pub kind: String,
    pub verifying_key: String,
    pub wrapping_key: String,
}

#[derive(Serialize, Deserialize, Default)]
struct LinkFile {
    links: Vec<KeyLink>,
}

pub struct LinkRequest<'a> {
    pub account: &'a str,
    pub principal: PrincipalId,
    pub verifying_key: &'a [u8],
    pub wrapping_key: &'a [u8],
    pub kind: &'a str,
    pub nonce: &'a [u8],
    pub signature: &'a [u8],
    pub custodial_secret: &'a [u8],
}

pub struct LinkStore {
    path: PathBuf,
    links: Mutex<Vec<KeyLink>>,
}

impl LinkStore {
    pub fn open(dir: &Path) -> Result<Self, Error> {
        fs::create_dir_all(dir)?;
        let path = dir.join("key_links.json");
        let links = if path.exists() {
            let file: LinkFile = serde_json::from_slice(&fs::read(&path)?)?;
            file.links
        } else {
            Vec::new()
        };
        Ok(Self {
            path,
            links: Mutex::new(links),
        })
    }

    pub fn link(&self, request: LinkRequest<'_>) -> Result<KeyLink, Error> {
        let LinkRequest {
            account,
            principal,
            verifying_key,
            wrapping_key,
            kind,
            nonce,
            signature,
            custodial_secret,
        } = request;
        if kind != "self" && kind != "custodial" {
            return Err(Error::Message("unknown key link kind".into()));
        }
        let key = verifying_key_from_request(verifying_key, principal)?;
        let signature = Signature::try_from_slice(signature).map_err(|_| Error::Unauthorized)?;
        verify(&key, nonce, &signature).map_err(|_| Error::Unauthorized)?;
        if kind == "custodial" {
            let secret: [u8; 32] = custodial_secret
                .try_into()
                .map_err(|_| Error::Unauthorized)?;
            let derived = atlas_crypto::verifying_key(&SigningSecret::from_bytes(secret));
            if derived.as_bytes() != verifying_key {
                return Err(Error::Unauthorized);
            }
        }
        let record = KeyLink {
            account: account.into(),
            principal: principal.to_string(),
            kind: kind.into(),
            verifying_key: hex::encode(verifying_key),
            wrapping_key: hex::encode(wrapping_key),
        };
        let mut links = self.links.lock().expect("links");
        links.retain(|link| link.principal != record.principal);
        links.push(record.clone());
        self.save(&links)?;
        Ok(record)
    }

    pub fn get(&self, principal: PrincipalId) -> Option<KeyLink> {
        self.links
            .lock()
            .expect("links")
            .iter()
            .find(|link| link.principal == principal.to_string())
            .cloned()
    }

    fn save(&self, links: &[KeyLink]) -> Result<(), Error> {
        let file = LinkFile {
            links: links.to_vec(),
        };
        fs::write(&self.path, serde_json::to_vec_pretty(&file)?)?;
        Ok(())
    }
}
