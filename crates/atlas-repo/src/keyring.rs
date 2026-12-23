use std::fs;
use std::path::{Path, PathBuf};

use atlas_core::PrincipalId;
use atlas_crypto::{
    SigningSecret, WrappingPublic, WrappingSecret, derive, generate_nonce, open, seal,
    wrapping_keys,
};

use crate::config::restrict_permissions;
use crate::error::Error;
use crate::rand::random_bytes;

const MASTER_LEN: usize = 32;
const NONCE_LEN: usize = 24;

pub struct Keyring {
    dir: PathBuf,
    master: [u8; MASTER_LEN],
}

pub struct PrincipalKeys {
    pub id: PrincipalId,
    pub secret: SigningSecret,
    pub wrapping_secret: WrappingSecret,
    pub wrapping_public: WrappingPublic,
}

impl Keyring {
    pub fn create(dir: &Path) -> Result<Self, Error> {
        fs::create_dir_all(dir)?;
        crate::config::restrict_directory(dir)?;
        let master = random_bytes::<MASTER_LEN>()?;
        let path = dir.join("master.key");
        fs::write(&path, master)?;
        restrict_permissions(&path)?;
        Ok(Self {
            dir: dir.to_path_buf(),
            master,
        })
    }

    pub fn open(dir: &Path) -> Result<Self, Error> {
        let bytes = fs::read(dir.join("master.key"))?;
        let master: [u8; MASTER_LEN] = bytes
            .try_into()
            .map_err(|_| Error::Config("keyring master key must be 32 bytes".into()))?;
        Ok(Self {
            dir: dir.to_path_buf(),
            master,
        })
    }

    pub fn store_principal(&self, secret: &SigningSecret) -> Result<PrincipalKeys, Error> {
        let public = atlas_crypto::verifying_key(secret);
        let id = atlas_core::principal_id(public.as_bytes());
        let dir = self.dir.join(id.to_string());
        fs::create_dir_all(&dir)?;
        crate::config::restrict_directory(&dir)?;
        let sealed = seal_bytes(&self.master, secret.as_bytes())?;
        let path = dir.join("signing.sealed");
        fs::write(&path, sealed)?;
        restrict_permissions(&path)?;
        self.load_principal(id)
    }

    pub fn load_principal(&self, id: PrincipalId) -> Result<PrincipalKeys, Error> {
        let path = self.dir.join(id.to_string()).join("signing.sealed");
        if !path.exists() {
            return Err(Error::MissingPrincipalKey(id.to_string()));
        }
        let sealed = fs::read(path)?;
        let bytes = open_bytes(&self.master, &sealed)?;
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::Config("signing key must be 32 bytes".into()))?;
        let secret = SigningSecret::from_bytes(array);
        let public = atlas_crypto::verifying_key(&secret);
        if atlas_core::principal_id(public.as_bytes()) != id {
            return Err(Error::Config("keyring principal mismatch".into()));
        }
        let (wrapping_secret, wrapping_public) = wrapping_keys(&secret)?;
        Ok(PrincipalKeys {
            id,
            secret,
            wrapping_secret,
            wrapping_public,
        })
    }

    pub fn has_principal(&self, id: PrincipalId) -> bool {
        self.dir
            .join(id.to_string())
            .join("signing.sealed")
            .exists()
    }
}

fn seal_bytes(master: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let key = derive::derive_aead(derive::CONTEXT_KEYRING, master);
    let nonce = generate_nonce()?;
    let ciphertext = seal(&key, &nonce, plaintext)?;
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn open_bytes(master: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, Error> {
    if sealed.len() < NONCE_LEN {
        return Err(Error::Config("sealed key is truncated".into()));
    }
    let key = derive::derive_aead(derive::CONTEXT_KEYRING, master);
    Ok(open(&key, &sealed[..NONCE_LEN], &sealed[NONCE_LEN..])?)
}
