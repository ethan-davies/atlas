use atlas_crypto::{SigningSecret, verifying_key, wrapping_keys};
use atlas_repo::keyring::PrincipalKeys;

use crate::error::Error;

pub struct Identity {
    pub keys: PrincipalKeys,
}

impl Identity {
    pub fn generate() -> Result<Self, Error> {
        let secret = SigningSecret::generate().map_err(|err| Error::Message(err.to_string()))?;
        Self::from_secret(secret)
    }

    pub fn from_secret(secret: SigningSecret) -> Result<Self, Error> {
        let public = verifying_key(&secret);
        let id = atlas_core::principal_id(public.as_bytes());
        let (wrapping_secret, wrapping_public) =
            wrapping_keys(&secret).map_err(|err| Error::Message(err.to_string()))?;
        Ok(Self {
            keys: PrincipalKeys {
                id,
                secret,
                wrapping_secret,
                wrapping_public,
            },
        })
    }

    pub fn principal_bytes(&self) -> Vec<u8> {
        self.keys.id.as_bytes().to_vec()
    }

    pub fn verifying_key(&self) -> Vec<u8> {
        atlas_crypto::verifying_key(&self.keys.secret)
            .as_bytes()
            .to_vec()
    }

    pub fn wrapping_key(&self) -> Vec<u8> {
        self.keys.wrapping_public.as_bytes().to_vec()
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        atlas_crypto::sign(&self.keys.secret, message)
            .as_bytes()
            .to_vec()
    }
}

pub fn bootstrap_repository(identity: &Identity) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let dir = tempfile_dir()?;
    let path = dir.join("access.log");
    atlas_repo::access::bootstrap_access(&path, &identity.keys)
        .map_err(|err| Error::Message(err.to_string()))?;
    let access = std::fs::read(&path).map_err(|err| Error::Message(err.to_string()))?;
    Ok((access, atlas_policy_default()))
}

fn atlas_policy_default() -> Vec<u8> {
    br#"# Atlas path classification. Most specific match wins.

[[rule]]
match = "atlas.policy.toml"
scope = "meta"

[[rule]]
match = "README.md"
scope = "public"

[[rule]]
match = "secret/**"
scope = "restricted"

[defaults]
unmatched = "restricted"
"#
    .to_vec()
}

fn tempfile_dir() -> Result<std::path::PathBuf, Error> {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "atlas-sdk-{}",
        hex::encode(atlas_core::principal_id(&[7u8; 32]).as_bytes())
    ));
    let unique = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    path.push(unique);
    std::fs::create_dir_all(&path).map_err(|err| Error::Message(err.to_string()))?;
    Ok(path)
}
