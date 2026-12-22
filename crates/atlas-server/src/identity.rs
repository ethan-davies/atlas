use std::fs;
use std::path::Path;

use atlas_accesslog::PrincipalRecord;
use atlas_core::principal_id;
use atlas_crypto::{SigningSecret, verifying_key, wrapping_keys};

use crate::config::random_bytes;
use crate::error::Error;

pub struct ServerIdentity {
    pub secret: SigningSecret,
    pub record: PrincipalRecord,
}

impl ServerIdentity {
    pub fn load_or_create(path: &Path) -> Result<Self, Error> {
        let secret = if path.exists() {
            let bytes = fs::read(path)?;
            let array: [u8; 32] = bytes
                .try_into()
                .map_err(|_| Error::Message("server key must be 32 bytes".into()))?;
            SigningSecret::from_bytes(array)
        } else {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let bytes = random_bytes::<32>()?;
            fs::write(path, bytes)?;
            restrict(path)?;
            SigningSecret::from_bytes(bytes)
        };
        let public = verifying_key(&secret);
        let (_, wrapping) = wrapping_keys(&secret)?;
        Ok(Self {
            record: PrincipalRecord {
                id: principal_id(public.as_bytes()),
                verifying_key: public.as_bytes().to_vec(),
                wrapping_key: wrapping.as_bytes().to_vec(),
            },
            secret,
        })
    }
}

fn restrict(path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}
