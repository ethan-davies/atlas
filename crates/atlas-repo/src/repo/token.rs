use std::fs;

use atlas_proto::CapabilityToken;

use super::{ATLAS_DIR, Repository};
use crate::access::resolve_scope;
use crate::error::Error;
use crate::rand::{random_bytes, unix_time};

impl Repository {
    pub fn token_create(
        &self,
        scopes: &[String],
        read: bool,
        write: bool,
        expiry: i64,
    ) -> Result<Vec<u8>, Error> {
        let mut scope_ids = Vec::new();
        for scope in scopes {
            scope_ids.push(resolve_scope(&self.access.state, scope)?);
        }
        let mut token = CapabilityToken::unsigned(
            random_bytes::<16>()?.to_vec(),
            self.keys_principal.id,
            if expiry == 0 {
                unix_time() + 3600
            } else {
                expiry
            },
        );
        token.scopes = scope_ids;
        token.read = read;
        token.write = write;
        token
            .sign(&self.keys_principal.secret)
            .map_err(|err| Error::Message(err.to_string()))?;
        let bytes = token
            .encode()
            .map_err(|err| Error::Message(err.to_string()))?;
        let dir = self.root.join(ATLAS_DIR).join("tokens");
        fs::create_dir_all(&dir)?;
        fs::write(dir.join(hex::encode(&token.id)), &bytes)?;
        Ok(bytes)
    }

    pub fn token_revoke(&self, id: &str) -> Result<(), Error> {
        let path = self.root.join(ATLAS_DIR).join("tokens").join(id);
        if path.exists() {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    pub fn token_id(bytes: &[u8]) -> Result<String, Error> {
        let token =
            CapabilityToken::decode(bytes).map_err(|err| Error::Message(err.to_string()))?;
        Ok(hex::encode(token.id))
    }
}
