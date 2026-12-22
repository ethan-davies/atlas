use atlas_core::{PrincipalId, ScopeId, decode, encode};
use atlas_crypto::{Signature, SigningSecret, VerifyingKey, sign, verify};
use cbor2::Cbor;

use crate::error::Error;

pub const TOKEN_DOMAIN: &[u8] = b"atlas/capability/v1";

#[derive(Clone, Debug, PartialEq, Eq, Cbor)]
#[serde(deny_unknown_fields)]
pub struct CapabilityToken {
    #[cbor(key = 0)]
    pub version: u16,
    #[cbor(key = 1)]
    #[serde(with = "serde_bytes")]
    pub id: Vec<u8>,
    #[cbor(key = 2)]
    pub delegator: PrincipalId,
    #[cbor(key = 3)]
    pub scopes: Vec<ScopeId>,
    #[cbor(key = 4)]
    pub ref_patterns: Vec<String>,
    #[cbor(key = 5)]
    pub read: bool,
    #[cbor(key = 6)]
    pub write: bool,
    #[cbor(key = 7)]
    pub expiry: i64,
    #[cbor(key = 8)]
    pub session: String,
    #[cbor(key = 9)]
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    #[cbor(key = 10)]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secrets: bool,
}

impl CapabilityToken {
    pub fn unsigned(id: Vec<u8>, delegator: PrincipalId, expiry: i64) -> Self {
        Self {
            version: 1,
            id,
            delegator,
            scopes: Vec::new(),
            ref_patterns: Vec::new(),
            read: true,
            write: false,
            expiry,
            session: String::new(),
            signature: Vec::new(),
            secrets: false,
        }
    }

    pub fn sign(&mut self, secret: &SigningSecret) -> Result<(), Error> {
        let hash = self.signing_bytes()?;
        self.signature = sign(secret, &hash).as_bytes().to_vec();
        Ok(())
    }

    pub fn verify(&self, key: &VerifyingKey, now: i64) -> Result<(), Error> {
        if self.version != 1 {
            return Err(Error::Message("unsupported token version".into()));
        }
        if now >= self.expiry {
            return Err(Error::Unauthorized);
        }
        let signature =
            Signature::try_from_slice(&self.signature).map_err(|_| Error::Unauthorized)?;
        verify(key, &self.signing_bytes()?, &signature).map_err(|_| Error::Unauthorized)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        encode(self).map_err(|err| Error::Message(err.to_string()))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        decode(bytes).map_err(|err| Error::Message(err.to_string()))
    }

    pub fn allows_ref(&self, name: &str) -> bool {
        if self.ref_patterns.is_empty() {
            return true;
        }
        self.ref_patterns
            .iter()
            .any(|pattern| glob_match(pattern, name))
    }

    fn signing_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut body = self.clone();
        body.signature.clear();
        let encoded = encode(&body).map_err(|err| Error::Message(err.to_string()))?;
        let mut out = TOKEN_DOMAIN.to_vec();
        out.extend_from_slice(&encoded);
        Ok(out)
    }
}

fn glob_match(pattern: &str, name: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return name.starts_with(prefix);
    }
    pattern == name
}
